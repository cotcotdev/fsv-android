// Signature PKCS#11 avec une clé CPS choisie par le label de son certificat.
// libcps3_pkcs11.so est déjà chargée/initialisée par le SDK : on réutilise la même instance
// (CKR_CRYPTOKI_ALREADY_INITIALIZED = OK), on ne fait jamais C_Finalize ni C_Logout.
#include <jni.h>
#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned long CK_ULONG, CK_RV, CK_SLOT_ID, CK_SESSION_HANDLE, CK_OBJECT_HANDLE;
typedef unsigned char CK_BYTE;
typedef struct { CK_BYTE major, minor; } CK_VERSION;
typedef struct { CK_ULONG type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;
typedef struct { CK_ULONG mechanism; void *pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;
typedef struct { CK_VERSION version; void *f[68]; } CK_FUNCTION_LIST;

typedef CK_RV (*GetFunctionList_t)(CK_FUNCTION_LIST **);
typedef CK_RV (*Initialize_t)(void *);
typedef CK_RV (*GetSlotList_t)(CK_BYTE, CK_SLOT_ID *, CK_ULONG *);
typedef CK_RV (*OpenSession_t)(CK_SLOT_ID, CK_ULONG, void *, void *, CK_SESSION_HANDLE *);
typedef CK_RV (*CloseSession_t)(CK_SESSION_HANDLE);
typedef CK_RV (*Login_t)(CK_SESSION_HANDLE, CK_ULONG, CK_BYTE *, CK_ULONG);
typedef CK_RV (*GetAttributeValue_t)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE *, CK_ULONG);
typedef CK_RV (*FindObjectsInit_t)(CK_SESSION_HANDLE, CK_ATTRIBUTE *, CK_ULONG);
typedef CK_RV (*FindObjects_t)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE *, CK_ULONG, CK_ULONG *);
typedef CK_RV (*FindObjectsFinal_t)(CK_SESSION_HANDLE);
typedef CK_RV (*SignInit_t)(CK_SESSION_HANDLE, CK_MECHANISM *, CK_OBJECT_HANDLE);
typedef CK_RV (*Sign_t)(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG, CK_BYTE *, CK_ULONG *);

// Index dans CK_FUNCTION_LIST (ordre standard PKCS#11 v2.x)
#define FN(i, t) ((t)fl->f[i])
#define I_INITIALIZE 0
#define I_GETSLOTLIST 4
#define I_OPENSESSION 12
#define I_CLOSESESSION 13
#define I_LOGIN 18
#define I_GETATTRIBUTEVALUE 24
#define I_FINDOBJECTSINIT 26
#define I_FINDOBJECTS 27
#define I_FINDOBJECTSFINAL 28
#define I_SIGNINIT 42
#define I_SIGN 43

#define CKA_CLASS 0x000UL
#define CKA_LABEL 0x003UL
#define CKA_ID 0x102UL
#define CKO_CERTIFICATE 1UL
#define CKO_PRIVATE_KEY 3UL
#define CKF_SERIAL_SESSION 0x4UL
#define CKU_USER 1UL
#define CKM_RSA_PKCS 0x01UL
#define CKR_USER_ALREADY_LOGGED_IN 0x100UL
#define CKR_CRYPTOKI_ALREADY_INITIALIZED 0x191UL

// Codes d'erreur propres (négatifs pour ne pas collisionner avec les CKR_*)
#define ERR_DLOPEN (-100)
#define ERR_DLSYM (-101)
#define ERR_CERT_NOT_FOUND (-102)
#define ERR_KEY_NOT_FOUND (-103)
#define ERR_MEMORY (-104)

static CK_FUNCTION_LIST *fl = NULL;

// SSVInitializer (libfsv-mobile.so) : enregistre JNIEnv + extraObject dans SensylWrapper
// (driver BLE), comme le fait chaque fonction JNI du SDK avant d'accéder au lecteur.
typedef void *(*SSVGetInstance_t)(void);
typedef void (*SSVInit_t)(void *, JNIEnv *, jobject, jstring);
static SSVGetInstance_t ssvGetInstance = NULL;
static SSVInit_t ssvInit = NULL;

static jint bind_reader(JNIEnv *env, jobject extraObject, jstring sesamIni) {
    if (!ssvInit) {
        void *h = dlopen("libfsv-mobile.so", RTLD_NOW);
        if (!h) return ERR_DLOPEN;
        ssvGetInstance = (SSVGetInstance_t) dlsym(h, "_ZN14SSVInitializer11getInstanceEv");
        ssvInit = (SSVInit_t) dlsym(h, "_ZN14SSVInitializer4initEP7_JNIEnvP8_jobjectP8_jstring");
        if (!ssvGetInstance || !ssvInit) { ssvInit = NULL; return ERR_DLSYM; }
    }
    ssvInit(ssvGetInstance(), env, extraObject, sesamIni);
    return 0;
}

static jint load(void) {
    if (fl) return 0;
    void *h = dlopen("libcps3_pkcs11.so", RTLD_NOW);
    if (!h) return ERR_DLOPEN;
    GetFunctionList_t gfl = (GetFunctionList_t) dlsym(h, "C_GetFunctionList");
    if (!gfl) return ERR_DLSYM;
    CK_FUNCTION_LIST *p = NULL;
    CK_RV rv = gfl(&p);
    if (rv) return (jint) rv;
    rv = ((Initialize_t) p->f[I_INITIALIZE])(NULL);
    if (rv && rv != CKR_CRYPTOKI_ALREADY_INITIALIZED) return (jint) rv;
    fl = p;
    return 0;
}

static CK_RV find_one(CK_SESSION_HANDLE s, CK_ATTRIBUTE *tpl, CK_ULONG n,
                      CK_OBJECT_HANDLE *obj, CK_ULONG *found) {
    CK_RV rv = FN(I_FINDOBJECTSINIT, FindObjectsInit_t)(s, tpl, n);
    if (rv) return rv;
    rv = FN(I_FINDOBJECTS, FindObjects_t)(s, obj, 1, found);
    FN(I_FINDOBJECTSFINAL, FindObjectsFinal_t)(s);
    return rv;
}

static jint sign_on_slot(CK_SLOT_ID slot, const char *pin, const char *label,
                         CK_BYTE *data, CK_ULONG len, CK_BYTE *sig, CK_ULONG *sigLen) {
    CK_SESSION_HANDLE s;
    CK_RV rv = FN(I_OPENSESSION, OpenSession_t)(slot, CKF_SERIAL_SESSION, NULL, NULL, &s);
    if (rv) return (jint) rv;

    jint res;
    CK_ULONG found = 0;
    CK_OBJECT_HANDLE cert, key;

    // 1. Certificat par label -> CKA_ID
    CK_ULONG certClass = CKO_CERTIFICATE;
    CK_ATTRIBUTE certTpl[] = {
        {CKA_CLASS, &certClass, sizeof certClass},
        {CKA_LABEL, (void *) label, strlen(label)},
    };
    rv = find_one(s, certTpl, 2, &cert, &found);
    if (rv) { res = (jint) rv; goto end; }
    if (!found) { res = ERR_CERT_NOT_FOUND; goto end; }

    CK_BYTE id[256];
    CK_ATTRIBUTE idAttr = {CKA_ID, id, sizeof id};
    rv = FN(I_GETATTRIBUTEVALUE, GetAttributeValue_t)(s, cert, &idAttr, 1);
    if (rv) { res = (jint) rv; goto end; }

    // 2. Login (déjà fait par le SDK -> CKR_USER_ALREADY_LOGGED_IN)
    rv = FN(I_LOGIN, Login_t)(s, CKU_USER, (CK_BYTE *) pin, strlen(pin));
    if (rv && rv != CKR_USER_ALREADY_LOGGED_IN) { res = (jint) rv; goto end; }

    // 3. Clé privée de même CKA_ID
    CK_ULONG keyClass = CKO_PRIVATE_KEY;
    CK_ATTRIBUTE keyTpl[] = {
        {CKA_CLASS, &keyClass, sizeof keyClass},
        {CKA_ID, id, idAttr.ulValueLen},
    };
    found = 0;
    rv = find_one(s, keyTpl, 2, &key, &found);
    if (rv) { res = (jint) rv; goto end; }
    if (!found) { res = ERR_KEY_NOT_FOUND; goto end; }

    // 4. RSA PKCS#1 v1.5 brut sur le DigestInfo fourni par Kotlin
    //    (la clé d'authentification CPS refuse CKM_SHA256_RSA_PKCS : CKR_KEY_TYPE_INCONSISTENT)
    CK_MECHANISM mech = {CKM_RSA_PKCS, NULL, 0};
    rv = FN(I_SIGNINIT, SignInit_t)(s, &mech, key);
    if (rv) { res = (jint) rv; goto end; }
    rv = FN(I_SIGN, Sign_t)(s, data, len, sig, sigLen);
    res = (jint) rv;

end:
    FN(I_CLOSESESSION, CloseSession_t)(s);
    return res;
}

JNIEXPORT jbyteArray JNICALL
Java_com_orisha_fsv_1library_SSV_signWithCertJNI(JNIEnv *env, jobject thiz,
                                                 jobject extraObject, jstring sesamIni,
                                                 jstring jpin, jstring jlabel,
                                                 jbyteArray jdata, jintArray jerr) {
    (void) thiz;
    jbyteArray out = NULL;
    jint err = bind_reader(env, extraObject, sesamIni);
    if (err == 0) err = load();

    if (err == 0) {
        const char *pin = (*env)->GetStringUTFChars(env, jpin, NULL);
        const char *label = (*env)->GetStringUTFChars(env, jlabel, NULL);
        jsize len = (*env)->GetArrayLength(env, jdata);
        jbyte *data = (*env)->GetByteArrayElements(env, jdata, NULL);

        CK_ULONG n = 0;
        CK_RV rv = FN(I_GETSLOTLIST, GetSlotList_t)(1, NULL, &n);
        err = rv ? (jint) rv : ERR_CERT_NOT_FOUND;
        if (!rv && n) {
            CK_SLOT_ID *slots = malloc(n * sizeof *slots);
            if (!slots) {
                err = ERR_MEMORY;
            } else if ((rv = FN(I_GETSLOTLIST, GetSlotList_t)(1, slots, &n))) {
                err = (jint) rv;
            } else {
                CK_BYTE sig[512];
                CK_ULONG sigLen = 0;
                for (CK_ULONG i = 0; i < n; i++) {
                    sigLen = sizeof sig;
                    err = sign_on_slot(slots[i], pin, label, (CK_BYTE *) data, (CK_ULONG) len, sig, &sigLen);
                    if (err != ERR_CERT_NOT_FOUND) break;
                }
                if (err == 0) {
                    out = (*env)->NewByteArray(env, (jsize) sigLen);
                    (*env)->SetByteArrayRegion(env, out, 0, (jsize) sigLen, (jbyte *) sig);
                }
            }
            free(slots);
        }

        (*env)->ReleaseByteArrayElements(env, jdata, data, JNI_ABORT);
        (*env)->ReleaseStringUTFChars(env, jlabel, label);
        (*env)->ReleaseStringUTFChars(env, jpin, pin);
    }

    (*env)->SetIntArrayRegion(env, jerr, 0, 1, &err);
    return out;
}
