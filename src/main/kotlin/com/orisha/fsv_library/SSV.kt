package com.orisha.fsv_library

import android.content.Context
import android.util.Base64
import android.util.Log
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.util.concurrent.CountDownLatch

class SSV {

    // ── Error codes ───────────────────────────────────────────────────────────
    private val ARGS_FORMAT_ERROR      = -1
    private val ARGS_MISSING           = -2
    private val GROUP_IN_MISSING       = -3
    private val GROUP_IN_UNEXPECTED    = -4
    private val WRITE_GROUP_ERROR      = -5
    private val ATTRIBUTE_WRITE_ERROR  = -6
    private val READ_GROUP_ERROR       = -7
    private val ATTRIBUTE_READ_ERROR   = -8
    private val GROUP_OUT_UNEXPECTED   = -9
    private val CHECKSUM_ERROR         = -10
    private val MEMORY_LEAK_ERROR      = -11
    private val ARGUMENT_TYPE_ERROR    = -12

    // ── State ─────────────────────────────────────────────────────────────────
    var sesamIniPath: String = ""
    var virtualCardPath: String = ""
    private lateinit var ctx: Context
    private var extraObjectProvider: (() -> Any)? = null
    private var pinCode: String = ""
    private var pinCodeTimeMark: Long = System.nanoTime()

    // ── Companion: constants + file utilities ─────────────────────────────────
    companion object {
        private const val AUTH_CERT_LABEL = "Certificat d'Authentification CPS"
        private val SHA256_DIGEST_INFO_PREFIX = byteArrayOf(
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86.toByte(), 0x48, 0x01,
            0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
        )

        init {
            try {
                System.loadLibrary("cps3_pkcs11")
                println("Library cps3_pkcs11 loaded successfully")
                System.loadLibrary("log4c")
                println("Library log4c loaded successfully")
                System.loadLibrary("mgc")
                println("Library mgc loaded successfully")
                System.loadLibrary("sedica")
                println("Library sedica loaded successfully")
                System.loadLibrary("utilCarte")
                println("Library utilCarte loaded successfully")
                System.loadLibrary("sgd")
                println("Library sgd loaded successfully")
                System.loadLibrary("smc")
                println("Library smc loaded successfully")
                System.loadLibrary("sms")
                println("Library sms loaded successfully")
                System.loadLibrary("js")
                println("Library js (sjs) loaded successfully")
                System.loadLibrary("cardReaderWrapper")
                println("Library cardReaderWrapper loaded successfully")
                System.loadLibrary("smartCardDriver")
                println("Library smartCardDriver loaded successfully")
                System.loadLibrary("ssv")
                println("Library ssv loaded successfully")
                System.loadLibrary("fsv-mobile")
                println("Library fsv-mobile loaded successfully")
            } catch (e: UnsatisfiedLinkError) {
                System.err.println("Failed to load Library: $e")
            }
            try {
                System.loadLibrary("fsv-auth")
                Log.i("SSV", "Library fsv-auth loaded successfully")
            } catch (e: UnsatisfiedLinkError) {
                Log.e("SSV", "Failed to load fsv-auth", e)
            }
        }

        private fun copyFile(inputStream: InputStream, outputStream: OutputStream) {
            val buffer = ByteArray(1024)
            var bytes: Int
            while (inputStream.read(buffer).also { bytes = it } != -1) {
                outputStream.write(buffer, 0, bytes)
            }
        }

        private fun copyFileFromAssets(context: Context, fileName: String): String {
            val destFile = File(context.filesDir, fileName)
            val parent = destFile.parentFile!!
            if (!parent.exists()) {
                if (parent.mkdirs()) {
                    println("Directory creation OK ${parent.absolutePath}")
                } else {
                    println("Directory creation KO ${parent.absolutePath}")
                }
            }
            var inputStream: InputStream? = null
            var outputStream: FileOutputStream? = null
            try {
                inputStream = context.assets.open(fileName)
                outputStream = FileOutputStream(destFile)
                copyFile(inputStream, outputStream)
                println("Copy OK ${destFile.absolutePath}")
            } catch (e: IOException) {
                Log.e("tag", "Failed to copy asset file: $fileName", e)
            } finally {
                try { inputStream?.close() } catch (_: IOException) {}
                try { outputStream?.close() } catch (_: IOException) {}
            }
            return parent.absolutePath
        }

        private fun listAllFiles(dirPath: String) {
            val files = File(dirPath).listFiles() ?: return
            for (file in files) {
                if (file.isFile) Log.d("Files", "File: ${file.name}")
                else if (file.isDirectory) Log.d("Files", "Directory: ${file.name}")
            }
        }

        private fun replaceStringInFile(filePath: String, searchString: String, replacementString: String) {
            try {
                val file = File(filePath)
                if (!file.exists()) {
                    Log.i("Files", "File not found: $filePath")
                    return
                }
                file.writeText(file.readText().replace(searchString, replacementString))
                Log.i("Files", "String '$searchString' replaced with '$replacementString' in '$filePath'")
            } catch (e: Exception) {
                Log.i("Files", "An error occurred: ${e.message}")
            }
        }
    }

    // ── Result data classes ───────────────────────────────────────────────────

    data class addOn_BooleanResult(
        val result: Boolean,
        val errorCode: Int,
        val errorLabel: String
    )

    data class addOn_StringResult(
        val result: String,
        val errorCode: Int,
        val errorLabel: String
    )

    // ── JNI declarations ──────────────────────────────────────────────────────

    private external fun initializeSSVJNI(extraObject: Any, sesamIniPath: String): Char
    private external fun terminateSSVJNI()
    private external fun stateChangedJNI(extraObject: Any, sesamIniPath: String, resourceName: String, state: Int): Char

    private external fun lireDroitsVitaleJNI(
        extraObject: Any, sesamIniPath: String, pinCode: String,
        outBuffer: Array<ByteArray>, outSize: IntArray
    ): Char

    private external fun lireCartePSJNI(
        extraObject: Any, sesamIniPath: String, sCPScode: String,
        outBuffer: Array<ByteArray>, outSize: IntArray
    ): Char

    private external fun lireConfigJNI(
        extraObject: Any, sesamIniPath: String,
        outBuffer: Array<ByteArray>, outSize: IntArray
    ): Char

    private external fun formaterFacturesJNI(
        extraObject: Any, sesamIniPath: String,
        cTypeFactures: Byte, cModeSecur: Byte, cTypeFlux: Byte,
        dataIn: ByteBuffer, dataInSize: Int,
        outBuffer: Array<ByteArray>, outSize: IntArray
    ): Char

    private external fun formaterLotJNI(
        extraObject: Any, sesamIniPath: String,
        dataInSize: Int,
        dataIn: ByteBuffer, numberOfOutputDataMemoryZones: Int,
        outBuffer: Array<ByteArray>, outSize: IntArray
    ): Char

    private external fun chiffrerFactureJNI(
        extraObject: Any, sesamIniPath: String,
        dataIn: ByteBuffer, dataInSize: Int,
        outBuffer: Array<ByteArray>, outSize: IntArray
    ): Char

    private external fun signerFactureVitaleJNI(
        extraObject: Any, sesamIniPath: String,
        dataInSize: Int, dataIn: ByteBuffer,
        outBuffer: Array<ByteArray>, outSize: IntArray
    ): Char

    private external fun calculerHashFactureAssureJNI(
        extraObject: Any, sesamIniPath: String, serialNumber: String,
        dataInSize: Int, dataIn: ByteBuffer,
        outBuffer: Array<ByteArray>, outSize: IntArray
    ): Char

    private external fun ajouterSignatureAssureFacture(
        extraObject: Any, sesamIniPath: String,
        dataInSize: Int, dataIn: ByteBuffer,
        outBuffer: Array<ByteArray>, outSize: IntArray
    ): Char

    private external fun signerFactureCPSJNI(
        extraObject: Any, sesamIniPath: String, sCPSCode: String,
        noSit: Byte, dataInSize: Int, dataIn: ByteBuffer,
        outBuffer: Array<ByteArray>, outSize: IntArray
    ): Char

    private external fun signerLotCPSJNI(
        extraObject: Any, sesamIniPath: String, CPxCode: String,
        noSit: Byte,
        numberOfInputDataMemoryZones: Int,
        dataInSize: Int,
        dataIn: ByteBuffer,
        numberOfOutputDataMemoryZones: Int,
        outBuffer: Array<ByteArray>, outSize: IntArray
    ): Char

    private external fun dataDigestJNI(
        extraObject: Any, sesamIniPath: String,
        dataIn: ByteBuffer, dataToHashSize: Int,
        outDigest: Array<ByteArray>, outSize: IntArray,
        outErrorCode: IntArray, outErrorLabel: Array<ByteArray>
    ): Char

    private external fun dataEncryptJNI(
        extraObject: Any, sesamIniPath: String, sCPSCode: String,
        dataIn: ByteBuffer, dataToEncryptSize: Int,
        outEncrypted: Array<ByteArray>, outSize: IntArray,
        outErrorCode: IntArray, outErrorLabel: Array<ByteArray>
    ): Char

    private external fun getCertificateJNI(
        extraObject: Any, sesamIniPath: String,
        withDN: Boolean, certificateName: String, certificateNameSize: Int,
        bufferCert: Array<ByteArray>, bufferDN: Array<ByteArray>,
        outCertSize: IntArray, outErrorCode: IntArray, outErrorLabel: Array<ByteArray>
    ): Char

    private external fun signWithCertJNI(
        extraObject: Any, sesamIniPath: String, pin: String, certLabel: String, data: ByteArray, outErrorCode: IntArray
    ): ByteArray?

    private external fun hasCardJNI(extraObject: Any, sesamIniPath: String, resourceName: String): Boolean

    private external fun isPinLoggedJNI(
        extraObject: Any, sesamIniPath: String,
        isPinLogged: BooleanArray, outErrorCode: IntArray, outErrorLabel: Array<ByteArray>
    ): Char

    private external fun loginCPxJNI(
        extraObject: Any, sesamIniPath: String, CPxCode: String,
        outErrorCode: IntArray, outErrorLabel: Array<ByteArray>
    ): Char

    private external fun logoutCPxJNI(
        extraObject: Any, sesamIniPath: String,
        outErrorCode: IntArray, outErrorLabel: Array<ByteArray>
    ): Char

    private external fun unblockCPxJNI(
        extraObject: Any, sesamIniPath: String,
        pukCode: String, newPin: String,
        outErrorCode: IntArray, outErrorLabel: Array<ByteArray>
    ): Char

    private external fun getCPxSerialNumberJNI(
        extraObject: Any, sesamIniPath: String,
        outSerial: Array<ByteArray>, outErrorCode: IntArray, outErrorLabel: Array<ByteArray>
    ): Char

    private external fun getCVSerialNumberJNI(
        extraObject: Any, sesamIniPath: String,
        outSerial: Array<ByteArray>
    ): Char

    private external fun getVersionFSVMobileJNI(
        extraObject: Any, sesamIniPath: String,
        outVersion: Array<ByteArray>
    ): Char

    private external fun getVitaleCardResourceNameJNI(): String
    private external fun getCPxCardResourceNameJNI(): String

    private external fun setLastErrorJNI(errorCode: Int, errorMessage: String, functionName: String)
    private external fun getLastErrorJNI(): String
    private external fun clearLastErrorJNI()
    private external fun getLastDetailedErrorJNI(
        outErrorCode: IntArray,
        outErrorLabel: Array<ByteArray>,
        outFunctionName: Array<ByteArray>
    ): Boolean

    // ── Internal helpers ──────────────────────────────────────────────────────

    internal fun getExtraObject(): Any {
        val provider = extraObjectProvider
        val obj = provider?.invoke()
        if (provider != null && obj != null) return obj
        throw IllegalStateException(
            "extraObjectProvider not set — call ssv.setExtraObjectProvider() before using SSV with Sensyl device"
        )
    }

    internal fun getSesamIniPathInternal(): String = "$sesamIniPath/sesam.ini"

    private fun checkPinCodeValidityTerm() {
        val expiry = pinCodeTimeMark + 14_400_000_000_000L // 4h in nanoseconds
        if (System.nanoTime() >= expiry) {
            setCodeCPS("")
        }
    }

    // ── Public API ────────────────────────────────────────────────────────────

    fun setExtraObjectProvider(provider: () -> Any) {
        extraObjectProvider = provider
    }

    fun initialize(context: Context) {
        ctx = context
        val reader = context.assets.open("config_files.txt").bufferedReader(Charsets.UTF_8)
        reader.use { br ->
            br.forEachLine { line ->
                val copiedPath = copyFileFromAssets(context, line)
                if (sesamIniPath.isEmpty()) {
                    sesamIniPath = copiedPath
                }
            }
        }
        virtualCardPath = "/1.40.14/adm/VirtualVitaleSCE.IN"
        val virtualFile = File(context.filesDir, virtualCardPath)
        if (virtualFile.exists()) virtualFile.delete()

        val packageName = ctx.packageName
        Log.i("myInit", "in SSV.initialize(), packageName = $packageName")
        replaceStringInFile(getSesamIniPathInternal(), "packageName", packageName)

        pinCodeTimeMark = System.nanoTime()
    }

    fun terminate() {
        val latch = CountDownLatch(1)
        FsvThreadManager.handler.post {
            terminateSSVJNI()
            latch.countDown()
        }
        latch.await()
        sesamIniPath = ""
        Log.i("myTerm", "in SSV.terminate(), called this.terminateSSVJNI()")
    }

    fun stateChanged(reader: String, state: Int) {
        FsvThreadManager.handler.post {
            stateChangedJNI(getExtraObject(), getSesamIniPathInternal(), if (reader == "cps") getCPxCardResourceNameJNI() else getVitaleCardResourceNameJNI(), state)
        }
    }

    fun setCodeCPS(newCPSCode: String) {
        if (newCPSCode != pinCode || newCPSCode.isEmpty()) {
            pinCodeTimeMark = System.nanoTime()
            pinCode = newCPSCode
        }
    }

    fun handleResponse(
        cr: Char,
        buffer: ByteBuffer,
        bufferSize: IntArray,
        callbackJava: (String?, ByteBuffer?) -> Int
    ) {
        val size = bufferSize[0]
        buffer.limit(size)
        if (cr.code != 0) {
            if (size == 0) {
                callbackJava(cr.code.toString(), null)
            }
            else {
                callbackJava(cr.code.toString(), buffer)
            }
        } else {
            callbackJava(null, buffer)
        }
    }

    // ── Async card operations ─────────────────────────────────────────────────

    fun lireDroitsVitale(callbackJava: (String?, ByteBuffer?) -> Int) {
        println("lireDroitsVitale start")
        checkPinCodeValidityTerm()
        FsvThreadManager.handler.post {
            val outBuffer = arrayOf(byteArrayOf(0))
            val outSize = intArrayOf(1)
            try {
                val cr = lireDroitsVitaleJNI(getExtraObject(), getSesamIniPathInternal(), pinCode, outBuffer, outSize)
                val result = ByteBuffer.wrap(outBuffer[0])
                handleResponse(cr, result, outSize, callbackJava)
            } catch (e: Exception) {
                callbackJava(e.message, null)
            }
            println("lireDroitsVitale end")
        }
    }

    fun lireCartePS(callbackJava: (String?, ByteBuffer?) -> Int) {
        checkPinCodeValidityTerm()
        FsvThreadManager.handler.post {
            val outBuffer = arrayOf(byteArrayOf(0))
            val outSize = intArrayOf(1)
            try {
                val cr = lireCartePSJNI(getExtraObject(), getSesamIniPathInternal(), pinCode, outBuffer, outSize)
                handleResponse(cr, ByteBuffer.wrap(outBuffer[0]), outSize, callbackJava)
            } catch (e: Exception) {
                callbackJava(e.message, null)
            }
        }
    }

    fun lireConfig(callbackJava: (String?, ByteBuffer?) -> Int) {
        FsvThreadManager.handler.post {
            val outBuffer = arrayOf(byteArrayOf(0))
            val outSize = intArrayOf(1)
            try {
                val cr = lireConfigJNI(getExtraObject(), getSesamIniPathInternal(), outBuffer, outSize)
                handleResponse(cr, ByteBuffer.wrap(outBuffer[0]), outSize, callbackJava)
            } catch (e: Exception) {
                callbackJava(e.message, null)
            }
        }
    }

    fun formaterFactures(
        cTypeFactures: Byte,
        cModeSecur: Byte,
        cTypeFlux: Byte,
        data: ByteArray,
        callbackJava: (String?, ByteBuffer?) -> Int
    ) {
        val inBuffer = SSVHelper.toByteBuffer(data)
        FsvThreadManager.handler.post {
            val outBuffer = arrayOf(byteArrayOf(0))
            val outSize = intArrayOf(1)
            try {
                val cr = formaterFacturesJNI(
                    getExtraObject(), getSesamIniPathInternal(),
                    cTypeFactures, cModeSecur, cTypeFlux,
                    inBuffer, inBuffer.capacity(), outBuffer, outSize
                )
                handleResponse(cr, ByteBuffer.wrap(outBuffer[0]), outSize, callbackJava)
            } catch (e: Exception) {
                callbackJava(e.message, null)
            }
        }
    }

    fun calculerHashFactureAssure(
        serialNumber: String,
        data: ByteArray,
        callbackJava: (String?, ByteBuffer?) -> Int
    ) {
        val inBuffer = SSVHelper.toByteBuffer(data)
        FsvThreadManager.handler.post {
            val outBuffer = arrayOf(byteArrayOf(0))
            val outSize = intArrayOf(1)
            try {
                val cr = calculerHashFactureAssureJNI(
                    getExtraObject(),
                    "$sesamIniPath/sesam.ini",
                    serialNumber,
                    inBuffer.capacity(), inBuffer, outBuffer, outSize
                )
                handleResponse(cr, ByteBuffer.wrap(outBuffer[0]), outSize, callbackJava)
            } catch (e: Exception) {
                callbackJava(e.message, null)
            }
        }
    }

    fun ajouterSignatureAssureFacture(
        data: ByteArray,
        callbackJava: (String?, ByteBuffer?) -> Int
    ) {
        val inBuffer = SSVHelper.toByteBuffer(data)
        FsvThreadManager.handler.post {
            val outBuffer = arrayOf(byteArrayOf(0))
            val outSize = intArrayOf(1)
            try {
                val cr = ajouterSignatureAssureFacture(
                    getExtraObject(),
                    "$sesamIniPath/sesam.ini",
                    inBuffer.capacity(), inBuffer, outBuffer, outSize
                )
                handleResponse(cr, ByteBuffer.wrap(outBuffer[0]), outSize, callbackJava)
            } catch (e: Exception) {
                callbackJava(e.message, null)
            }
        }
    }

    fun formaterLot(
        data: ByteArray,
        callbackJava: (String?, ByteBuffer?) -> Int
    ) {
        val inBuffer = SSVHelper.toByteBuffer(data)
        FsvThreadManager.handler.post {
            val outBuffer = arrayOf(byteArrayOf(0))
            val outSize = intArrayOf(1)
            try {
                val cr = formaterLotJNI(
                    getExtraObject(), getSesamIniPathInternal(),
                    inBuffer.capacity(), inBuffer, 1, outBuffer, outSize
                )
                handleResponse(cr, ByteBuffer.wrap(outBuffer[0]), outSize, callbackJava)
            } catch (e: Exception) {
                callbackJava(e.message, null)
            }
        }
    }

    fun signerLotCPS(
        CPxCode: String,
        noSit: Byte,
        data: ByteArray,
        callbackJava: (String?, ByteBuffer?) -> Int
    ) {
        val inBuffer = SSVHelper.toByteBuffer(data)
        checkPinCodeValidityTerm()
        FsvThreadManager.handler.post {
            val outBuffer = arrayOf(byteArrayOf(0))
            val outSize = intArrayOf(1)
            try {
                val cr = signerLotCPSJNI(
                    getExtraObject(), getSesamIniPathInternal(),
                    CPxCode, noSit,
                    1, inBuffer.capacity(), inBuffer, 1,
                    outBuffer, outSize
                )
                handleResponse(cr, ByteBuffer.wrap(outBuffer[0]), outSize, callbackJava)
            } catch (e: Exception) {
                callbackJava(e.message, null)
            }
        }
    }

    fun chiffrerFacture(
        data: ByteArray,
        callbackJava: (String?, ByteBuffer?) -> Int
    ) {
        val inBuffer = SSVHelper.toByteBuffer(data)
        FsvThreadManager.handler.post {
            val outBuffer = arrayOf(byteArrayOf(0))
            val outSize = intArrayOf(1)
            try {
                val cr = chiffrerFactureJNI(
                    getExtraObject(), getSesamIniPathInternal(),
                    inBuffer, inBuffer.capacity(), outBuffer, outSize
                )
                handleResponse(cr, ByteBuffer.wrap(outBuffer[0]), outSize, callbackJava)
            } catch (e: Exception) {
                callbackJava(e.message, null)
            }
        }
    }

    fun signerFactureCPS(
        noSit: Byte,
        data: ByteArray,
        callbackJava: (String?, ByteBuffer?) -> Int
    ) {
        val inBuffer = SSVHelper.toByteBuffer(data)
        checkPinCodeValidityTerm()
        FsvThreadManager.handler.post {
            val outBuffer = arrayOf(byteArrayOf(0))
            val outSize = intArrayOf(1)
            try {
                val cr = signerFactureCPSJNI(
                    getExtraObject(), getSesamIniPathInternal(),
                    pinCode, noSit, inBuffer.capacity(), inBuffer, outBuffer, outSize
                )
                handleResponse(cr, ByteBuffer.wrap(outBuffer[0]), outSize, callbackJava)
            } catch (e: Exception) {
                callbackJava(e.message, null)
            }
        }
    }

    fun signerFactureVitale(
        data: ByteArray,
        callbackJava: (String?, ByteBuffer?) -> Int
    ) {
        val inBuffer = SSVHelper.toByteBuffer(data)
        FsvThreadManager.handler.post {
            val outBuffer = arrayOf(byteArrayOf(0))
            val outSize = intArrayOf(1)
            try {
                val cr = signerFactureVitaleJNI(
                    getExtraObject(), getSesamIniPathInternal(),
                    inBuffer.capacity(), inBuffer, outBuffer, outSize
                )
                handleResponse(cr, ByteBuffer.wrap(outBuffer[0]), outSize, callbackJava)
            } catch (e: Exception) {
                callbackJava(e.message, null)
            }
        }
    }

    fun dataDigest(
        data: ByteArray,
        callbackJava: (String?, ByteBuffer?) -> Int
    ) {
        val inBuffer = SSVHelper.toByteBuffer(data)
        FsvThreadManager.handler.post {
            val outDigest = arrayOf(byteArrayOf(0))
            val outSize = intArrayOf(1)
            val outErrorCode = intArrayOf(0)
            val outErrorLabel = arrayOf(byteArrayOf(0))
            try {
                clearLastErrorJNI()
                val cr = dataDigestJNI(
                    getExtraObject(), getSesamIniPathInternal(),
                    inBuffer, inBuffer.capacity(),
                    outDigest, outSize, outErrorCode, outErrorLabel
                )
                val errCode = outErrorCode[0]
                val errLabel = String(outErrorLabel[0], StandardCharsets.US_ASCII)
                setLastErrorJNI(errCode, errLabel, "dataDigest")
                val json = JSONObject().put("digest", Base64.encodeToString(outDigest[0], Base64.NO_WRAP)).toString()
                val buffer = SSVHelper.toByteBuffer(json)
                handleResponse(cr, buffer, arrayOf(buffer.limit()).toIntArray(), callbackJava)
            } catch (e: Exception) {
                callbackJava(e.message, null)
            }
        }
    }

    fun dataEncrypt(
        data: ByteArray,
        callbackJava: (String?, ByteBuffer?) -> Int
    ) {
        val inBuffer = SSVHelper.toByteBuffer(data)
        checkPinCodeValidityTerm()
        FsvThreadManager.handler.post {
            val outEncrypted = arrayOf(byteArrayOf(0))
            val outSize = intArrayOf(1)
            val outErrorCode = intArrayOf(0)
            val outErrorLabel = arrayOf(byteArrayOf(0))
            try {
                clearLastErrorJNI()
                val cr = dataEncryptJNI(
                    getExtraObject(), getSesamIniPathInternal(), pinCode,
                    inBuffer, inBuffer.capacity(),
                    outEncrypted, outSize, outErrorCode, outErrorLabel
                )
                val errCode = outErrorCode[0]
                val errLabel = String(outErrorLabel[0], StandardCharsets.US_ASCII)
                setLastErrorJNI(errCode, errLabel, "dataEncrypt")
                val json = JSONObject().put("encrypted_data", Base64.encodeToString(outEncrypted[0], Base64.NO_WRAP)).toString()
                val buffer = SSVHelper.toByteBuffer(json)
                handleResponse(cr, buffer, arrayOf(buffer.limit()).toIntArray(), callbackJava)
            } catch (e: Exception) {
                callbackJava(e.message, null)
            }
        }
    }

    fun getCertificate(
        label: String,
        with_dn: Boolean,
        callbackJava: (String?, ByteBuffer?) -> Int
    ) {
        checkPinCodeValidityTerm()
        FsvThreadManager.handler.post {
            val bufferCert = arrayOf(byteArrayOf(0))
            val bufferDN = arrayOf(byteArrayOf(0))
            val outCertSize = intArrayOf(1)
            val outErrorCode = intArrayOf(0)
            val outErrorLabel = arrayOf(byteArrayOf(0))
            try {
                clearLastErrorJNI()
                val cr = getCertificateJNI(
                    getExtraObject(), getSesamIniPathInternal(),
                    with_dn, label, label.length,
                    bufferCert, bufferDN, outCertSize, outErrorCode, outErrorLabel
                )
                val errCode = outErrorCode[0]
                val errLabel = String(outErrorLabel[0], StandardCharsets.US_ASCII)
                setLastErrorJNI(errCode, errLabel, "getCertificate")
                val json = JSONObject().put("value", Base64.encodeToString(bufferCert[0], Base64.NO_WRAP))
                if (with_dn) {
                    json.put("dn", String(bufferDN[0], Charsets.UTF_8))
                }
                val buffer = SSVHelper.toByteBuffer(json.toString())
                handleResponse(cr, buffer, arrayOf(buffer.limit()).toIntArray(), callbackJava)
            } catch (e: Exception) {
                callbackJava(e.message, null)
            }
        }
    }

    /** SHA256withRSA (PKCS#1 v1.5) avec la clé du certificat d'authentification CPS. */
    fun signAuth(
        data: ByteArray,
        callbackJava: (String?, ByteBuffer?) -> Int
    ) {
        checkPinCodeValidityTerm()
        FsvThreadManager.handler.post {
            try {
                clearLastErrorJNI()
                val outErrorCode = intArrayOf(0)
                // DigestInfo SHA-256 (PKCS#1 v1.5) : signé en CKM_RSA_PKCS = SHA256withRSA
                val digestInfo = SHA256_DIGEST_INFO_PREFIX +
                    java.security.MessageDigest.getInstance("SHA-256").digest(data)
                val sig = signWithCertJNI(
                    getExtraObject(), getSesamIniPathInternal(),
                    pinCode, AUTH_CERT_LABEL, digestInfo, outErrorCode
                )
                if (sig == null) {
                    val code = outErrorCode[0]
                    setLastErrorJNI(code, "PKCS11 0x%X".format(code), "signAuth")
                    callbackJava(code.toString(), null)
                } else {
                    val json = JSONObject().put("encrypted_data", Base64.encodeToString(sig, Base64.NO_WRAP)).toString()
                    val buffer = SSVHelper.toByteBuffer(json)
                    handleResponse(0.toChar(), buffer, intArrayOf(buffer.limit()), callbackJava)
                }
            } catch (e: Exception) {
                callbackJava(e.message, null)
            }
        }
    }

    // ── Synchronous addOn helpers ─────────────────────────────────────────────

    private fun addOn_hasCard(resourceName: String): addOn_BooleanResult {
        val latch = CountDownLatch(1)
        var hasCard = false
        FsvThreadManager.handler.post {
            hasCard = hasCardJNI(getExtraObject(), getSesamIniPathInternal(), resourceName)
            latch.countDown()
        }
        latch.await()
        return addOn_BooleanResult(hasCard, 0, "")
    }

    fun addOn_hasCardCPS(): addOn_BooleanResult = addOn_hasCard(getCPxCardResourceNameJNI())
    fun addOn_hasCardVitale(): addOn_BooleanResult = addOn_hasCard(getVitaleCardResourceNameJNI())

    fun addOn_getCVSerialNumber(): addOn_StringResult {
        val outSerial = arrayOf(byteArrayOf(0))
        val latch = CountDownLatch(1)
        var cr = '\u0000'
        FsvThreadManager.handler.post {
            cr = getCVSerialNumberJNI(getExtraObject(), getSesamIniPathInternal(), outSerial)
            latch.countDown()
        }
        latch.await()
        val result = String(outSerial[0], StandardCharsets.US_ASCII)
        return addOn_StringResult(result, cr.code, "")
    }

    fun addOn_getVersionFSVMobile(): addOn_StringResult {
        val outVersion = arrayOf(byteArrayOf(0))
        val latch = CountDownLatch(1)
        var cr = '\u0000'
        FsvThreadManager.handler.post {
            cr = getVersionFSVMobileJNI(getExtraObject(), getSesamIniPathInternal(), outVersion)
            latch.countDown()
        }
        latch.await()
        val result = String(outVersion[0], StandardCharsets.US_ASCII)
        return addOn_StringResult(result, cr.code, "")
    }

    fun addOn_getSerialCardCPx(): addOn_StringResult {
        val outSerial = arrayOf(byteArrayOf(0))
        val outErrorCode = intArrayOf(0)
        val outErrorLabel = arrayOf(byteArrayOf(0))
        val latch = CountDownLatch(1)
        var cr = '\u0000'
        FsvThreadManager.handler.post {
            cr = getCPxSerialNumberJNI(getExtraObject(), getSesamIniPathInternal(), outSerial, outErrorCode, outErrorLabel)
            latch.countDown()
        }
        latch.await()
        val result = String(outSerial[0], StandardCharsets.US_ASCII)
        val errCode = outErrorCode[0]
        val errLabel = String(outErrorLabel[0], StandardCharsets.US_ASCII)
        return addOn_StringResult(result, errCode, errLabel)
    }

    fun addOn_isPinLogged(): addOn_BooleanResult {
        val isPinLoggedArr = booleanArrayOf(false)
        val outErrorCode = intArrayOf(0)
        val outErrorLabel = arrayOf(byteArrayOf(0))
        val latch = CountDownLatch(1)
        var cr = '\u0000'
        var isPinLogged = false
        FsvThreadManager.handler.post {
            clearLastErrorJNI()
            cr = isPinLoggedJNI(getExtraObject(), getSesamIniPathInternal(), isPinLoggedArr, outErrorCode, outErrorLabel)
            val errCode = outErrorCode[0]
            val errLabel = String(outErrorLabel[0], StandardCharsets.US_ASCII)
            setLastErrorJNI(errCode, errLabel, "addOn_isPinLogged")
            isPinLogged = if (cr.code != 0) false else isPinLoggedArr[0]
            latch.countDown()
        }
        latch.await()
        return addOn_BooleanResult(isPinLogged, outErrorCode[0], String(outErrorLabel[0], StandardCharsets.US_ASCII))
    }

    fun addOn_loginCPx(CPxCode: String): addOn_BooleanResult {
        val outErrorCode = intArrayOf(0)
        val outErrorLabel = arrayOf(byteArrayOf(0))
        val latch = CountDownLatch(1)
        var cr = '\u0000'
        var success = false
        FsvThreadManager.handler.post {
            clearLastErrorJNI()
            cr = loginCPxJNI(getExtraObject(), getSesamIniPathInternal(), CPxCode, outErrorCode, outErrorLabel)
            val errCode = outErrorCode[0]
            val errLabel = String(outErrorLabel[0], StandardCharsets.UTF_8)
            setLastErrorJNI(errCode, errLabel, "addOn_loginCPx")
            success = (cr.code == 0)
            latch.countDown()
        }
        latch.await()
        return addOn_BooleanResult(success, outErrorCode[0], String(outErrorLabel[0], StandardCharsets.UTF_8))
    }

    fun addOn_logoutCPx(): Boolean {
        val outErrorCode = intArrayOf(0)
        val outErrorLabel = arrayOf(byteArrayOf(0))
        val latch = CountDownLatch(1)
        var success = false
        FsvThreadManager.handler.post {
            clearLastErrorJNI()
            val cr = logoutCPxJNI(getExtraObject(), getSesamIniPathInternal(), outErrorCode, outErrorLabel)
            val errCode = outErrorCode[0]
            val errLabel = String(outErrorLabel[0], StandardCharsets.US_ASCII)
            setLastErrorJNI(errCode, errLabel, "addOn_logoutCPx")
            success = (cr.code == 0)
            latch.countDown()
        }
        latch.await()
        return success
    }

    fun addOn_unblockCPx(pukCode: String, newPin: String): addOn_BooleanResult {
        val outErrorCode = intArrayOf(0)
        val outErrorLabel = arrayOf(byteArrayOf(0))
        val latch = CountDownLatch(1)
        var cr = '\u0000'
        var success = false
        FsvThreadManager.handler.post {
            clearLastErrorJNI()
            cr = unblockCPxJNI(getExtraObject(), getSesamIniPathInternal(), pukCode, newPin, outErrorCode, outErrorLabel)
            val errCode = outErrorCode[0]
            val errLabel = String(outErrorLabel[0], StandardCharsets.UTF_8)
            setLastErrorJNI(errCode, errLabel, "addOn_unblockCPx")
            success = (cr.code == 0)
            latch.countDown()
        }
        latch.await()
        return addOn_BooleanResult(success, outErrorCode[0], String(outErrorLabel[0], StandardCharsets.UTF_8))
    }

    fun addOn_getLastError(): addOn_StringResult {
        val outErrorCode = intArrayOf(0)
        val outErrorLabel = arrayOf(byteArrayOf(0))
        val outFunctionName = arrayOf(byteArrayOf(0))
        return if (getLastDetailedErrorJNI(outErrorCode, outErrorLabel, outFunctionName)) {
            val funcName = String(outFunctionName[0], StandardCharsets.US_ASCII)
            val errCode = outErrorCode[0]
            val errLabel = String(outErrorLabel[0], StandardCharsets.US_ASCII)
            addOn_StringResult(funcName, errCode, errLabel)
        } else {
            addOn_StringResult("No error", 0, "")
        }
    }

    fun addOn_setVirtualVitaleCard(bytes: ByteArray): Boolean {
        return try {
            SSVHelper.writeFile(bytes, ctx, virtualCardPath)
            true
        } catch (_: Exception) {
            true
        }
    }

    fun addOn_hasVirtualVitaleCard(): Boolean {
        return try {
            File(ctx.filesDir, virtualCardPath).exists()
        } catch (_: Exception) {
            false
        }
    }

    fun addOn_removeVirtualVitaleCard(): Boolean {
        return try {
            val file = File(ctx.filesDir, virtualCardPath)
            if (file.exists()) file.delete()
            true
        } catch (_: Exception) {
            true
        }
    }
}
