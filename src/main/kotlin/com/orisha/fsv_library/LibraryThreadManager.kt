package com.orisha.fsv_library

import android.os.Handler
import android.os.HandlerThread

internal object FsvThreadManager {

    private val handlerThread: HandlerThread = HandlerThread("FsvThreadManager").also { it.start() }
    val handler: Handler = Handler(handlerThread.looper)

    fun cleanup() {
        handlerThread.quitSafely()
    }
}
