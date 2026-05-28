package com.orisha.fsv_library

import android.content.Context
import org.json.JSONArray
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.ByteBuffer

internal object SSVHelper {

    private fun encodeLength(length: Int): Pair<ByteArray, Int> = when {
        length < 128 -> Pair(byteArrayOf(length.toByte()), 1)
        length <= 0xFF -> Pair(byteArrayOf(0x81.toByte(), length.toByte()), 2)
        length <= 0xFFFF -> {
            val buf = ByteBuffer.allocate(3)
            buf.put(0x82.toByte())
            buf.putShort(length.toShort())
            Pair(buf.array(), 3)
        }
        length <= 0xFFFFFF -> {
            val buf = ByteBuffer.allocate(4)
            buf.put(0x83.toByte())
            buf.put((length shr 16).toByte())
            buf.put((length shr 8).toByte())
            buf.put(length.toByte())
            Pair(buf.array(), 4)
        }
        else -> {
            val buf = ByteBuffer.allocate(5)
            buf.put(0x84.toByte())
            buf.putInt(length)
            Pair(buf.array(), 5)
        }
    }

    private fun parseJson(json: String): ByteArray {
        val array = JSONArray(json)
        var result = ByteArray(0)
        for (i in 0 until array.length()) {
            val obj = array.getJSONObject(i)
            val id = obj.getInt("id")
            result += ByteBuffer.allocate(2).putShort(id.toShort()).array()

            val content = obj.getJSONObject("content")
            var fieldsData = ByteArray(0)
            var totalSize = 0

            val iter = content.keys()
            while (iter.hasNext()) {
                val key = iter.next()
                val value = content.getString(key)

                val valueBytes: ByteArray
                val valueSize: Int

                if(key.isEmpty()) {
                    valueSize = 1
                    valueBytes = byteArrayOf(0)
                } else {
                    val raw = value.toByteArray(Charsets.UTF_8)
                    valueSize = raw.size
                    valueBytes = raw
                }
                val (lengthBytes, lengthByteCount) = encodeLength(valueSize)
                fieldsData += lengthBytes
                fieldsData += valueBytes
                totalSize += valueSize + lengthByteCount
            }
            result += encodeLength(totalSize).first + fieldsData
        }
        return result
    }

    fun toByteBuffer(data: String): ByteBuffer {
        val bytes = try {
            parseJson(data)
        } catch (e: Exception) {
            data.toByteArray(Charsets.UTF_8)
        }
        val buf = ByteBuffer.allocateDirect(bytes.size)
        buf.put(bytes)
        buf.flip()
        return buf
    }

    fun toByteBuffer(data: ByteArray): ByteBuffer {
        val buf = ByteBuffer.allocateDirect(data.size)
        buf.put(data)
        buf.flip()
        return buf
    }

    fun writeFile(data: ByteArray, context: Context, filename: String) {
        val file = File(context.filesDir, filename)
        var fos: FileOutputStream? = null
        try {
            fos = FileOutputStream(file)
            fos.write(data)
        } catch (e: IOException) {
            // silent
        } finally {
            fos?.close()
        }
    }
}
