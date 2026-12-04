package com.lanwan.sentinel.engine.dpi

import java.io.BufferedOutputStream
import java.io.Closeable
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Standard Libpcap (.pcap) binary capture writer using LINKTYPE_RAW (101 = Raw IPv4).
 * Captured files can be opened directly in Wireshark / tcpdump.
 */
class PcapWriter(val outputFile: File) : Closeable {

    private val stream: BufferedOutputStream
    @Volatile
    private var closed: Boolean = false
    @Volatile
    var packetCount: Long = 0
        private set
    @Volatile
    var byteCount: Long = 0
        private set

    init {
        outputFile.parentFile?.mkdirs()
        stream = BufferedOutputStream(FileOutputStream(outputFile))
        writeGlobalHeader()
    }

    private fun writeGlobalHeader() {
        val hdr = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN)
        hdr.putInt(0xa1b2c3d4.toInt()) // Magic number (microsecond resolution)
        hdr.putShort(2)                 // Major version
        hdr.putShort(4)                 // Minor version
        hdr.putInt(0)                   // GMT to local correction
        hdr.putInt(0)                   // Accuracy of timestamps
        hdr.putInt(65535)               // Snaplen
        hdr.putInt(LINKTYPE_RAW_IP)     // Network link-layer type (101 = Raw IP)
        stream.write(hdr.array())
        stream.flush()
    }

    @Synchronized
    fun writePacket(rawIpPacket: ByteArray, length: Int = rawIpPacket.size, timestampMs: Long = System.currentTimeMillis()) {
        if (closed || length <= 0 || length > rawIpPacket.size) return
        runCatching {
            val inclLen = minOf(length, 65535)
            val sec = (timestampMs / 1000L).toInt()
            val usec = ((timestampMs % 1000L) * 1000L).toInt()
            val rec = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN)
            rec.putInt(sec)
            rec.putInt(usec)
            rec.putInt(inclLen)
            rec.putInt(length)
            stream.write(rec.array())
            stream.write(rawIpPacket, 0, inclLen)
            packetCount++
            byteCount += inclLen
        }
    }

    @Synchronized
    fun flush() {
        if (closed) return
        runCatching { stream.flush() }
    }

    @Synchronized
    override fun close() {
        if (closed) return
        closed = true
        try {
            stream.flush()
            stream.close()
        } catch (_: Exception) {
        }
    }

    companion object {
        const val LINKTYPE_RAW_IP = 101
    }
}
