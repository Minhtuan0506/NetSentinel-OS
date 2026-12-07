package com.lanwan.sentinel.engine.dpi

import java.io.BufferedOutputStream
import java.io.Closeable
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Standard Libpcap (.pcap) binary capture writer using LINKTYPE_RAW (101 = Raw IPv4).
 * Captured files can be opened directly in Wireshark / tcpdump.
 * Enforces capture size cap and free-disk headroom so long sessions never exhaust device storage.
 */
class PcapWriter(
    val outputFile: File,
    val maxCaptureBytes: Long = MAX_CAPTURE_BYTES,
    val minFreeBytes: Long = MIN_FREE_BYTES
) : Closeable {

    private val stream: BufferedOutputStream
    private val recordHeaderBuf: ByteBuffer = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN)
    private var frameBuf: ByteArray = ByteArray(2048)

    @Volatile
    private var closed: Boolean = false

    @Volatile
    var limitReached: Boolean = false
        private set

    @Volatile
    var failed: Boolean = false
        private set

    @Volatile
    var packetCount: Long = 0
        private set

    @Volatile
    var byteCount: Long = 0
        private set

    private var totalBytesWritten: Long = 0L

    init {
        outputFile.parentFile?.mkdirs()
        val bos = BufferedOutputStream(FileOutputStream(outputFile))
        try {
            stream = bos
            writeGlobalHeader()
        } catch (t: Throwable) {
            closed = true
            failed = true
            runCatching { bos.close() }
            throw t
        }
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
        totalBytesWritten = 24L
    }

    @Synchronized
    fun writePacket(rawIpPacket: ByteArray, length: Int = rawIpPacket.size, timestampMs: Long = System.currentTimeMillis()) {
        if (closed || failed || limitReached || length <= 0 || length > rawIpPacket.size) return

        val inclLen = minOf(length, 65535)
        val recordTotal = 16L + inclLen

        // Enforce max capture file size cap
        if (maxCaptureBytes > 0L && totalBytesWritten + recordTotal > maxCaptureBytes) {
            limitReached = true
            flushSafe()
            return
        }

        // Enforce minimum free disk space headroom (check on packet 0 and every 32 packets)
        if (minFreeBytes > 0L && (packetCount == 0L || (packetCount and 31L) == 0L)) {
            val freeDir = outputFile.parentFile ?: outputFile
            val usable = runCatching { freeDir.usableSpace }.getOrDefault(Long.MAX_VALUE)
            if (usable < minFreeBytes) {
                limitReached = true
                flushSafe()
                return
            }
        }

        try {
            val safeTs = timestampMs.coerceAtLeast(0L)
            val sec = (safeTs / 1000L).toInt()
            val usec = ((safeTs % 1000L) * 1000L).toInt()
            recordHeaderBuf.clear()
            recordHeaderBuf.putInt(sec)
            recordHeaderBuf.putInt(usec)
            recordHeaderBuf.putInt(inclLen)
            recordHeaderBuf.putInt(length)

            val frameSize = 16 + inclLen
            if (frameBuf.size < frameSize) {
                frameBuf = ByteArray(frameSize)
            }
            System.arraycopy(recordHeaderBuf.array(), 0, frameBuf, 0, 16)
            System.arraycopy(rawIpPacket, 0, frameBuf, 16, inclLen)

            // Single contiguous write so Wireshark never encounters a half-written record
            stream.write(frameBuf, 0, frameSize)
            packetCount++
            byteCount += inclLen
            totalBytesWritten += recordTotal
        } catch (_: IOException) {
            failed = true
        } catch (_: Exception) {
            failed = true
        }
    }

    @Synchronized
    fun flushSafe() {
        if (closed || failed) return
        try {
            stream.flush()
        } catch (_: Exception) {
            failed = true
        }
    }

    @Synchronized
    fun flush() = flushSafe()

    @Synchronized
    override fun close() {
        if (closed) return
        closed = true
        try {
            if (!failed) stream.flush()
            stream.close()
        } catch (_: Exception) {
        }
    }

    companion object {
        const val LINKTYPE_RAW_IP = 101
        const val MAX_CAPTURE_BYTES = 64L * 1024L * 1024L
        const val MIN_FREE_BYTES = 32L * 1024L * 1024L
    }
}
