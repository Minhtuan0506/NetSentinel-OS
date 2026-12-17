package com.lanwan.sentinel.engine.dpi

import android.content.Context
import android.os.storage.StorageManager
import java.io.BufferedOutputStream
import java.io.Closeable
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.util.ArrayDeque
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Standard Libpcap (.pcap) binary capture writer using LINKTYPE_RAW (101 = Raw IP).
 * Non-blocking packet hot path: enqueues frames onto a bounded async ring queue drained
 * by a dedicated background writer thread so TUN/NIO I/O never stalls on disk writes.
 */
class PcapWriter @JvmOverloads constructor(
    val outputFile: File,
    val maxCaptureBytes: Long = MAX_CAPTURE_BYTES,
    val minFreeBytes: Long = MIN_FREE_BYTES,
    private val availableBytesProvider: ((File) -> Long)? = null,
    private val onLimitReached: (() -> Unit)? = null
) : Closeable {

    private class QueuedFrame(
        val data: ByteArray,
        val origLen: Int,
        val timestampMs: Long
    )

    private val stream: BufferedOutputStream
    private val recordHeaderBuf: ByteBuffer = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN)
    private var frameBuf: ByteArray = ByteArray(2048)

    private val queueLock = Object()
    private val queue = ArrayDeque<QueuedFrame>(MAX_QUEUE_FRAMES)
    private var flushRequestedSeq: Long = 0L
    private var flushCompletedSeq: Long = 0L
    private val writerThread: Thread

    private var accountedBytes: Long = 0L
    private var enqueuedPackets: Long = 0L

    @Volatile
    private var cachedFreeBytes: Long = Long.MAX_VALUE

    @Volatile
    private var closed: Boolean = false

    @Volatile
    var limitReached: Boolean = false
        private set

    private val limitNotified = AtomicBoolean(false)

    @Volatile
    var failed: Boolean = false
        private set

    @Volatile
    var packetCount: Long = 0
        private set

    @Volatile
    var byteCount: Long = 0
        private set

    @Volatile
    var droppedCount: Long = 0
        private set

    private var totalBytesWritten: Long = 0L

    init {
        outputFile.parentFile?.mkdirs()
        val bos = BufferedOutputStream(FileOutputStream(outputFile))
        try {
            stream = bos
            writeGlobalHeader()
            accountedBytes = 24L
            if (minFreeBytes > 0L) {
                cachedFreeBytes = queryAvailableBytes()
            }
            writerThread = Thread({ writerLoop() }, "NetSentinel-PcapWriter").apply {
                isDaemon = true
                start()
            }
        } catch (t: Throwable) {
            closed = true
            failed = true
            runCatching { bos.close() }
            throw t
        }
    }

    private fun queryAvailableBytes(): Long {
        val dir = outputFile.parentFile ?: outputFile
        availableBytesProvider?.let { provider ->
            return runCatching { provider(dir) }.getOrDefault(Long.MAX_VALUE)
        }
        return runCatching { Files.getFileStore(dir.toPath()).usableSpace }.getOrDefault(Long.MAX_VALUE)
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

    fun writePacket(rawIpPacket: ByteArray, length: Int = rawIpPacket.size, timestampMs: Long = System.currentTimeMillis()) {
        if (closed || failed || limitReached || length <= 0 || length > rawIpPacket.size) return

        val inclLen = minOf(length, 65535)
        val recordTotal = 16L + inclLen
        var triggerLimitCallback = false

        synchronized(queueLock) {
            if (closed || failed || limitReached) return

            if (maxCaptureBytes > 0L && accountedBytes + recordTotal > maxCaptureBytes) {
                limitReached = true
                triggerLimitCallback = limitNotified.compareAndSet(false, true)
                flushRequestedSeq++
                queueLock.notifyAll()
            } else if (minFreeBytes > 0L && enqueuedPackets == 0L && cachedFreeBytes < minFreeBytes) {
                limitReached = true
                triggerLimitCallback = limitNotified.compareAndSet(false, true)
                flushRequestedSeq++
                queueLock.notifyAll()
            } else if (queue.size >= MAX_QUEUE_FRAMES) {
                droppedCount++
                return
            } else {
                val copy = rawIpPacket.copyOfRange(0, inclLen)
                queue.addLast(QueuedFrame(copy, length, timestampMs.coerceAtLeast(0L)))
                enqueuedPackets++
                packetCount = enqueuedPackets
                byteCount += inclLen
                accountedBytes += recordTotal
                queueLock.notifyAll()
                return
            }
        }

        if (triggerLimitCallback) {
            runCatching { onLimitReached?.invoke() }
        }
    }

    private fun writerLoop() {
        var checkCounter = 0L
        while (true) {
            val frame: QueuedFrame?
            var targetFlushSeq = 0L
            synchronized(queueLock) {
                while (queue.isEmpty() && flushCompletedSeq >= flushRequestedSeq && !closed && !failed) {
                    runCatching { queueLock.wait(250L) }
                }
                frame = queue.pollFirst()
                targetFlushSeq = flushRequestedSeq
                if (frame == null && (closed || failed) && flushCompletedSeq >= targetFlushSeq) {
                    return
                }
            }

            if (frame != null && !failed) {
                if (minFreeBytes > 0L && (checkCounter and 31L) == 0L) {
                    val freeNow = queryAvailableBytes()
                    cachedFreeBytes = freeNow
                    if (freeNow < minFreeBytes) {
                        var fireLimit = false
                        synchronized(queueLock) {
                            limitReached = true
                            val droppedBytes = frame.data.size.toLong() + queue.sumOf { it.data.size.toLong() }
                            val droppedFrames = 1L + queue.size.toLong()
                            packetCount = (packetCount - droppedFrames).coerceAtLeast(0L)
                            byteCount = (byteCount - droppedBytes).coerceAtLeast(0L)
                            queue.clear()
                            flushRequestedSeq++
                            fireLimit = limitNotified.compareAndSet(false, true)
                        }
                        runCatching { stream.flush() }
                        if (fireLimit) {
                            runCatching { onLimitReached?.invoke() }
                        }
                        continue
                    }
                }
                checkCounter++

                if (maxCaptureBytes <= 0L || totalBytesWritten + 16L + frame.data.size <= maxCaptureBytes) {
                    writeFrameToDisk(frame)
                } else {
                    var fireLimit = false
                    synchronized(queueLock) {
                        limitReached = true
                        val droppedBytes = frame.data.size.toLong() + queue.sumOf { it.data.size.toLong() }
                        val droppedFrames = 1L + queue.size.toLong()
                        packetCount = (packetCount - droppedFrames).coerceAtLeast(0L)
                        byteCount = (byteCount - droppedBytes).coerceAtLeast(0L)
                        queue.clear()
                        fireLimit = limitNotified.compareAndSet(false, true)
                    }
                    if (fireLimit) {
                        runCatching { onLimitReached?.invoke() }
                    }
                }
            }

            val shouldFlushNow: Boolean
            synchronized(queueLock) {
                shouldFlushNow = queue.isEmpty() && flushCompletedSeq < targetFlushSeq
            }
            if (shouldFlushNow) {
                try {
                    if (!failed) stream.flush()
                } catch (_: Exception) {
                    failed = true
                }
                synchronized(queueLock) {
                    if (targetFlushSeq > flushCompletedSeq) {
                        flushCompletedSeq = targetFlushSeq
                    }
                    queueLock.notifyAll()
                }
            }
        }
    }

    private fun writeFrameToDisk(frame: QueuedFrame) {
        val inclLen = frame.data.size
        val recordTotal = 16L + inclLen
        try {
            val sec = (frame.timestampMs / 1000L).toInt()
            val usec = ((frame.timestampMs % 1000L) * 1000L).toInt()
            recordHeaderBuf.clear()
            recordHeaderBuf.putInt(sec)
            recordHeaderBuf.putInt(usec)
            recordHeaderBuf.putInt(inclLen)
            recordHeaderBuf.putInt(frame.origLen)

            val frameSize = 16 + inclLen
            if (frameBuf.size < frameSize) {
                frameBuf = ByteArray(frameSize)
            }
            System.arraycopy(recordHeaderBuf.array(), 0, frameBuf, 0, 16)
            System.arraycopy(frame.data, 0, frameBuf, 16, inclLen)

            // Single contiguous write so Wireshark never encounters a half-written record
            stream.write(frameBuf, 0, frameSize)
            totalBytesWritten += recordTotal
        } catch (_: IOException) {
            failed = true
            synchronized(queueLock) {
                packetCount = (packetCount - 1L).coerceAtLeast(0L)
                byteCount = (byteCount - inclLen.toLong()).coerceAtLeast(0L)
            }
        } catch (_: Exception) {
            failed = true
            synchronized(queueLock) {
                packetCount = (packetCount - 1L).coerceAtLeast(0L)
                byteCount = (byteCount - inclLen.toLong()).coerceAtLeast(0L)
            }
        }
    }

    fun flushSafe() {
        if (closed || failed) return
        val targetSeq: Long
        synchronized(queueLock) {
            if (closed || failed) return
            flushRequestedSeq++
            targetSeq = flushRequestedSeq
            queueLock.notifyAll()
            val deadlineNs = System.nanoTime() + FLUSH_WAIT_TIMEOUT_NS
            while (!closed && !failed && flushCompletedSeq < targetSeq) {
                val remMs = ((deadlineNs - System.nanoTime()) / 1_000_000L).coerceAtLeast(1L)
                if (System.nanoTime() >= deadlineNs) break
                runCatching { queueLock.wait(minOf(remMs, 100L)) }
            }
        }
    }

    fun flush() = flushSafe()

    override fun close() {
        synchronized(queueLock) {
            if (closed) return
            closed = true
            flushRequestedSeq++
            queueLock.notifyAll()
        }
        runCatching {
            if (Thread.currentThread() !== writerThread) {
                writerThread.join(2_000L)
            }
        }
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
        private const val MAX_QUEUE_FRAMES = 512
        private const val FLUSH_WAIT_TIMEOUT_NS = 2_000_000_000L

        fun fromContext(
            context: Context?,
            outputFile: File,
            maxCaptureBytes: Long = MAX_CAPTURE_BYTES,
            minFreeBytes: Long = MIN_FREE_BYTES,
            onLimitReached: (() -> Unit)? = null
        ): PcapWriter {
            val provider: ((File) -> Long)? = if (context != null) {
                { dir -> queryAllocatableBytes(context, dir) }
            } else {
                null
            }
            return PcapWriter(
                outputFile = outputFile,
                maxCaptureBytes = maxCaptureBytes,
                minFreeBytes = minFreeBytes,
                availableBytesProvider = provider,
                onLimitReached = onLimitReached
            )
        }

        internal fun queryAllocatableBytes(context: Context, dir: File): Long {
            val sm = runCatching { context.getSystemService(StorageManager::class.java) }.getOrNull()
            if (sm != null) {
                val allocatable = runCatching {
                    val uuid = sm.getUuidForPath(dir)
                    sm.getAllocatableBytes(uuid)
                }.getOrNull()
                if (allocatable != null) return allocatable
            }
            return runCatching { Files.getFileStore(dir.toPath()).usableSpace }.getOrDefault(Long.MAX_VALUE)
        }
    }
}
