package com.lanwan.sentinel.engine.dpi

import java.io.ByteArrayOutputStream
import java.util.ArrayDeque
import java.util.TreeMap
import kotlin.math.abs
import kotlin.math.ceil

enum class TcpSessionState {
    CONNECTING,
    ESTABLISHED,
    CLOSE_WAIT,
    UPSTREAM_FIN_SENT,
    LAST_ACK,
    CLOSING,
    CLOSED
}

sealed class TcpRetransmitDecision {
    object None : TcpRetransmitDecision()
    data class Retransmit(val packet: ByteArray) : TcpRetransmitDecision()
    object ResetSession : TcpRetransmitDecision()
}

data class TcpUnackedSegment(
    val seqStart: Long,
    val seqEnd: Long,
    var packet: ByteArray,
    val firstSentAtMs: Long,
    var lastSentAtMs: Long,
    var retries: Int = 0
)

data class ClientSegmentResult(
    val packetsToTun: List<ByteArray> = emptyList(),
    val completedInitialDpiPayload: ByteArray? = null,
    val blocked: Boolean = false,
    val closeSession: Boolean = false,
    val shutdownOutputNow: Boolean = false,
    val hasOutboundData: Boolean = false
)

data class DrainStepResult(
    val wroteBytes: Int = 0,
    val socketFull: Boolean = false,
    val writeError: Boolean = false,
    val windowUpdateAck: ByteArray? = null,
    val shutdownOutput: Boolean = false,
    val moreToWrite: Boolean = false
)

/**
 * 100% pure-Kotlin TCP session state machine (zero Android dependencies) implementing:
 * - C1/D1 Zero-Window state consistency, immediate 0-byte Zero-Window Probe ACKs, and ordered window-update ACKs
 * - C2/D2 180ms Initial DPI Reassembly deadline, bounded 16-segment OOO TreeMap reassembly, OOO FIN guard, and FIN backpressure
 * - C5 Small-frame unacked throttle without eviction (64 segments), full half-close (UPSTREAM_FIN_SENT / 60s),
 *   RFC 7323 Window Scale (shift = 4), and RFC 6298 Karn/Jacobson adaptive RTO.
 */
class TcpSessionStateMachine(
    val isIpv6: Boolean = false,
    val srcIpBytes: ByteArray = ByteArray(4),
    val srcPort: Int = 0,
    val dstIpBytes: ByteArray = ByteArray(4),
    val dstPort: Int = 0,
    initialClientSeq: Long,
    initialServerSeq: Long,
    initialClientWindow: Int = 65535,
    val clientMss: Int = TCP_MSS,
    clientWindowScaleShift: Int? = null,
    val outboundQueueCapacity: Int = OUTBOUND_QUEUE_CAPACITY,
    val createdAtMs: Long = 0L,
    maxOutboundBytesOverride: Int? = null
) {
    var state: TcpSessionState = TcpSessionState.CONNECTING
        private set

    var clientSeqUnwrapped: Long = initialClientSeq and 0xFFFFFFFFL
        private set

    val clientSeq: Long
        get() = clientSeqUnwrapped and 0xFFFFFFFFL

    val nextExpectedClientSeq: Long
        get() = clientSeq

    val initialServerSeq: Long = initialServerSeq and 0xFFFFFFFFL

    var serverSeq: Long = initialServerSeq and 0xFFFFFFFFL
        private set

    var clientAckNum: Long = initialServerSeq and 0xFFFFFFFFL
        private set

    var clientWindowRaw: Int = initialClientWindow.coerceIn(0, 65535)
        private set

    val windowScaleNegotiated: Boolean = clientWindowScaleShift != null
    val peerWindowScaleShift: Int = (clientWindowScaleShift ?: 0).coerceIn(0, 14)
    val localWindowScaleShift: Int = if (windowScaleNegotiated) DEFAULT_WINDOW_SCALE_SHIFT else 0
    val localMss: Int = if (isIpv6) TCP_MSS_IPV6 else TCP_MSS
    val maxOutboundBytes: Int = (maxOutboundBytesOverride ?: if (outboundQueueCapacity == OUTBOUND_QUEUE_CAPACITY) {
        DEFAULT_MAX_OUTBOUND_BYTES
    } else {
        maxOf(outboundQueueCapacity * localMss, 4096)
    }).coerceAtLeast(4096)

    @Volatile
    var zeroWindowAdvertised: Boolean = false
        private set

    @Volatile
    var dpiInspected: Boolean = false
        private set

    var dpiHoldStartedAtMs: Long = -1L
        private set

    var finPending: Boolean = false
        private set

    var clientFinReceived: Boolean = false
        private set

    var upstreamEofReceived: Boolean = false
        private set

    var lastActiveMs: Long = createdAtMs
        private set

    var halfCloseStartedAtMs: Long = -1L
        private set

    var srttMs: Double = INITIAL_SRTT_MS
        private set

    var rttvarMs: Double = INITIAL_RTTVAR_MS
        private set

    var rtoMs: Long = INITIAL_RTO_MS
        private set

    private var hasRttSample: Boolean = false

    private val unackedQueue = ArrayDeque<TcpUnackedSegment>()
    private val outboundQueue = ArrayDeque<ByteArray>()
    private var outboundQueuedBytes: Int = 0
    private var maxAdvertisedRightEdgeUnwrapped: Long = -1L
    private val oooBuffer = TreeMap<Long, ByteArray>()
    private var oooBufferedBytes: Int = 0
    private var deferredClientFinSeqUnwrapped: Long? = null
    private var pendingOverflowBytes: ByteArray? = null
    private val dpiBuffer = ByteArrayOutputStream(minOf(DpiInspector.MAX_TCP_DPI_BUFFER_BYTES, 2048))

    fun effectiveClientWindow(): Long =
        if (windowScaleNegotiated) {
            clientWindowRaw.toLong() shl peerWindowScaleShift
        } else {
            clientWindowRaw.toLong()
        }

    fun unackedCount(): Int = unackedQueue.size

    fun oooCount(): Int = oooBuffer.size

    fun outboundQueueSize(): Int = outboundQueue.size

    fun outboundQueuedBytes(): Int = outboundQueuedBytes

    fun nextRetransmitAtMs(): Long? = unackedQueue.peekFirst()?.let { it.lastSentAtMs + rtoMs }

    fun nextIdleExpiryAtMs(): Long = when (state) {
        TcpSessionState.CONNECTING -> createdAtMs + CONNECTING_TIMEOUT_MS
        TcpSessionState.CLOSED -> if (!hasOutboundDataPending()) lastActiveMs else lastActiveMs + HALF_CLOSE_IDLE_TIMEOUT_MS
        TcpSessionState.UPSTREAM_FIN_SENT -> lastActiveMs + HALF_CLOSE_IDLE_TIMEOUT_MS
        else -> lastActiveMs + TCP_IDLE_TIMEOUT_MS
    }

    fun isConnectTimedOut(nowMs: Long): Boolean =
        state == TcpSessionState.CONNECTING && (nowMs - createdAtMs) >= CONNECTING_TIMEOUT_MS

    fun pendingOverflowBytesSize(): Int = pendingOverflowBytes?.size ?: 0

    fun hasOutboundDataPending(): Boolean = outboundQueue.isNotEmpty() || pendingOverflowBytes != null

    fun peekOldestUnackedSeqStart(): Long? = unackedQueue.peekFirst()?.seqStart

    fun peekOldestUnackedPacket(): ByteArray? = unackedQueue.peekFirst()?.packet

    fun inFlightBytes(): Long {
        val diff = (serverSeq - clientAckNum) and 0xFFFFFFFFL
        return if (diff > 0x7FFFFFFFL) 0L else diff
    }

    fun shouldThrottleUpstreamRead(): Boolean =
        inFlightBytes() >= effectiveClientWindow() || unackedQueue.size >= MAX_UNACKED_SEGMENTS

    fun isDuplicateConnectingSyn(synSeqNum: Long): Boolean {
        if (state != TcpSessionState.CONNECTING) return false
        val expectedNext = (synSeqNum + 1L) and 0xFFFFFFFFL
        return expectedNext == clientSeq
    }

    fun isRetransmittedInitialSynAfterSynAck(synSeqNum: Long): Boolean {
        if (state != TcpSessionState.ESTABLISHED) return false
        val expectedNext = (synSeqNum + 1L) and 0xFFFFFFFFL
        return expectedNext == clientSeq &&
            serverSeq == ((initialServerSeq + 1L) and 0xFFFFFFFFL) &&
            clientAckNum == initialServerSeq
    }

    fun advertisedWindowForQueue(
        queuedCount: Int = outboundQueue.size,
        capacity: Int = outboundQueueCapacity
    ): Int {
        val freeSlots = (capacity - queuedCount).coerceAtLeast(0)
        return if (freeSlots <= ZERO_WINDOW_FREE_SLOTS_THRESHOLD) {
            0
        } else {
            minOf(65535, freeSlots * localMss)
        }
    }

    private fun hasPositiveWindowBudget(): Boolean {
        val freeSlots = (outboundQueueCapacity - outboundQueue.size).coerceAtLeast(0)
        val slotThreshold = if (outboundQueueCapacity > ZERO_WINDOW_FREE_SLOTS_THRESHOLD) ZERO_WINDOW_FREE_SLOTS_THRESHOLD else 0
        val freeBytes = (maxOutboundBytes - outboundQueuedBytes).coerceAtLeast(0)
        val byteZeroThreshold = minOf(maxOutboundBytes / 4, ZERO_WINDOW_FREE_SLOTS_THRESHOLD * localMss)
        return pendingOverflowBytes == null && freeSlots > slotThreshold && freeBytes > byteZeroThreshold
    }

    private fun canEnqueueOutbound(byteLen: Int): Boolean =
        outboundQueue.size < outboundQueueCapacity &&
            pendingOverflowBytes == null &&
            (outboundQueuedBytes + byteLen <= maxOutboundBytes || outboundQueue.isEmpty())

    private fun prepareHeaderWindow(forceZero: Boolean = false): Int {
        if (forceZero || pendingOverflowBytes != null || !hasPositiveWindowBudget()) {
            zeroWindowAdvertised = true
            return 0
        }
        val freeBytes = (maxOutboundBytes - outboundQueuedBytes).coerceAtLeast(0)
        val maxWinBytes = if (windowScaleNegotiated && localWindowScaleShift > 0) {
            65535L shl localWindowScaleShift
        } else {
            65535L
        }
        var targetBytes = freeBytes.toLong().coerceIn(1L, maxWinBytes)
        if (maxAdvertisedRightEdgeUnwrapped >= 0L && !zeroWindowAdvertised) {
            val minNeeded = maxAdvertisedRightEdgeUnwrapped - clientSeqUnwrapped
            if (minNeeded > targetBytes) {
                targetBytes = minOf(maxWinBytes, minNeeded)
            }
        }
        val headerWin = if (windowScaleNegotiated && localWindowScaleShift > 0) {
            val step = 1L shl localWindowScaleShift
            ((targetBytes + step - 1L) ushr localWindowScaleShift).toInt().coerceIn(1, 65535)
        } else {
            targetBytes.toInt().coerceIn(1, 65535)
        }
        val effectiveBytes = if (windowScaleNegotiated && localWindowScaleShift > 0) {
            headerWin.toLong() shl localWindowScaleShift
        } else {
            headerWin.toLong()
        }
        val newRightEdge = clientSeqUnwrapped + effectiveBytes
        if (maxAdvertisedRightEdgeUnwrapped < 0L || newRightEdge > maxAdvertisedRightEdgeUnwrapped) {
            maxAdvertisedRightEdgeUnwrapped = newRightEdge
        }
        return headerWin
    }

    fun onUpstreamConnected(nowMs: Long, ipId: Int = 0): ByteArray? {
        if (state != TcpSessionState.CONNECTING) return null
        lastActiveMs = nowMs
        // RFC 7323 §2.2: SYN and SYN-ACK Window field is NEVER scaled
        val freeBytes = (maxOutboundBytes - outboundQueuedBytes).coerceAtLeast(0)
        val unscaledWin = minOf(65535, freeBytes)
        maxAdvertisedRightEdgeUnwrapped = clientSeqUnwrapped + unscaledWin.toLong()
        val pkt = buildTcpPacket(
            seqNum = serverSeq,
            ackNum = clientSeq,
            flags = PacketCodec.TCP_SYN or PacketCodec.TCP_ACK,
            windowSize = unscaledWin,
            mssOption = localMss,
            windowScaleOption = if (windowScaleNegotiated) localWindowScaleShift else null,
            ipId = ipId
        )
        val start = serverSeq
        serverSeq = (serverSeq + 1L) and 0xFFFFFFFFL
        state = TcpSessionState.ESTABLISHED
        unackedQueue.addLast(TcpUnackedSegment(start, serverSeq, pkt, firstSentAtMs = nowMs, lastSentAtMs = nowMs))
        return pkt
    }

    fun onClientAck(ackNum: Long, windowSize: Int, nowMs: Long = 0L): Boolean {
        clientWindowRaw = windowSize.coerceIn(0, 65535)
        val normAck = ackNum and 0xFFFFFFFFL
        if (isSeqAfter(normAck, clientAckNum) && isSeqAtOrAfter(serverSeq, normAck)) {
            clientAckNum = normAck
            var rttCandidate: TcpUnackedSegment? = null
            while (unackedQueue.isNotEmpty() && isSeqAtOrAfter(clientAckNum, unackedQueue.peekFirst()!!.seqEnd)) {
                val ackedSeg = unackedQueue.removeFirst()
                // Karn's Algorithm + RFC 6298: sample at most ONCE per cumulative ACK on highest non-retransmitted segment
                if (ackedSeg.retries == 0 && nowMs > 0L && nowMs >= ackedSeg.firstSentAtMs) {
                    rttCandidate = ackedSeg
                }
            }
            if (rttCandidate != null) {
                updateRttEstimator((nowMs - rttCandidate.firstSentAtMs).coerceAtLeast(1L).toDouble())
            }
        }
        if ((state == TcpSessionState.LAST_ACK || state == TcpSessionState.CLOSING) && clientAckNum == serverSeq) {
            state = TcpSessionState.CLOSED
            unackedQueue.clear()
            return true
        }
        return false
    }

    private fun updateRttEstimator(sampleRttMs: Double) {
        if (!hasRttSample) {
            hasRttSample = true
            srttMs = sampleRttMs
            rttvarMs = sampleRttMs / 2.0
        } else {
            rttvarMs = 0.75 * rttvarMs + 0.25 * abs(srttMs - sampleRttMs)
            srttMs = 0.875 * srttMs + 0.125 * sampleRttMs
        }
        val computed = ceil(srttMs + maxOf(10.0, 4.0 * rttvarMs)).toLong()
        rtoMs = computed.coerceIn(MIN_RTO_MS, MAX_RTO_MS)
    }

    fun onClientSegment(
        seqNum: Long,
        ackNum: Long,
        flags: Int,
        windowSize: Int,
        payload: ByteArray,
        nowMs: Long,
        isBlockedEvaluator: ((ByteArray) -> Boolean)? = null,
        ipId: Int = 0
    ): ClientSegmentResult {
        lastActiveMs = nowMs

        if (state == TcpSessionState.CONNECTING || state == TcpSessionState.CLOSED) {
            return ClientSegmentResult(
                closeSession = state == TcpSessionState.CLOSED && !hasOutboundDataPending(),
                hasOutboundData = hasOutboundDataPending()
            )
        }

        if ((flags and PacketCodec.TCP_ACK) != 0) {
            if (onClientAck(ackNum, windowSize, nowMs)) {
                return ClientSegmentResult(
                    closeSession = !hasOutboundDataPending(),
                    hasOutboundData = hasOutboundDataPending()
                )
            }
        }

        val isFin = (flags and PacketCodec.TCP_FIN) != 0
        val packetsOut = mutableListOf<ByteArray>()
        var completedDpi: ByteArray? = null
        var shutdownNow = false

        if (payload.isEmpty()) {
            if (!isFin) {
                // C1/D1: Any 0-byte Zero-Window Probe (while zeroWindowAdvertised OR seq == expectedClientSeq - 1)
                // MUST ALWAYS receive an immediate ACK with the current advertised window.
                val prevSeq = (clientSeq - 1L) and 0xFFFFFFFFL
                if (zeroWindowAdvertised || (seqNum and 0xFFFFFFFFL) == prevSeq) {
                    packetsOut += emitAckPacket(ipId)
                }
                return ClientSegmentResult(
                    packetsToTun = packetsOut,
                    hasOutboundData = hasOutboundDataPending()
                )
            }
        } else {
            val segSeqUnwrapped = unwrapClientSeq(seqNum)
            val segEndUnwrapped = segSeqUnwrapped + payload.size.toLong()

            // 1-byte TCP keepalive / Zero-Window Probe at clientSeq - 1: ACK without feeding probe byte to upstream
            if (payload.size == 1 && segSeqUnwrapped == clientSeqUnwrapped - 1L) {
                packetsOut += emitAckPacket(ipId)
                return ClientSegmentResult(
                    packetsToTun = packetsOut,
                    hasOutboundData = hasOutboundDataPending()
                )
            }

            // Duplicate / already-acknowledged segment
            if (segEndUnwrapped <= clientSeqUnwrapped) {
                packetsOut += emitAckPacket(ipId)
                return ClientSegmentResult(
                    packetsToTun = packetsOut,
                    hasOutboundData = hasOutboundDataPending()
                )
            }

            if (segSeqUnwrapped > clientSeqUnwrapped) {
                // Out-of-order segment: store in bounded 16-segment TreeMap
                val distance = segSeqUnwrapped - clientSeqUnwrapped
                if (distance <= MAX_OOO_BYTES * 2L) {
                    val inserted = insertOooSegment(segSeqUnwrapped, payload)
                    if (isFin && inserted) {
                        deferredClientFinSeqUnwrapped = segEndUnwrapped
                    }
                }
                packetsOut += emitAckPacket(ipId)
                return ClientSegmentResult(
                    packetsToTun = packetsOut,
                    hasOutboundData = hasOutboundDataPending()
                )
            }

            // In-order segment (or partially overlapping at clientSeqUnwrapped)
            // Peek contiguous OOO bytes WITHOUT polling oooBuffer until acceptance/capacity is verified!
            val trimOffset = (clientSeqUnwrapped - segSeqUnwrapped).toInt()
            val inOrderSlice = if (trimOffset == 0) payload else payload.copyOfRange(trimOffset, payload.size)
            val contiguous = buildContiguousPreview(inOrderSlice, clientSeqUnwrapped)
            val previewEndSeqUnwrapped = clientSeqUnwrapped + contiguous.size.toLong()

            if (!dpiInspected) {
                if (dpiBuffer.size() == 0) {
                    dpiHoldStartedAtMs = nowMs
                }
                val combined = ByteArray(dpiBuffer.size() + contiguous.size)
                if (dpiBuffer.size() > 0) {
                    System.arraycopy(dpiBuffer.toByteArray(), 0, combined, 0, dpiBuffer.size())
                }
                System.arraycopy(contiguous, 0, combined, dpiBuffer.size(), contiguous.size)
                val inspectLen = minOf(combined.size, DpiInspector.MAX_TCP_DPI_BUFFER_BYTES)
                val complete = combined.size >= DpiInspector.MAX_TCP_DPI_BUFFER_BYTES ||
                    DpiInspector.isTcpInitialPayloadComplete(combined, inspectLen, dstPort = dstPort)

                if (!complete) {
                    dpiBuffer.write(contiguous)
                    consumeOooUpTo(previewEndSeqUnwrapped)
                    clientSeqUnwrapped = previewEndSeqUnwrapped
                    if (isFin || deferredClientFinSeqUnwrapped != null) {
                        val finTarget = if (isFin) segEndUnwrapped else deferredClientFinSeqUnwrapped!!
                        if (finTarget == clientSeqUnwrapped) {
                            // Client FIN completes initial hold immediately
                            dpiBuffer.reset()
                            dpiInspected = true
                            dpiHoldStartedAtMs = -1L
                            completedDpi = combined
                            if (isBlockedEvaluator?.invoke(combined) == true) {
                                return ClientSegmentResult(
                                    completedInitialDpiPayload = combined,
                                    blocked = true,
                                    closeSession = true
                                )
                            }
                            enqueueOrHoldOverflow(combined)
                            val finRes = processInOrderFin(ipId)
                            packetsOut += finRes.first
                            shutdownNow = finRes.second
                            return ClientSegmentResult(
                                packetsToTun = packetsOut,
                                completedInitialDpiPayload = completedDpi,
                                shutdownOutputNow = shutdownNow,
                                closeSession = state == TcpSessionState.CLOSED && !hasOutboundDataPending(),
                                hasOutboundData = hasOutboundDataPending()
                            )
                        } else if (isFin) {
                            deferredClientFinSeqUnwrapped = finTarget
                        }
                    }
                    packetsOut += emitAckPacket(ipId)
                    return ClientSegmentResult(
                        packetsToTun = packetsOut,
                        hasOutboundData = hasOutboundDataPending()
                    )
                }

                if (isBlockedEvaluator?.invoke(combined) == true) {
                    dpiBuffer.reset()
                    dpiInspected = true
                    dpiHoldStartedAtMs = -1L
                    return ClientSegmentResult(
                        completedInitialDpiPayload = combined,
                        blocked = true,
                        closeSession = true
                    )
                }
                dpiBuffer.reset()
                dpiInspected = true
                dpiHoldStartedAtMs = -1L
                completedDpi = combined
                consumeOooUpTo(previewEndSeqUnwrapped)
                clientSeqUnwrapped = previewEndSeqUnwrapped
                enqueueOrHoldOverflow(combined)
            } else {
                // Post-DPI payload: inspect & check capacity BEFORE consuming oooBuffer or advancing clientSeq
                val finOnSegment = isFin || (deferredClientFinSeqUnwrapped == previewEndSeqUnwrapped)
                if (isBlockedEvaluator?.invoke(contiguous) == true) {
                    return ClientSegmentResult(
                        blocked = true,
                        closeSession = true,
                        hasOutboundData = hasOutboundDataPending()
                    )
                }
                if (canEnqueueOutbound(contiguous.size)) {
                    consumeOooUpTo(previewEndSeqUnwrapped)
                    outboundQueue.addLast(contiguous)
                    outboundQueuedBytes += contiguous.size
                    clientSeqUnwrapped = previewEndSeqUnwrapped
                } else if (finOnSegment) {
                    // C2 FIN Backpressure: preserve final payload in pendingOverflowBytes instead of dropping
                    consumeOooUpTo(previewEndSeqUnwrapped)
                    appendPendingOverflow(contiguous)
                    clientSeqUnwrapped = previewEndSeqUnwrapped
                    finPending = true
                    zeroWindowAdvertised = true
                } else {
                    // Queue full & no FIN: preserve oooBuffer, advertise Zero-Window and do NOT advance clientSeq
                    packetsOut += emitAckPacket(ipId, forceZeroWindow = true)
                    return ClientSegmentResult(
                        packetsToTun = packetsOut,
                        hasOutboundData = hasOutboundDataPending()
                    )
                }
            }
        }

        // Check FIN handling (either from this segment or previously deferred OOO FIN now matching clientSeq)
        val candidateFinSeqUnwrapped = if (isFin) {
            unwrapClientSeq(seqNum) + payload.size.toLong()
        } else {
            deferredClientFinSeqUnwrapped
        }

        if (candidateFinSeqUnwrapped != null) {
            if (candidateFinSeqUnwrapped != clientSeqUnwrapped) {
                if (candidateFinSeqUnwrapped > clientSeqUnwrapped &&
                    candidateFinSeqUnwrapped - clientSeqUnwrapped <= MAX_OOO_BYTES * 2L
                ) {
                    deferredClientFinSeqUnwrapped = candidateFinSeqUnwrapped
                }
                packetsOut += emitAckPacket(ipId)
                return ClientSegmentResult(
                    packetsToTun = packetsOut,
                    completedInitialDpiPayload = completedDpi,
                    hasOutboundData = hasOutboundDataPending()
                )
            }

            // Exact in-order FIN: flush any held initial DPI bytes if still uninspected
            if (!dpiInspected && dpiBuffer.size() > 0) {
                val partial = dpiBuffer.toByteArray()
                dpiBuffer.reset()
                dpiInspected = true
                dpiHoldStartedAtMs = -1L
                completedDpi = partial
                if (isBlockedEvaluator?.invoke(partial) == true) {
                    return ClientSegmentResult(
                        completedInitialDpiPayload = partial,
                        blocked = true,
                        closeSession = true
                    )
                }
                enqueueOrHoldOverflow(partial)
            } else if (!dpiInspected) {
                dpiInspected = true
                dpiHoldStartedAtMs = -1L
            }

            val finRes = processInOrderFin(ipId)
            packetsOut += finRes.first
            shutdownNow = finRes.second
            return ClientSegmentResult(
                packetsToTun = packetsOut,
                completedInitialDpiPayload = completedDpi,
                shutdownOutputNow = shutdownNow,
                closeSession = state == TcpSessionState.CLOSED && !hasOutboundDataPending(),
                hasOutboundData = hasOutboundDataPending()
            )
        }

        packetsOut += emitAckPacket(ipId)
        return ClientSegmentResult(
            packetsToTun = packetsOut,
            completedInitialDpiPayload = completedDpi,
            hasOutboundData = hasOutboundDataPending()
        )
    }

    private fun processInOrderFin(ipId: Int): Pair<ByteArray, Boolean> {
        deferredClientFinSeqUnwrapped = null
        if (!clientFinReceived) {
            clientSeqUnwrapped += 1L
            clientFinReceived = true
        }
        val hasBufferedOutbound = hasOutboundDataPending()
        if (hasBufferedOutbound) {
            finPending = true
        }
        state = when (state) {
            TcpSessionState.UPSTREAM_FIN_SENT ->
                if (isSeqAtOrAfter(clientAckNum, serverSeq)) TcpSessionState.CLOSED else TcpSessionState.CLOSING
            TcpSessionState.ESTABLISHED -> TcpSessionState.CLOSE_WAIT
            else -> state
        }
        val ackPkt = emitAckPacket(ipId)
        return ackPkt to !hasBufferedOutbound
    }

    fun checkInitialDpiTimeout(nowMs: Long): ByteArray? {
        if (dpiInspected || dpiHoldStartedAtMs <= 0L) return null
        if (nowMs - dpiHoldStartedAtMs < INITIAL_DPI_HOLD_MS) return null
        val flushed = dpiBuffer.toByteArray()
        dpiBuffer.reset()
        dpiInspected = true
        dpiHoldStartedAtMs = -1L
        return flushed
    }

    fun enqueueOrHoldOverflow(data: ByteArray): Boolean {
        if (data.isEmpty()) return true
        return if (canEnqueueOutbound(data.size)) {
            outboundQueue.addLast(data)
            outboundQueuedBytes += data.size
            true
        } else {
            appendPendingOverflow(data)
            zeroWindowAdvertised = true
            false
        }
    }

    private fun appendPendingOverflow(data: ByteArray) {
        if (data.isEmpty()) return
        val existing = pendingOverflowBytes
        pendingOverflowBytes = if (existing == null) {
            data
        } else {
            ByteArray(existing.size + data.size).also { combined ->
                System.arraycopy(existing, 0, combined, 0, existing.size)
                System.arraycopy(data, 0, combined, existing.size, data.size)
            }
        }
    }

    fun drainOneOutboundChunk(
        nowMs: Long,
        ipId: Int = 0,
        onWrite: (ByteArray) -> Int
    ): DrainStepResult {
        promoteOverflowIfSpace()
        val head = outboundQueue.peekFirst()
        if (head == null) {
            val shouldShutdown = if (finPending) {
                finPending = false
                true
            } else {
                false
            }
            return DrainStepResult(shutdownOutput = shouldShutdown, moreToWrite = false)
        }

        val written = onWrite(head)
        if (written < 0) {
            return DrainStepResult(wroteBytes = 0, writeError = true, moreToWrite = false)
        }
        if (written == 0) {
            return DrainStepResult(wroteBytes = 0, socketFull = true, moreToWrite = true)
        }
        lastActiveMs = nowMs

        if (written < head.size) {
            outboundQueue.removeFirst()
            outboundQueue.addFirst(head.copyOfRange(written, head.size))
            outboundQueuedBytes = (outboundQueuedBytes - written).coerceAtLeast(0)
            return DrainStepResult(wroteBytes = written, moreToWrite = true)
        }

        outboundQueue.removeFirst()
        outboundQueuedBytes = (outboundQueuedBytes - head.size).coerceAtLeast(0)
        promoteOverflowIfSpace()

        var reopenAck: ByteArray? = null
        if (zeroWindowAdvertised && hasPositiveWindowBudget()) {
            zeroWindowAdvertised = false
            maxAdvertisedRightEdgeUnwrapped = -1L
            reopenAck = emitAckPacket(ipId)
        }

        val more = hasOutboundDataPending()
        val shouldShutdown = if (!more && finPending) {
            finPending = false
            true
        } else {
            false
        }
        return DrainStepResult(
            wroteBytes = written,
            windowUpdateAck = reopenAck,
            shutdownOutput = shouldShutdown,
            moreToWrite = more
        )
    }

    private fun promoteOverflowIfSpace() {
        val pending = pendingOverflowBytes ?: return
        if (outboundQueue.size < outboundQueueCapacity &&
            (outboundQueuedBytes + pending.size <= maxOutboundBytes || outboundQueue.isEmpty())
        ) {
            outboundQueue.addLast(pending)
            outboundQueuedBytes += pending.size
            pendingOverflowBytes = null
        }
    }

    fun maxUpstreamSegmentBytes(): Int = minOf(localMss, clientMss.coerceAtLeast(MIN_TCP_MSS))

    fun onUpstreamDataSegments(
        data: ByteArray,
        offset: Int = 0,
        length: Int = data.size,
        nowMs: Long,
        ipIdProvider: () -> Int = { 0 }
    ): List<ByteArray> {
        if (length <= 0 || state == TcpSessionState.CLOSED) return emptyList()
        val maxSeg = maxUpstreamSegmentBytes()
        if (length <= maxSeg) {
            return listOfNotNull(onUpstreamData(data, offset, length, nowMs, ipIdProvider()))
        }
        val packets = ArrayList<ByteArray>((length + maxSeg - 1) / maxSeg)
        var pos = offset
        val end = offset + length
        while (pos < end) {
            val chunkLen = minOf(maxSeg, end - pos)
            val pkt = onUpstreamData(data, pos, chunkLen, nowMs, ipIdProvider()) ?: break
            packets += pkt
            pos += chunkLen
        }
        return packets
    }

    fun onUpstreamData(
        data: ByteArray,
        offset: Int = 0,
        length: Int = data.size,
        nowMs: Long,
        ipId: Int = 0
    ): ByteArray? {
        if (length <= 0 || state == TcpSessionState.CLOSED) return null
        lastActiveMs = nowMs
        val win = prepareHeaderWindow()
        val start = serverSeq
        val pkt = buildTcpPacket(
            seqNum = start,
            ackNum = clientSeq,
            flags = PacketCodec.TCP_PSH or PacketCodec.TCP_ACK,
            windowSize = win,
            payload = data,
            payloadOffset = offset,
            payloadLen = length,
            ipId = ipId
        )
        serverSeq = (start + length.toLong()) and 0xFFFFFFFFL
        unackedQueue.addLast(TcpUnackedSegment(start, serverSeq, pkt, firstSentAtMs = nowMs, lastSentAtMs = nowMs))
        return pkt
    }

    fun onUpstreamEof(nowMs: Long, ipId: Int = 0): ByteArray? {
        if (upstreamEofReceived || state == TcpSessionState.CLOSED) return null
        upstreamEofReceived = true
        lastActiveMs = nowMs
        halfCloseStartedAtMs = nowMs
        val win = prepareHeaderWindow()
        val start = serverSeq
        val pkt = buildTcpPacket(
            seqNum = start,
            ackNum = clientSeq,
            flags = PacketCodec.TCP_FIN or PacketCodec.TCP_ACK,
            windowSize = win,
            ipId = ipId
        )
        serverSeq = (start + 1L) and 0xFFFFFFFFL
        state = if (clientFinReceived || state == TcpSessionState.CLOSE_WAIT) {
            TcpSessionState.LAST_ACK
        } else {
            TcpSessionState.UPSTREAM_FIN_SENT
        }
        unackedQueue.addLast(TcpUnackedSegment(start, serverSeq, pkt, firstSentAtMs = nowMs, lastSentAtMs = nowMs))
        return pkt
    }

    fun buildRstPacket(ipId: Int = 0): ByteArray = buildTcpPacket(
        seqNum = serverSeq,
        ackNum = clientSeq,
        flags = PacketCodec.TCP_RST or PacketCodec.TCP_ACK,
        windowSize = 0,
        ipId = ipId
    )

    fun checkRetransmission(nowMs: Long): TcpRetransmitDecision {
        val oldest = unackedQueue.peekFirst() ?: return TcpRetransmitDecision.None
        if (nowMs - oldest.lastSentAtMs < rtoMs) return TcpRetransmitDecision.None
        if (oldest.retries >= MAX_RETRANSMITS) {
            unackedQueue.clear()
            state = TcpSessionState.CLOSED
            return TcpRetransmitDecision.ResetSession
        }
        oldest.retries++
        oldest.lastSentAtMs = nowMs
        rtoMs = (rtoMs * 2L).coerceIn(MIN_RTO_MS, MAX_RTO_MS)
        val refreshed = refreshRetransmitPacket(oldest.packet)
        oldest.packet = refreshed
        return TcpRetransmitDecision.Retransmit(refreshed)
    }

    private fun refreshRetransmitPacket(original: ByteArray): ByteArray {
        val pkt = original.copyOf()
        val tcpOff = if (isIpv6) 40 else ((pkt[0].toInt() and 0x0F) * 4)
        if (tcpOff < 20 || tcpOff + 20 > pkt.size) return pkt
        val flags = pkt[tcpOff + 13].toInt() and 0xFF
        val freshWin = if ((flags and PacketCodec.TCP_SYN) != 0) {
            val freeBytes = (maxOutboundBytes - outboundQueuedBytes).coerceAtLeast(0)
            if (pendingOverflowBytes != null || outboundQueue.size >= outboundQueueCapacity) 0 else minOf(65535, freeBytes)
        } else {
            prepareHeaderWindow()
        }
        PacketCodec.writeU32(pkt, tcpOff + 8, clientSeq)
        PacketCodec.writeU16(pkt, tcpOff + 14, freshWin.coerceIn(0, 65535))
        PacketCodec.writeU16(pkt, tcpOff + 16, 0)
        val tcpLen = pkt.size - tcpOff
        val csum = if (isIpv6) {
            PacketCodec.computeIpv6TransportChecksum(dstIpBytes, srcIpBytes, PacketCodec.PROTO_TCP, pkt, tcpOff, tcpLen)
        } else {
            PacketCodec.computeTransportChecksum(dstIpBytes, srcIpBytes, PacketCodec.PROTO_TCP, pkt, tcpOff, tcpLen)
        }
        PacketCodec.writeU16(pkt, tcpOff + 16, csum)
        return pkt
    }

    fun isIdleExpired(nowMs: Long): Boolean = when (state) {
        TcpSessionState.CLOSED -> !hasOutboundDataPending() || (nowMs - lastActiveMs) >= HALF_CLOSE_IDLE_TIMEOUT_MS
        TcpSessionState.UPSTREAM_FIN_SENT -> (nowMs - lastActiveMs) >= HALF_CLOSE_IDLE_TIMEOUT_MS
        else -> (nowMs - lastActiveMs) >= TCP_IDLE_TIMEOUT_MS
    }

    private fun emitAckPacket(ipId: Int = 0, forceZeroWindow: Boolean = false): ByteArray {
        val win = prepareHeaderWindow(forceZeroWindow)
        return buildTcpPacket(
            seqNum = serverSeq,
            ackNum = clientSeq,
            flags = PacketCodec.TCP_ACK,
            windowSize = win,
            ipId = ipId
        )
    }

    private fun buildTcpPacket(
        seqNum: Long,
        ackNum: Long,
        flags: Int,
        windowSize: Int,
        payload: ByteArray = ByteArray(0),
        payloadOffset: Int = 0,
        payloadLen: Int = payload.size,
        mssOption: Int? = null,
        windowScaleOption: Int? = null,
        ipId: Int = 0
    ): ByteArray = if (isIpv6) {
        PacketCodec.buildIpv6TcpPacket(
            srcIp = dstIpBytes,
            srcPort = dstPort,
            dstIp = srcIpBytes,
            dstPort = srcPort,
            seqNum = seqNum,
            ackNum = ackNum,
            flags = flags,
            windowSize = windowSize,
            payload = payload,
            payloadOffset = payloadOffset,
            payloadLen = payloadLen,
            mssOption = mssOption,
            windowScaleOption = windowScaleOption
        )
    } else {
        PacketCodec.buildIpv4TcpPacket(
            srcIp = dstIpBytes,
            srcPort = dstPort,
            dstIp = srcIpBytes,
            dstPort = srcPort,
            seqNum = seqNum,
            ackNum = ackNum,
            flags = flags,
            windowSize = windowSize,
            payload = payload,
            payloadOffset = payloadOffset,
            payloadLen = payloadLen,
            mssOption = mssOption,
            id = ipId,
            windowScaleOption = windowScaleOption
        )
    }

    private fun unwrapClientSeq(seqNum32: Long): Long {
        val cur32 = clientSeqUnwrapped and 0xFFFFFFFFL
        val delta = ((seqNum32 and 0xFFFFFFFFL) - cur32).toInt().toLong()
        return clientSeqUnwrapped + delta
    }

    private fun insertOooSegment(segSeqUnwrapped: Long, payload: ByteArray): Boolean {
        if (payload.isEmpty()) return false
        val existing = oooBuffer[segSeqUnwrapped]
        if (existing != null) {
            if (payload.size > existing.size && oooBufferedBytes - existing.size + payload.size <= MAX_OOO_BYTES) {
                oooBufferedBytes = oooBufferedBytes - existing.size + payload.size
                oooBuffer[segSeqUnwrapped] = payload
            }
            return true
        }
        if (oooBuffer.size >= MAX_OOO_SEGMENTS) {
            val highestKey = oooBuffer.lastKey()
            if (segSeqUnwrapped >= highestKey) return false
            val lastEntry = oooBuffer.lastEntry() ?: return false
            val evictedBytes = lastEntry.value.size
            if (oooBufferedBytes - evictedBytes + payload.size > MAX_OOO_BYTES) return false
            oooBuffer.pollLastEntry()
            oooBufferedBytes = (oooBufferedBytes - evictedBytes).coerceAtLeast(0)
            if (deferredClientFinSeqUnwrapped == lastEntry.key + evictedBytes.toLong()) {
                deferredClientFinSeqUnwrapped = null
            }
        } else if (oooBufferedBytes + payload.size > MAX_OOO_BYTES) {
            return false
        }
        oooBuffer[segSeqUnwrapped] = payload
        oooBufferedBytes += payload.size
        return true
    }

    private fun buildContiguousPreview(initialInOrder: ByteArray, startSeqUnwrapped: Long): ByteArray {
        var endCursor = startSeqUnwrapped + initialInOrder.size.toLong()
        if (oooBuffer.isEmpty() || oooBuffer.firstKey() > endCursor) {
            return initialInOrder
        }
        val out = ByteArrayOutputStream(initialInOrder.size + 256)
        out.write(initialInOrder)
        for ((segStart, segData) in oooBuffer) {
            if (segStart > endCursor) break
            val segEnd = segStart + segData.size.toLong()
            if (segEnd > endCursor) {
                val skip = (endCursor - segStart).toInt()
                out.write(segData, skip, segData.size - skip)
                endCursor = segEnd
            }
        }
        return out.toByteArray()
    }

    private fun consumeOooUpTo(endSeqUnwrapped: Long) {
        while (oooBuffer.isNotEmpty()) {
            val firstEntry = oooBuffer.firstEntry() ?: break
            if (firstEntry.key > endSeqUnwrapped) break
            oooBuffer.pollFirstEntry()
            oooBufferedBytes = (oooBufferedBytes - firstEntry.value.size).coerceAtLeast(0)
        }
    }

    companion object {
        const val TCP_MSS = 1360
        const val TCP_MSS_IPV6 = 1340
        const val MIN_TCP_MSS = 536
        const val DEFAULT_WINDOW_SCALE_SHIFT = 4
        const val OUTBOUND_QUEUE_CAPACITY = 32
        const val DEFAULT_MAX_OUTBOUND_BYTES = 64 * 1024
        const val ZERO_WINDOW_FREE_SLOTS_THRESHOLD = 4
        const val INITIAL_DPI_HOLD_MS = 180L
        const val CONNECTING_TIMEOUT_MS = 12_000L
        const val MAX_OOO_SEGMENTS = 16
        const val MAX_OOO_BYTES = 64 * 1024
        const val MAX_UNACKED_SEGMENTS = 64
        const val HALF_CLOSE_IDLE_TIMEOUT_MS = 60_000L
        const val TCP_IDLE_TIMEOUT_MS = 120_000L
        const val INITIAL_SRTT_MS = 250.0
        const val INITIAL_RTTVAR_MS = 125.0
        const val INITIAL_RTO_MS = 250L
        const val MIN_RTO_MS = 200L
        const val MAX_RTO_MS = 16_000L
        const val MAX_RETRANSMITS = 8

        internal fun isSeqAfter(a: Long, b: Long): Boolean {
            val diff = (a - b) and 0xFFFFFFFFL
            return diff in 1L..0x7FFFFFFFL
        }

        internal fun isSeqAtOrAfter(a: Long, b: Long): Boolean =
            (a and 0xFFFFFFFFL) == (b and 0xFFFFFFFFL) || isSeqAfter(a, b)
    }
}
