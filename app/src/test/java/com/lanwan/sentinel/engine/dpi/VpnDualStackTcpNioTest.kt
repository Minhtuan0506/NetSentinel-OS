package com.lanwan.sentinel.engine.dpi

import com.lanwan.sentinel.model.FirewallRule
import com.lanwan.sentinel.model.PacketAction
import com.lanwan.sentinel.model.PacketRecord
import com.lanwan.sentinel.model.RuleType
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Task 3 TDD Suite: Dual-Stack (IPv4 + IPv6) NIO Selector VPN Data Plane,
 * TCP Reliability (C1/D1, C2/D2, C5), ICMPv4/v6, Large UDP Fragmentation & QUIC UDP/443.
 */
class VpnDualStackTcpNioTest {

    // ==================== 1. C1 / D1 ZERO-WINDOW & RFC 7323 WINDOW SCALE ====================

    @Test
    fun zeroWindowFlagSetAtThresholdAndZeroByteProbeAlwaysGetsAck() {
        val srcIp = byteArrayOf(10, 215.toByte(), 0, 1)
        val dstIp = byteArrayOf(93, 184.toByte(), 216.toByte(), 34)
        val sm = TcpSessionStateMachine(
            isIpv6 = false,
            srcIpBytes = srcIp,
            srcPort = 51000,
            dstIpBytes = dstIp,
            dstPort = 443,
            initialClientSeq = 1001L,
            initialServerSeq = 5000L,
            initialClientWindow = 65535,
            clientMss = 1460,
            clientWindowScaleShift = 4,
            outboundQueueCapacity = 32,
            createdAtMs = 1_000L
        )

        // SYN-ACK negotiates MSS + RFC 7323 Window Scale (shift = 4 -> 1 MB effective window)
        val synAckRaw = sm.onUpstreamConnected(nowMs = 1_010L)!!
        val synAckTcp = PacketCodec.parseTcp(synAckRaw, PacketCodec.parseIpv4(synAckRaw)!!)!!
        assertEquals(TcpSessionState.ESTABLISHED, sm.state)
        assertEquals(TcpSessionStateMachine.TCP_MSS, synAckTcp.mssOption)
        assertEquals(TcpSessionStateMachine.DEFAULT_WINDOW_SCALE_SHIFT, synAckTcp.windowScaleOption)
        assertTrue(sm.windowScaleNegotiated)
        // Client ACKs SYN-ACK with 16-bit window = 65535 -> scaled effective window = 1,048,560 bytes (~1 MB)
        sm.onClientAck(ackNum = 5001L, windowSize = 65535, nowMs = 1_020L)
        assertEquals(65535L shl 4, sm.effectiveClientWindow())

        // Verify exact threshold: capacity=32, queuedCount=28..29 => freeSlots<=4 => window == 0; queuedCount=27 => freeSlots=5 => window > 0
        assertEquals(0, sm.advertisedWindowForQueue(queuedCount = 29, capacity = 32))
        assertEquals(0, sm.advertisedWindowForQueue(queuedCount = 28, capacity = 32))
        assertTrue(sm.advertisedWindowForQueue(queuedCount = 27, capacity = 32) > 0)

        // Mark initial DPI complete with 1st packet, then push outbound queue up to 29 items
        val initialPayload = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".toByteArray()
        val r0 = sm.onClientSegment(
            seqNum = 1001L,
            ackNum = 5001L,
            flags = PacketCodec.TCP_PSH or PacketCodec.TCP_ACK,
            windowSize = 65535,
            payload = initialPayload,
            nowMs = 1_030L
        )
        assertFalse(sm.zeroWindowAdvertised)
        assertEquals(1, sm.outboundQueueSize())
        assertTrue(r0.packetsToTun.isNotEmpty())

        var seqCursor = 1001L + initialPayload.size
        // Fill slots 2..27 (freeSlots >= 5 -> window > 0)
        for (i in 2..27) {
            val chunk = "chunk-$i".toByteArray()
            val res = sm.onClientSegment(
                seqNum = seqCursor,
                ackNum = 5001L,
                flags = PacketCodec.TCP_PSH or PacketCodec.TCP_ACK,
                windowSize = 65535,
                payload = chunk,
                nowMs = 1_030L + i
            )
            seqCursor += chunk.size
            assertFalse("Slot $i (freeSlots=${32 - i}) must not set zeroWindowAdvertised", sm.zeroWindowAdvertised)
            assertTrue(res.packetsToTun.isNotEmpty())
        }

        // Slots 28 & 29 cross freeSlots <= 4 threshold: emitted ACK MUST have window=0 AND set zeroWindowAdvertised=true
        val chunk28 = "chunk-28".toByteArray()
        val res28 = sm.onClientSegment(
            seqNum = seqCursor,
            ackNum = 5001L,
            flags = PacketCodec.TCP_PSH or PacketCodec.TCP_ACK,
            windowSize = 65535,
            payload = chunk28,
            nowMs = 1_068L
        )
        seqCursor += chunk28.size
        assertEquals(28, sm.outboundQueueSize())
        assertTrue("Emitting window=0 at queuedCount=28 (freeSlots=4) must set zeroWindowAdvertised=true", sm.zeroWindowAdvertised)
        val ack28Tcp = PacketCodec.parseTcp(res28.packetsToTun.last(), PacketCodec.parseIpv4(res28.packetsToTun.last())!!)!!
        assertEquals(0, ack28Tcp.windowSize)

        val chunk29 = "chunk-29".toByteArray()
        val res29 = sm.onClientSegment(
            seqNum = seqCursor,
            ackNum = 5001L,
            flags = PacketCodec.TCP_PSH or PacketCodec.TCP_ACK,
            windowSize = 65535,
            payload = chunk29,
            nowMs = 1_070L
        )
        seqCursor += chunk29.size
        assertEquals(29, sm.outboundQueueSize())
        assertTrue("Emitting window=0 at queuedCount=29 must unconditionally set zeroWindowAdvertised=true", sm.zeroWindowAdvertised)
        val ack29Tcp = PacketCodec.parseTcp(res29.packetsToTun.last(), PacketCodec.parseIpv4(res29.packetsToTun.last())!!)!!
        assertEquals(0, ack29Tcp.windowSize)

        // Separate check: upstream dataPkt emitted while queuedCount >= 29 also carries window=0 and sets zeroWindowAdvertised=true
        val upstreamWhileZero = sm.onUpstreamData("HTTP/1.1 200 OK\r\n".toByteArray(), nowMs = 1_075L)!!
        val upstreamTcp = PacketCodec.parseTcp(upstreamWhileZero, PacketCodec.parseIpv4(upstreamWhileZero)!!)!!
        assertEquals(0, upstreamTcp.windowSize)
        assertTrue(sm.zeroWindowAdvertised)

        // 0-byte Zero-Window Probe (seq == expectedClientSeq - 1, payloadLength == 0) MUST ALWAYS receive an immediate ACK!
        val zwpRes = sm.onClientSegment(
            seqNum = seqCursor - 1L,
            ackNum = sm.serverSeq,
            flags = PacketCodec.TCP_ACK,
            windowSize = 65535,
            payload = ByteArray(0),
            nowMs = 1_100L
        )
        assertEquals("0-byte Zero-Window Probe must immediately emit ACK", 1, zwpRes.packetsToTun.size)
        val zwpAckTcp = PacketCodec.parseTcp(zwpRes.packetsToTun.first(), PacketCodec.parseIpv4(zwpRes.packetsToTun.first())!!)!!
        assertEquals(seqCursor, zwpAckTcp.ackNum)
        assertEquals(0, zwpAckTcp.windowSize)

        // Also test 0-byte ZWP at seq == expectedClientSeq while zeroWindowAdvertised == true
        val zwpRes2 = sm.onClientSegment(
            seqNum = seqCursor,
            ackNum = sm.serverSeq,
            flags = PacketCodec.TCP_ACK,
            windowSize = 65535,
            payload = ByteArray(0),
            nowMs = 1_110L
        )
        assertEquals(1, zwpRes2.packetsToTun.size)

        // Drain 2 chunks so freeSlots becomes 5 (> 4) -> window reopens (> 0), clears zeroWindowAdvertised & emits ordered reopen ACK!
        val d1 = sm.drainOneOutboundChunk(nowMs = 1_200L) { it.size } // queued=28 -> freeSlots=4 -> still 0
        assertNull(d1.windowUpdateAck)
        assertTrue(sm.zeroWindowAdvertised)

        val d2 = sm.drainOneOutboundChunk(nowMs = 1_210L) { it.size } // queued=27 -> freeSlots=5 -> window > 0!
        assertFalse("Draining to reopen window must atomically clear zeroWindowAdvertised", sm.zeroWindowAdvertised)
        assertNotNull("Reopening window must emit a window-update ACK", d2.windowUpdateAck)
        val reopenTcp = PacketCodec.parseTcp(d2.windowUpdateAck!!, PacketCodec.parseIpv4(d2.windowUpdateAck!!)!!)!!
        assertTrue("Reopen ACK must advertise positive window", reopenTcp.windowSize > 0)
        assertEquals("Window-update ACK seq must be strictly ordered after last serverSeq", sm.serverSeq, reopenTcp.seqNum)
        assertEquals(seqCursor, reopenTcp.ackNum)
    }

    // ==================== 2. C2 / D2 180MS DPI HOLD, OOO REASSEMBLY & FIN BACKPRESSURE ====================

    @Test
    fun initialDpiHoldExpiresAfter180msAndFinPendingDoesNotDropPayload() {
        val srcIp = byteArrayOf(10, 215.toByte(), 0, 1)
        val dstIp = byteArrayOf(93, 184.toByte(), 216.toByte(), 34)

        // Part A: 180ms initial DPI hold expires and force-flushes held bytes
        val smHold = TcpSessionStateMachine(
            isIpv6 = false,
            srcIpBytes = srcIp,
            srcPort = 52001,
            dstIpBytes = dstIp,
            dstPort = 80,
            initialClientSeq = 2000L,
            initialServerSeq = 7000L,
            createdAtMs = 10_000L
        )
        smHold.onUpstreamConnected(nowMs = 10_005L)
        smHold.onClientAck(7001L, 65535, nowMs = 10_010L)

        val partialHttp = "GET /slow-drip HTTP/1.1\r\nHost: ex".toByteArray()
        val holdRes = smHold.onClientSegment(
            seqNum = 2000L,
            ackNum = 7001L,
            flags = PacketCodec.TCP_PSH or PacketCodec.TCP_ACK,
            windowSize = 65535,
            payload = partialHttp,
            nowMs = 10_020L
        )
        assertFalse("Partial HTTP must still be held before 180ms", smHold.dpiInspected)
        assertEquals(0, smHold.outboundQueueSize())
        assertTrue("Client segment held in dpiBuffer must still be ACKed", holdRes.packetsToTun.isNotEmpty())

        // At +179ms (10_199L): still held!
        assertNull(smHold.checkInitialDpiTimeout(nowMs = 10_199L))
        assertFalse(smHold.dpiInspected)

        // At +180ms (10_200L): force-inspect and flush upstream immediately!
        val flushedBytes = smHold.checkInitialDpiTimeout(nowMs = 10_200L)
        assertNotNull("Held DPI buffer must force-flush at 180ms", flushedBytes)
        assertArrayEquals(partialHttp, flushedBytes)
        assertTrue(smHold.dpiInspected)
        assertTrue(smHold.enqueueOrHoldOverflow(flushedBytes!!))
        assertEquals(1, smHold.outboundQueueSize())

        // Part B: OOO segment reassembly (TreeMap, max 16) + OOO FIN guard (finSeq == nextExpectedClientSeq)
        val smOoo = TcpSessionStateMachine(
            isIpv6 = false,
            srcIpBytes = srcIp,
            srcPort = 52002,
            dstIpBytes = dstIp,
            dstPort = 80,
            initialClientSeq = 3000L,
            initialServerSeq = 8000L,
            createdAtMs = 20_000L
        )
        smOoo.onUpstreamConnected(nowMs = 20_005L)
        smOoo.onClientAck(8001L, 65535, nowMs = 20_010L)
        val initReq = "POST /upload HTTP/1.1\r\nHost: ok.example\r\n\r\n".toByteArray()
        smOoo.onClientSegment(3000L, 8001L, PacketCodec.TCP_PSH or PacketCodec.TCP_ACK, 65535, initReq, 20_015L)
        assertTrue(smOoo.dpiInspected)
        val baseSeq = 3000L + initReq.size

        // Send OOO segment #2 (at baseSeq + 5) AND OOO FIN (at baseSeq + 10) BEFORE gap segment #1 (baseSeq..baseSeq+5)!
        val part2 = "WORLD".toByteArray()
        smOoo.onClientSegment(baseSeq + 5L, 8001L, PacketCodec.TCP_PSH or PacketCodec.TCP_ACK or PacketCodec.TCP_FIN, 65535, part2, 20_020L)
        assertEquals("OOO FIN must be deferred while finSeq != nextExpectedClientSeq", TcpSessionState.ESTABLISHED, smOoo.state)
        assertFalse(smOoo.clientFinReceived)
        assertEquals("nextExpectedClientSeq must still point to gap", baseSeq, smOoo.clientSeq)
        assertEquals(1, smOoo.oooCount())

        // Send missing gap segment #1 (at baseSeq) -> must reassemble HELLO + WORLD and trigger deferred FIN!
        val part1 = "HELLO".toByteArray()
        smOoo.onClientSegment(baseSeq, 8001L, PacketCodec.TCP_PSH or PacketCodec.TCP_ACK, 65535, part1, 20_030L)
        assertEquals(0, smOoo.oooCount())
        assertTrue("Deferred FIN must complete once gap closes to finSeq", smOoo.clientFinReceived)
        assertEquals(TcpSessionState.CLOSE_WAIT, smOoo.state)
        assertEquals(baseSeq + 11L, smOoo.clientSeq) // 10 data bytes + 1 FIN

        // Verify OOO reassembly TreeMap stays strictly bounded at <= 16 segments
        val smCap = TcpSessionStateMachine(
            isIpv6 = false,
            srcIpBytes = srcIp,
            srcPort = 52009,
            dstIpBytes = dstIp,
            dstPort = 80,
            initialClientSeq = 5000L,
            initialServerSeq = 6000L,
            createdAtMs = 25_000L
        )
        smCap.onUpstreamConnected(25_001L)
        smCap.onClientAck(6001L, 65535, 25_002L)
        for (idx in 1..22) {
            smCap.onClientSegment(5000L + idx * 10L, 6001L, PacketCodec.TCP_ACK, 65535, byteArrayOf(1, 2), 25_010L + idx)
        }
        assertEquals("OOO TreeMap must stay strictly capped at 16 segments", TcpSessionStateMachine.MAX_OOO_SEGMENTS, smCap.oooCount())

        // Verify all 3 chunks drained in exact order: initReq + HELLOWORLD
        val drained = ByteArrayOutputStream()
        var sawShutdown = false
        while (true) {
            val step = smOoo.drainOneOutboundChunk(nowMs = 20_040L) { chunk ->
                drained.write(chunk)
                chunk.size
            }
            if (step.shutdownOutput) sawShutdown = true
            if (!step.moreToWrite && step.wroteBytes == 0) break
        }
        assertTrue(sawShutdown)
        assertEquals(String(initReq) + "HELLOWORLD", String(drained.toByteArray()))

        // Part C: Full outbound queue + FIN backpressure sets finPending=true and never drops payload!
        val smFull = TcpSessionStateMachine(
            isIpv6 = false,
            srcIpBytes = srcIp,
            srcPort = 52003,
            dstIpBytes = dstIp,
            dstPort = 80,
            initialClientSeq = 4000L,
            initialServerSeq = 9000L,
            outboundQueueCapacity = 4,
            createdAtMs = 30_000L
        )
        smFull.onUpstreamConnected(nowMs = 30_005L)
        smFull.onClientAck(9001L, 65535, nowMs = 30_010L)
        val first = "GET /a HTTP/1.1\r\nHost: a.test\r\n\r\n".toByteArray()
        smFull.onClientSegment(4000L, 9001L, PacketCodec.TCP_PSH or PacketCodec.TCP_ACK, 65535, first, 30_015L)
        var cursor = 4000L + first.size
        for (idx in 2..4) {
            val c = "P$idx".toByteArray()
            smFull.onClientSegment(cursor, 9001L, PacketCodec.TCP_PSH or PacketCodec.TCP_ACK, 65535, c, 30_015L + idx)
            cursor += c.size
        }
        assertEquals(4, smFull.outboundQueueSize())

        // Now outbound queue is 4/4 (100% full). Send PSH+FIN with final payload!
        val finalChunk = "FINAL_BYTES".toByteArray()
        smFull.onClientSegment(
            seqNum = cursor,
            ackNum = 9001L,
            flags = PacketCodec.TCP_PSH or PacketCodec.TCP_ACK or PacketCodec.TCP_FIN,
            windowSize = 65535,
            payload = finalChunk,
            nowMs = 30_030L
        )
        assertTrue("Full outbound queue on client FIN must set finPending=true", smFull.finPending)
        assertTrue(smFull.clientFinReceived)

        // Drain one by one: shutdownOutput must NOT fire until ALL 4 queued chunks + FINAL_BYTES are written!
        val outFull = ByteArrayOutputStream()
        var shutdownCount = 0
        for (stepIdx in 1..10) {
            val step = smFull.drainOneOutboundChunk(nowMs = 30_040L + stepIdx) { chunk ->
                outFull.write(chunk)
                chunk.size
            }
            if (step.shutdownOutput) shutdownCount++
            if (!step.moreToWrite && !smFull.finPending && step.wroteBytes == 0) break
        }
        assertEquals("shutdownOutput must run exactly once after full drain", 1, shutdownCount)
        assertFalse(smFull.finPending)
        assertEquals(
            String(first) + "P2P3P4FINAL_BYTES",
            String(outFull.toByteArray())
        )
    }

    // ==================== 3. C5 SMALL-FRAME UNACKED THROTTLE, FULL HALF-CLOSE & KARN/JACOBSON RTO ====================

    @Test
    fun smallFrameStreamThrottlesUpstreamBeforeUnackedEvictionAndSupportsHalfClose() {
        val srcIp = byteArrayOf(10, 215.toByte(), 0, 1)
        val dstIp = byteArrayOf(93, 184.toByte(), 216.toByte(), 34)
        val sm = TcpSessionStateMachine(
            isIpv6 = false,
            srcIpBytes = srcIp,
            srcPort = 53001,
            dstIpBytes = dstIp,
            dstPort = 443,
            initialClientSeq = 10_000L,
            initialServerSeq = 50_000L,
            initialClientWindow = 65535,
            createdAtMs = 1_000L
        )

        // Verify RFC 6298 initial RTO state
        assertEquals(250.0, sm.srttMs, 0.01)
        assertEquals(125.0, sm.rttvarMs, 0.01)
        assertEquals(250L, sm.rtoMs)

        sm.onUpstreamConnected(nowMs = 1_000L)
        sm.onClientAck(ackNum = 50_001L, windowSize = 65535, nowMs = 1_050L)

        // Send 64 small 40-byte frames (2,560 bytes total << 65,535 client window)
        val seqs = mutableListOf<Long>()
        for (i in 0 until TcpSessionStateMachine.MAX_UNACKED_SEGMENTS) {
            assertFalse("Should not throttle before 64 unacked segments (i=$i)", sm.shouldThrottleUpstreamRead())
            val startSeq = sm.serverSeq
            seqs += startSeq
            val pkt = sm.onUpstreamData(ByteArray(40) { (i + 1).toByte() }, nowMs = 2_000L + i)
            assertNotNull(pkt)
        }
        assertEquals(64, sm.unackedCount())
        assertTrue(
            "64 unacked small frames must throttle upstream reads BEFORE evicting any unacked segment",
            sm.shouldThrottleUpstreamRead()
        )
        assertEquals(
            "Oldest unacked segment must NOT be evicted on small-frame streams",
            seqs.first(),
            sm.peekOldestUnackedSeqStart()
        )

        // Karn/Jacobson RTO exponential backoff: 250 -> 500 -> 1000 -> 2000 -> 4000 -> 8000 -> 16000 -> 16000
        // Reset RTO probe on a fresh unacked session to verify clean progression from initial 250ms
        val smRto = TcpSessionStateMachine(
            isIpv6 = false,
            srcIpBytes = srcIp,
            srcPort = 53002,
            dstIpBytes = dstIp,
            dstPort = 443,
            initialClientSeq = 100L,
            initialServerSeq = 200L,
            createdAtMs = 1_000L
        )
        smRto.onUpstreamConnected(nowMs = 1_000L)
        smRto.onClientAck(201L, 65535, nowMs = 0L) // clear SYN-ACK without altering initial 250ms sample
        assertEquals(250L, smRto.rtoMs)
        smRto.onUpstreamData(ByteArray(40) { 0x11 }, nowMs = 10_000L)

        var clock = 10_000L
        val expectedIntervals = listOf(250L, 500L, 1_000L, 2_000L, 4_000L, 8_000L, 16_000L, 16_000L)
        for ((retryIdx, interval) in expectedIntervals.withIndex()) {
            assertTrue(
                "Must not retransmit before ${interval}ms at retry $retryIdx",
                smRto.checkRetransmission(clock + interval - 1L) is TcpRetransmitDecision.None
            )
            clock += interval
            val dec = smRto.checkRetransmission(clock)
            assertTrue("Expected Retransmit #$retryIdx at +${interval}ms", dec is TcpRetransmitDecision.Retransmit)
        }
        // Karn's rule: ACKing a retransmitted segment MUST NOT overwrite srttMs/rttvarMs
        val srttBeforeKarnAck = smRto.srttMs
        smRto.onClientAck(smRto.serverSeq, 65535, nowMs = clock + 10L)
        assertEquals("Karn's rule: retransmitted ACK must not update srttMs", srttBeforeKarnAck, smRto.srttMs, 0.001)

        // Fresh non-retransmitted segment ACK DOES update srttMs/rttvarMs/rtoMs
        smRto.onUpstreamData(ByteArray(40) { 0x22 }, nowMs = clock + 20L)
        smRto.onClientAck(smRto.serverSeq, 65535, nowMs = clock + 120L) // sampleRtt = 100ms
        assertEquals(100.0, smRto.srttMs, 0.01)
        assertEquals(50.0, smRto.rttvarMs, 0.01)
        assertEquals(300L, smRto.rtoMs) // 100 + 4*50 = 300ms

        // Exceeding MAX_RETRANSMITS (8) resets session cleanly
        val smExhaust = TcpSessionStateMachine(
            isIpv6 = false,
            srcIpBytes = srcIp,
            srcPort = 53003,
            dstIpBytes = dstIp,
            dstPort = 443,
            initialClientSeq = 100L,
            initialServerSeq = 200L,
            createdAtMs = 1_000L
        )
        smExhaust.onUpstreamConnected(nowMs = 1_000L)
        var t = 1_000L
        for (i in 0 until TcpSessionStateMachine.MAX_RETRANSMITS) {
            t += smExhaust.rtoMs
            assertTrue(smExhaust.checkRetransmission(t) is TcpRetransmitDecision.Retransmit)
        }
        t += smExhaust.rtoMs
        assertTrue(smExhaust.checkRetransmission(t) is TcpRetransmitDecision.ResetSession)
        assertEquals(TcpSessionState.CLOSED, smExhaust.state)

        // Full half-close: ACK all 64 segments on `sm`, then upstream EOF -> UPSTREAM_FIN_SENT!
        sm.onClientAck(sm.serverSeq, 65535, nowMs = 3_000L)
        assertEquals(0, sm.unackedCount())
        assertFalse(sm.shouldThrottleUpstreamRead())

        val finPkt = sm.onUpstreamEof(nowMs = 4_000L)!!
        val finTcp = PacketCodec.parseTcp(finPkt, PacketCodec.parseIpv4(finPkt)!!)!!
        assertTrue(finTcp.isFin)
        assertEquals(TcpSessionState.UPSTREAM_FIN_SENT, sm.state)

        // Client ACKs server FIN -> must STAY in UPSTREAM_FIN_SENT and allow upload past 4s!
        sm.onClientAck(sm.serverSeq, 65535, nowMs = 4_100L)
        assertEquals(TcpSessionState.UPSTREAM_FIN_SENT, sm.state)
        assertFalse("Half-close must NOT expire at 10s", sm.isIdleExpired(nowMs = 14_000L))

        val uploadAfterServerFin = "POST /continued-upload HTTP/1.1\r\nHost: up.test\r\n\r\n".toByteArray()
        val upRes = sm.onClientSegment(
            seqNum = 10_000L,
            ackNum = sm.serverSeq,
            flags = PacketCodec.TCP_PSH or PacketCodec.TCP_ACK,
            windowSize = 65535,
            payload = uploadAfterServerFin,
            nowMs = 15_000L // > 10s after server FIN (old 4s grace would have killed it!)
        )
        assertEquals(1, sm.outboundQueueSize())
        assertFalse(upRes.closeSession)
        assertEquals(TcpSessionState.UPSTREAM_FIN_SENT, sm.state)

        // Idle for >= 60_000ms in UPSTREAM_FIN_SENT expires cleanly
        assertTrue(sm.isIdleExpired(nowMs = 75_000L))
    }

    // ==================== 4. IPV6 CODEC ROUND-TRIP, ICMPV4/V6 & LARGE UDP FRAGMENTATION ====================

    @Test
    fun ipv6PacketCodecRoundTripsTcpUdpIcmpAndFragmentsLargeUdp() {
        val srcV6 = PacketCodec.parseIpv6Bytes("fd00:215::1")!!
        val dstV6 = PacketCodec.parseIpv6Bytes("2001:4860:4860::8888")!!

        // 1. IPv6 TCP round-trip with RFC 7323 Window Scale + MSS + odd-length payload
        val tcpPayload = "GET /v6-test HTTP/1.1\r\n".toByteArray() // odd length 23B
        val ipv6TcpPkt = PacketCodec.buildIpv6TcpPacket(
            srcIp = srcV6,
            srcPort = 54321,
            dstIp = dstV6,
            dstPort = 443,
            seqNum = 0x12345678L,
            ackNum = 0x87654321L,
            flags = PacketCodec.TCP_SYN or PacketCodec.TCP_ACK,
            windowSize = 4096,
            payload = tcpPayload,
            mssOption = 1340,
            windowScaleOption = 4
        )
        val parsedV6TcpIp = PacketCodec.parseIpv6Packet(ipv6TcpPkt)!!
        assertEquals(PacketCodec.PROTO_TCP, parsedV6TcpIp.nextHeader)
        assertEquals("fd00:215::1", parsedV6TcpIp.srcIp)
        assertEquals("2001:4860:4860::8888", parsedV6TcpIp.dstIp)
        assertEquals(
            "RFC 8200 IPv6 TCP checksum must verify to 0",
            0,
            PacketCodec.computeIpv6TransportChecksum(
                srcV6, dstV6, PacketCodec.PROTO_TCP, ipv6TcpPkt, parsedV6TcpIp.payloadOffset, parsedV6TcpIp.payloadLength
            )
        )
        val parsedV6Tcp = PacketCodec.parseTcp(ipv6TcpPkt, parsedV6TcpIp)!!
        assertEquals(54321, parsedV6Tcp.srcPort)
        assertEquals(443, parsedV6Tcp.dstPort)
        assertEquals(1340, parsedV6Tcp.mssOption)
        assertEquals(4, parsedV6Tcp.windowScaleOption)
        assertArrayEquals(tcpPayload, ipv6TcpPkt.copyOfRange(parsedV6Tcp.payloadOffset, parsedV6Tcp.payloadOffset + parsedV6Tcp.payloadLength))

        // 2. IPv6 UDP round-trip
        val udpPayload = "DNS6_ODD".toByteArray() + byteArrayOf(0x42)
        val ipv6UdpPkt = PacketCodec.buildIpv6UdpPacket(srcV6, 51111, dstV6, 53, udpPayload)
        val parsedV6UdpIp = PacketCodec.parseIpv6Packet(ipv6UdpPkt)!!
        assertEquals(PacketCodec.PROTO_UDP, parsedV6UdpIp.nextHeader)
        assertEquals(
            "RFC 8200 IPv6 UDP checksum must verify to 0",
            0,
            PacketCodec.computeIpv6TransportChecksum(
                srcV6, dstV6, PacketCodec.PROTO_UDP, ipv6UdpPkt, parsedV6UdpIp.payloadOffset, parsedV6UdpIp.payloadLength
            )
        )
        val parsedV6Udp = PacketCodec.parseUdp(ipv6UdpPkt, parsedV6UdpIp)!!
        assertEquals(udpPayload.size, parsedV6Udp.payloadLength)

        // 3. ICMPv4 & ICMPv6 Echo Reply builders + checksum verification
        val icmpData = "PING_PAYLOAD_64".toByteArray()
        val v4Src = byteArrayOf(1, 1, 1, 1)
        val v4Dst = byteArrayOf(10, 215.toByte(), 0, 1)
        val icmpV4Reply = PacketCodec.buildIpv4IcmpEchoReply(
            srcIp = v4Src,
            dstIp = v4Dst,
            identifier = 0x1A2B,
            sequence = 7,
            payload = icmpData,
            id = 99
        )
        val icmpV4Ip = PacketCodec.parseIpv4(icmpV4Reply)!!
        assertEquals(PacketCodec.PROTO_ICMP, icmpV4Ip.protocol)
        assertEquals(0, PacketCodec.computeChecksum(icmpV4Reply, 0, 20))
        assertEquals(0, PacketCodec.computeChecksum(icmpV4Reply, icmpV4Ip.payloadOffset, icmpV4Ip.payloadLength))
        val parsedIcmpV4 = PacketCodec.parseIcmp(icmpV4Reply, icmpV4Ip)!!
        assertEquals(PacketCodec.ICMPV4_ECHO_REPLY, parsedIcmpV4.type)
        assertEquals(0x1A2B, parsedIcmpV4.identifier)
        assertEquals(7, parsedIcmpV4.sequence)

        val icmpV6Reply = PacketCodec.buildIpv6IcmpEchoReply(
            srcIp = dstV6,
            dstIp = srcV6,
            identifier = 0xCAFE,
            sequence = 12,
            payload = icmpData
        )
        val icmpV6Ip = PacketCodec.parseIpv6Packet(icmpV6Reply)!!
        assertEquals(PacketCodec.PROTO_ICMPV6, icmpV6Ip.nextHeader)
        assertEquals(
            "RFC 4443 ICMPv6 checksum must verify to 0",
            0,
            PacketCodec.computeIpv6TransportChecksum(
                dstV6, srcV6, PacketCodec.PROTO_ICMPV6, icmpV6Reply, icmpV6Ip.payloadOffset, icmpV6Ip.payloadLength
            )
        )
        val parsedIcmpV6 = PacketCodec.parseIcmpv6(icmpV6Reply, icmpV6Ip)!!
        assertEquals(PacketCodec.ICMPV6_ECHO_REPLY, parsedIcmpV6.type)
        assertEquals(0xCAFE, parsedIcmpV6.identifier)
        assertEquals(12, parsedIcmpV6.sequence)

        // 4. Large 2,400-byte DNSSEC UDP response fragmentation (IPv4 + IPv6) at MTU = 1500
        val largeDnssec = ByteArray(2400) { idx -> (idx * 17 + 3).toByte() }
        assertEquals(1, PacketCodec.fragmentIpv4UdpPacket(v4Src, v4Dst, 53, 55555, ByteArray(1472), mtu = 1500, id = 1).size)
        assertEquals(1, PacketCodec.fragmentIpv6UdpPacket(dstV6, srcV6, 53, 55555, ByteArray(1452), mtu = 1500, fragId = 1).size)

        val v4Frags = PacketCodec.fragmentIpv4UdpPacket(v4Src, v4Dst, 53, 55555, largeDnssec, mtu = 1500, id = 0x4242)
        assertEquals(2, v4Frags.size)
        val v4Frag0 = PacketCodec.parseIpv4(v4Frags[0])!!
        val v4Frag1 = PacketCodec.parseIpv4(v4Frags[1])!!
        assertTrue(v4Frags[0].size <= 1500 && v4Frags[1].size <= 1500)
        assertEquals(0, v4Frag0.fragmentOffset)
        assertTrue(v4Frag0.moreFragments)
        assertEquals(1480, v4Frag1.fragmentOffset)
        assertFalse(v4Frag1.moreFragments)
        assertEquals(0, PacketCodec.computeChecksum(v4Frags[0], 0, 20))
        assertEquals(0, PacketCodec.computeChecksum(v4Frags[1], 0, 20))
        val reassembledV4Udp = v4Frags[0].copyOfRange(v4Frag0.payloadOffset, v4Frag0.totalLength) +
            v4Frags[1].copyOfRange(v4Frag1.payloadOffset, v4Frag1.totalLength)
        assertEquals(2408, reassembledV4Udp.size)
        assertEquals(0, PacketCodec.computeTransportChecksum(v4Src, v4Dst, PacketCodec.PROTO_UDP, reassembledV4Udp, 0, reassembledV4Udp.size))
        assertArrayEquals(largeDnssec, reassembledV4Udp.copyOfRange(8, reassembledV4Udp.size))

        val v6Frags = PacketCodec.fragmentIpv6UdpPacket(dstV6, srcV6, 53, 55555, largeDnssec, mtu = 1500, fragId = 0x11223344)
        assertEquals(2, v6Frags.size)
        assertTrue(v6Frags[0].size <= 1500 && v6Frags[1].size <= 1500)
        assertEquals("IPv6 Next Header must be Fragment (44)", PacketCodec.PROTO_IPV6_FRAG, v6Frags[0][6].toInt() and 0xFF)
        assertEquals("IPv6 Fragment Header Next Header must be UDP (17)", PacketCodec.PROTO_UDP, v6Frags[0][40].toInt() and 0xFF)
        val v6Frag0 = PacketCodec.parseIpv6Packet(v6Frags[0])!!
        val v6Frag1 = PacketCodec.parseIpv6Packet(v6Frags[1])!!
        assertEquals(0, v6Frag0.fragmentOffset)
        assertTrue(v6Frag0.moreFragments)
        assertEquals(1448, v6Frag1.fragmentOffset)
        assertFalse(v6Frag1.moreFragments)
        val reassembledV6Udp = v6Frags[0].copyOfRange(v6Frag0.payloadOffset, v6Frag0.totalLength) +
            v6Frags[1].copyOfRange(v6Frag1.payloadOffset, v6Frag1.totalLength)
        assertEquals(2408, reassembledV6Udp.size)
        assertEquals(0, PacketCodec.computeIpv6TransportChecksum(dstV6, srcV6, PacketCodec.PROTO_UDP, reassembledV6Udp, 0, reassembledV6Udp.size))
        assertArrayEquals(largeDnssec, reassembledV6Udp.copyOfRange(8, reassembledV6Udp.size))
    }

    // ==================== 5. QUIC UDP/443 BLOCK + MALFORMED FAIL-OPEN NIO UDP TEST ====================

    @Test(timeout = 15_000)
    fun quicUdp443BlockedDomainIsDroppedAndMalformedUdpPassesThrough() {
        val rules = listOf(
            FirewallRule(
                id = "blk-quic-domain",
                type = RuleType.BLOCK_DOMAIN,
                value = "blocked-quic.example",
                enabled = true,
                description = "Block QUIC SNI"
            )
        )
        val compiled = CompiledFirewallIndex.compile(rules, emptyMap())
        val domainAggregator = DomainTrafficAggregator()
        val recordedPackets = CopyOnWriteArrayList<PacketRecord>()
        val ruleHits = AtomicInteger(0)
        val tunInbound = CopyOnWriteArrayList<ByteArray>()
        val replyLatch = CountDownLatch(1)

        val upstreamEchoSocket = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val echoRunning = AtomicBoolean(true)
        val echoThread = Thread {
            val buf = ByteArray(2048)
            while (echoRunning.get()) {
                val dp = DatagramPacket(buf, buf.size)
                try {
                    upstreamEchoSocket.receive(dp)
                    val echo = dp.data.copyOf(dp.length)
                    upstreamEchoSocket.send(DatagramPacket(echo, echo.size, dp.address, dp.port))
                } catch (_: Exception) {
                    break
                }
            }
        }.apply { isDaemon = true; start() }

        val engine = VpnNioEngine(
            protectTcpSocket = { true },
            protectUdpSocket = { true },
            writeToTun = { pkt ->
                tunInbound += pkt
                val ip = PacketCodec.parseIpv4(pkt)
                if (ip != null && ip.protocol == PacketCodec.PROTO_UDP) {
                    replyLatch.countDown()
                }
            },
            compiledIndexProvider = { compiled },
            firewallEngine = FirewallDlpEngine(),
            domainAggregator = domainAggregator,
            profileIdProvider = { "prof-test" },
            epochProvider = { 1L },
            upstreamDnsV4Provider = { "127.0.0.1" },
            upstreamDnsV6Provider = { "::1" },
            onPacketRecorded = { pkt, _ -> recordedPackets += pkt },
            onRuleHit = { _, _ -> ruleHits.incrementAndGet() }
        )

        try {
            engine.start()

            val clientIp = byteArrayOf(10, 215.toByte(), 0, 1)
            val loopDstIp = byteArrayOf(127, 0, 0, 1)

            // 1. Real RFC 9001 QUIC v1 Initial targeting UDP/443 for blocked-quic.example -> MUST BE DROPPED!
            val quicBlockedPayload = buildTestQuicInitialPacket("blocked-quic.example")
            val quicPkt = PacketCodec.buildIpv4UdpPacket(clientIp, 54321, loopDstIp, 443, quicBlockedPayload, id = 1)
            engine.enqueueTunPacket(quicPkt, quicPkt.size)

            // Poll briefly until QUIC packet is processed
            val deadlineBlock = System.currentTimeMillis() + 3_000L
            while (recordedPackets.none { it.action == PacketAction.BLOCKED } && System.currentTimeMillis() < deadlineBlock) {
                Thread.sleep(20L)
            }
            assertTrue("Blocked QUIC Initial must record BLOCKED packet", recordedPackets.any {
                it.action == PacketAction.BLOCKED && it.hostOrSni == "blocked-quic.example"
            })
            assertTrue("Blocked QUIC rule hit counter must increment", ruleHits.get() >= 1)
            val stats = domainAggregator.snapshot("prof-test")
            assertTrue("DomainTrafficAggregator must track blocked QUIC domain", stats.any {
                it.domain == "blocked-quic.example" && it.blockedCount >= 1L
            })

            // 2. Malformed / non-QUIC UDP/443 payloads MUST fail-open without exception or stalling Selector loop
            val malformedUdp443 = byteArrayOf(0xC0.toByte(), 0x00, 0x00, 0x00, 0x01, 0xFF.toByte(), 0x11, 0x22)
            val malformedPkt = PacketCodec.buildIpv4UdpPacket(clientIp, 54322, loopDstIp, 443, malformedUdp443, id = 2)
            engine.enqueueTunPacket(malformedPkt, malformedPkt.size)

            // 3. Real malformed WireGuard/DTLS payload routed through UDP/443 inspection (srcPort=443 -> echoServer)
            //    proving Selector forwards cleanly & receives response back into TUN without error!
            val wgLikePayload = ByteArray(64) { i -> if (i == 0) 0x01 else (i + 5).toByte() }
            val echoReqPkt = PacketCodec.buildIpv4UdpPacket(clientIp, 443, loopDstIp, upstreamEchoSocket.localPort, wgLikePayload, id = 3)
            engine.enqueueTunPacket(echoReqPkt, echoReqPkt.size)

            assertTrue("Malformed non-QUIC UDP/443 must forward via Selector and receive echo", replyLatch.await(4, TimeUnit.SECONDS))
            val replyUdpPkt = tunInbound.firstOrNull { raw ->
                val ip = PacketCodec.parseIpv4(raw)
                val udp = ip?.let { PacketCodec.parseUdp(raw, it) }
                udp != null && udp.srcPort == upstreamEchoSocket.localPort
            }
            assertNotNull("Expected forwarded echo reply in TUN", replyUdpPkt)
            val replyIp = PacketCodec.parseIpv4(replyUdpPkt!!)!!
            val replyUdp = PacketCodec.parseUdp(replyUdpPkt, replyIp)!!
            assertArrayEquals(wgLikePayload, replyUdpPkt.copyOfRange(replyUdp.payloadOffset, replyUdp.payloadOffset + replyUdp.payloadLength))
            assertTrue("Malformed UDP/443 must be recorded as ALLOWED", recordedPackets.any {
                it.dstPort == 443 && it.action == PacketAction.ALLOWED
            })
        } finally {
            echoRunning.set(false)
            runCatching { upstreamEchoSocket.close() }
            engine.stop()
            echoThread.join(1_000)
        }
    }

    // ==================== 6. DUAL-STACK NIO TCP + ICMPV4/V6 END-TO-END SELECTOR TEST ====================

    @Test(timeout = 15_000)
    fun dualStackVpnNioEngineRelaysTcpAndIcmpEchoThroughSelector() {
        val tunInbound = CopyOnWriteArrayList<ByteArray>()
        val synAckLatch = CountDownLatch(1)
        val tcpDataLatch = CountDownLatch(1)
        val icmpV4Latch = CountDownLatch(1)
        val icmpV6Latch = CountDownLatch(1)

        val tcpServer = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
        val tcpServerThread = Thread {
            try {
                val client = tcpServer.accept()
                client.soTimeout = 3_000
                val inStream = client.getInputStream()
                val buf = ByteArray(1024)
                val read = inStream.read(buf)
                if (read > 0) {
                    val out = client.getOutputStream()
                    out.write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK".toByteArray())
                    out.flush()
                }
                client.close()
            } catch (_: Exception) {
            }
        }.apply { isDaemon = true; start() }

        val engine = VpnNioEngine(
            protectTcpSocket = { true },
            protectUdpSocket = { true },
            writeToTun = { pkt ->
                tunInbound += pkt
                val ver = (pkt[0].toInt() ushr 4) and 0x0F
                if (ver == 4) {
                    val ip = PacketCodec.parseIpv4(pkt)
                    if (ip != null && ip.protocol == PacketCodec.PROTO_TCP) {
                        val tcp = PacketCodec.parseTcp(pkt, ip)
                        if (tcp != null && tcp.isSyn && tcp.isAck) synAckLatch.countDown()
                        if (tcp != null && tcp.payloadLength > 0) tcpDataLatch.countDown()
                    } else if (ip != null && ip.protocol == PacketCodec.PROTO_ICMP) {
                        val icmp = PacketCodec.parseIcmp(pkt, ip)
                        if (icmp?.type == PacketCodec.ICMPV4_ECHO_REPLY) icmpV4Latch.countDown()
                    }
                } else if (ver == 6) {
                    val ip6 = PacketCodec.parseIpv6Packet(pkt)
                    if (ip6 != null && ip6.nextHeader == PacketCodec.PROTO_ICMPV6) {
                        val icmp6 = PacketCodec.parseIcmpv6(pkt, ip6)
                        if (icmp6?.type == PacketCodec.ICMPV6_ECHO_REPLY) icmpV6Latch.countDown()
                    }
                }
            },
            compiledIndexProvider = { CompiledFirewallIndex.EMPTY },
            firewallEngine = FirewallDlpEngine(),
            domainAggregator = DomainTrafficAggregator(),
            profileIdProvider = { "prof-dual" },
            epochProvider = { 1L },
            upstreamDnsV4Provider = { "127.0.0.1" },
            icmpReachabilityChecker = { true }
        )

        try {
            engine.start()

            // 1. Real TCP handshake + HTTP request + response over NIO Selector SocketChannel
            val clientIp = byteArrayOf(10, 215.toByte(), 0, 1)
            val loopIp = byteArrayOf(127, 0, 0, 1)
            val synPkt = PacketCodec.buildIpv4TcpPacket(
                srcIp = clientIp,
                srcPort = 55123,
                dstIp = loopIp,
                dstPort = tcpServer.localPort,
                seqNum = 1_000L,
                ackNum = 0L,
                flags = PacketCodec.TCP_SYN,
                windowSize = 65535,
                mssOption = 1360,
                windowScaleOption = 4,
                id = 1
            )
            engine.enqueueTunPacket(synPkt, synPkt.size)
            assertTrue("Expected SYN-ACK via NIO Selector OP_CONNECT", synAckLatch.await(4, TimeUnit.SECONDS))

            val synAckRaw = tunInbound.first { raw ->
                val ip = PacketCodec.parseIpv4(raw) ?: return@first false
                ip.protocol == PacketCodec.PROTO_TCP && PacketCodec.parseTcp(raw, ip)?.isSyn == true
            }
            val synAckTcp = PacketCodec.parseTcp(synAckRaw, PacketCodec.parseIpv4(synAckRaw)!!)!!
            assertEquals(4, synAckTcp.windowScaleOption)

            val httpReq = "GET /ping HTTP/1.1\r\nHost: local.test\r\n\r\n".toByteArray()
            val ackAndReq = PacketCodec.buildIpv4TcpPacket(
                srcIp = clientIp,
                srcPort = 55123,
                dstIp = loopIp,
                dstPort = tcpServer.localPort,
                seqNum = 1_001L,
                ackNum = synAckTcp.seqNum + 1L,
                flags = PacketCodec.TCP_PSH or PacketCodec.TCP_ACK,
                windowSize = 65535,
                payload = httpReq,
                id = 2
            )
            engine.enqueueTunPacket(ackAndReq, ackAndReq.size)
            assertTrue("Expected upstream HTTP response relayed via NIO Selector OP_READ", tcpDataLatch.await(4, TimeUnit.SECONDS))

            val dataPkt = tunInbound.first { raw ->
                val ip = PacketCodec.parseIpv4(raw) ?: return@first false
                ip.protocol == PacketCodec.PROTO_TCP && (PacketCodec.parseTcp(raw, ip)?.payloadLength ?: 0) > 0
            }
            val dataIp = PacketCodec.parseIpv4(dataPkt)!!
            val dataTcp = PacketCodec.parseTcp(dataPkt, dataIp)!!
            val body = String(dataPkt, dataTcp.payloadOffset, dataTcp.payloadLength, Charsets.US_ASCII)
            assertTrue("Expected HTTP 200 OK payload, got: $body", body.contains("HTTP/1.1 200 OK"))

            // 2. ICMPv4 Echo Request -> Echo Reply synthesis
            val icmpV4Req = buildIcmpv4EchoRequest(clientIp, byteArrayOf(1, 1, 1, 1), 0x2222, 1, "ECHO4".toByteArray())
            engine.enqueueTunPacket(icmpV4Req, icmpV4Req.size)
            assertTrue("Expected synthesized ICMPv4 Echo Reply", icmpV4Latch.await(4, TimeUnit.SECONDS))

            // 3. ICMPv6 Echo Request -> Echo Reply synthesis
            val clientV6 = PacketCodec.parseIpv6Bytes("fd00:215::1")!!
            val dnsV6 = PacketCodec.parseIpv6Bytes("fd00:215::53")!!
            val icmpV6Req = buildIcmpv6EchoRequest(clientV6, dnsV6, 0x3333, 2, "ECHO6".toByteArray())
            engine.enqueueTunPacket(icmpV6Req, icmpV6Req.size)
            assertTrue("Expected synthesized ICMPv6 Echo Reply", icmpV6Latch.await(4, TimeUnit.SECONDS))
        } finally {
            runCatching { tcpServer.close() }
            engine.stop()
            tcpServerThread.join(1_000)
        }
    }

    // ==================== 7. FIX ROUND 1 REGRESSION TESTS ====================

    @Test
    fun halfCloseAndLastAckDoNotCloseSessionWhileFinPendingHasBufferedPayload() {
        val srcIp = byteArrayOf(10, 215.toByte(), 0, 1)
        val dstIp = byteArrayOf(93, 184.toByte(), 216.toByte(), 34)

        // Path A: CLOSE_WAIT -> LAST_ACK -> CLOSED with finPending=true must NOT return closeSession or expire mid-drain
        val smLastAck = TcpSessionStateMachine(
            isIpv6 = false,
            srcIpBytes = srcIp,
            srcPort = 56001,
            dstIpBytes = dstIp,
            dstPort = 80,
            initialClientSeq = 1_000L,
            initialServerSeq = 5_000L,
            outboundQueueCapacity = 2,
            createdAtMs = 1_000L
        )
        smLastAck.onUpstreamConnected(1_005L)
        smLastAck.onClientAck(5_001L, 65535, 1_010L)

        val req1 = "POST /a HTTP/1.1\r\nHost: x.test\r\n\r\n".toByteArray()
        val req2 = "BODY2".toByteArray()
        val reqFinal = "FINAL_A".toByteArray()
        var seq = 1_000L
        smLastAck.onClientSegment(seq, 5_001L, PacketCodec.TCP_PSH or PacketCodec.TCP_ACK, 65535, req1, 1_020L)
        seq += req1.size
        smLastAck.onClientSegment(seq, 5_001L, PacketCodec.TCP_PSH or PacketCodec.TCP_ACK, 65535, req2, 1_025L)
        seq += req2.size
        // Queue is 2/2 full; client sends PSH+FIN -> enters CLOSE_WAIT with finPending=true & pendingOverflowBytes
        smLastAck.onClientSegment(
            seq, 5_001L, PacketCodec.TCP_PSH or PacketCodec.TCP_ACK or PacketCodec.TCP_FIN, 65535, reqFinal, 1_030L
        )
        assertEquals(TcpSessionState.CLOSE_WAIT, smLastAck.state)
        assertTrue(smLastAck.finPending)
        assertTrue(smLastAck.hasOutboundDataPending())

        // Upstream hits EOF -> LAST_ACK; client immediately ACKs server's FIN before OP_WRITE drains queue
        smLastAck.onUpstreamEof(1_040L)
        assertEquals(TcpSessionState.LAST_ACK, smLastAck.state)
        val finalAckRes = smLastAck.onClientSegment(
            seq + reqFinal.size + 1L, smLastAck.serverSeq, PacketCodec.TCP_ACK, 65535, ByteArray(0), 1_050L
        )
        assertEquals(TcpSessionState.CLOSED, smLastAck.state)
        assertFalse("Must NOT close session while finPending/outboundQueue still has pending upload bytes", finalAckRes.closeSession)
        assertFalse("Must NOT report idle expired while draining pending upload bytes", smLastAck.isIdleExpired(1_070L))

        val dupAckRes = smLastAck.onClientSegment(
            seq + reqFinal.size + 1L, smLastAck.serverSeq, PacketCodec.TCP_ACK, 65535, ByteArray(0), 1_075L
        )
        assertFalse("Already-CLOSED session still draining outbound bytes must NOT close prematurely", dupAckRes.closeSession)

        // Drain slowly and verify 100% of bytes are written before shutdownOutput & close readiness
        val drainedA = ByteArrayOutputStream()
        var shutdownA = 0
        while (true) {
            val step = smLastAck.drainOneOutboundChunk(1_100L) { chunk ->
                drainedA.write(chunk)
                chunk.size
            }
            if (step.shutdownOutput) shutdownA++
            if (!step.moreToWrite && !smLastAck.finPending && step.wroteBytes == 0) break
        }
        assertEquals(1, shutdownA)
        assertEquals(String(req1) + "BODY2FINAL_A", String(drainedA.toByteArray()))
        assertTrue(smLastAck.isIdleExpired(1_110L))

        // Path B: UPSTREAM_FIN_SENT -> CLOSED (client sends PSH+FIN onto full queue after ACKing server FIN)
        val smHalf = TcpSessionStateMachine(
            isIpv6 = false,
            srcIpBytes = srcIp,
            srcPort = 56002,
            dstIpBytes = dstIp,
            dstPort = 80,
            initialClientSeq = 2_000L,
            initialServerSeq = 6_000L,
            outboundQueueCapacity = 2,
            createdAtMs = 2_000L
        )
        smHalf.onUpstreamConnected(2_005L)
        smHalf.onClientAck(6_001L, 65535, 2_010L)
        smHalf.onUpstreamEof(2_015L)
        assertEquals(TcpSessionState.UPSTREAM_FIN_SENT, smHalf.state)
        smHalf.onClientAck(smHalf.serverSeq, 65535, 2_020L)

        val up1 = "POST /up HTTP/1.1\r\nHost: up.test\r\n\r\n".toByteArray()
        val up2 = "MID".toByteArray()
        val upFinal = "TAIL".toByteArray()
        var uSeq = 2_000L
        smHalf.onClientSegment(uSeq, smHalf.serverSeq, PacketCodec.TCP_PSH or PacketCodec.TCP_ACK, 65535, up1, 2_030L)
        uSeq += up1.size
        smHalf.onClientSegment(uSeq, smHalf.serverSeq, PacketCodec.TCP_PSH or PacketCodec.TCP_ACK, 65535, up2, 2_035L)
        uSeq += up2.size
        val finPushRes = smHalf.onClientSegment(
            uSeq, smHalf.serverSeq, PacketCodec.TCP_PSH or PacketCodec.TCP_ACK or PacketCodec.TCP_FIN, 65535, upFinal, 2_040L
        )
        assertEquals(TcpSessionState.CLOSED, smHalf.state)
        assertTrue(smHalf.finPending)
        assertTrue(smHalf.hasOutboundDataPending())
        assertFalse("UPSTREAM_FIN_SENT -> CLOSED with buffered PSH+FIN must NOT close before drain", finPushRes.closeSession)
        assertFalse("runTimerSweep must NOT expire CLOSED session mid-drain", smHalf.isIdleExpired(2_060L))

        val drainedB = ByteArrayOutputStream()
        var shutdownB = 0
        while (true) {
            val step = smHalf.drainOneOutboundChunk(2_100L) { chunk ->
                drainedB.write(chunk)
                chunk.size
            }
            if (step.shutdownOutput) shutdownB++
            if (!step.moreToWrite && !smHalf.finPending && step.wroteBytes == 0) break
        }
        assertEquals(1, shutdownB)
        assertEquals(String(up1) + "MIDTAIL", String(drainedB.toByteArray()))
        assertTrue(smHalf.isIdleExpired(2_110L))
    }

    @Test(timeout = 15_000)
    fun upstreamTcpRelaySegmentsLargePayloadsWithinMtuAndNegotiatedMss() {
        // 1. Pure state machine segmentation check (IPv6 localMss=1340, clientMss=1460 -> segments <= 1340B, IPv6 pkt <= 1400B)
        val v6Sm = TcpSessionStateMachine(
            isIpv6 = true,
            srcIpBytes = PacketCodec.parseIpv6Bytes("fd00:215::1")!!,
            srcPort = 57001,
            dstIpBytes = PacketCodec.parseIpv6Bytes("2001:4860:4860::8888")!!,
            dstPort = 443,
            initialClientSeq = 100L,
            initialServerSeq = 500L,
            clientMss = 1460,
            createdAtMs = 1_000L
        )
        v6Sm.onUpstreamConnected(1_005L)
        v6Sm.onClientAck(501L, 65535, 1_010L)
        val bigV6Payload = ByteArray(3_100) { (it and 0x7F).toByte() }
        var v6IpId = 1
        val v6Segments = v6Sm.onUpstreamDataSegments(bigV6Payload, nowMs = 1_020L) { v6IpId++ }
        assertEquals(3, v6Segments.size)
        val reassembledV6 = ByteArrayOutputStream()
        for (pkt in v6Segments) {
            assertTrue("IPv6 TCP frame must stay <= 1500B (was ${pkt.size})", pkt.size <= 1500)
            val ip6 = PacketCodec.parseIpv6Packet(pkt)!!
            val tcp6 = PacketCodec.parseTcp(pkt, ip6)!!
            assertTrue(tcp6.payloadLength <= TcpSessionStateMachine.TCP_MSS_IPV6)
            reassembledV6.write(pkt, tcp6.payloadOffset, tcp6.payloadLength)
        }
        assertArrayEquals(bigV6Payload, reassembledV6.toByteArray())

        // 2. End-to-end NIO Selector TCP relay with >4 KB upstream burst and negotiated clientMss = 1000
        val expectedPayload = ByteArray(4_500) { idx -> ('A'.code + (idx % 26)).toByte() }
        val tcpServer = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
        val serverThread = Thread {
            try {
                val client = tcpServer.accept()
                client.soTimeout = 3_000
                val buf = ByteArray(1024)
                val r = client.getInputStream().read(buf)
                if (r > 0) {
                    client.getOutputStream().write(expectedPayload)
                    client.getOutputStream().flush()
                }
                client.close()
            } catch (_: Exception) {
            }
        }.apply { isDaemon = true; start() }

        val tunInbound = CopyOnWriteArrayList<ByteArray>()
        val synAckLatch = CountDownLatch(1)
        val receivedBytes = AtomicInteger(0)
        val allBytesLatch = CountDownLatch(1)

        val engine = VpnNioEngine(
            protectTcpSocket = { true },
            protectUdpSocket = { true },
            writeToTun = { pkt ->
                tunInbound += pkt
                val ip = PacketCodec.parseIpv4(pkt)
                if (ip != null && ip.protocol == PacketCodec.PROTO_TCP) {
                    val tcp = PacketCodec.parseTcp(pkt, ip)
                    if (tcp != null) {
                        if (tcp.isSyn && tcp.isAck) synAckLatch.countDown()
                        if (tcp.payloadLength > 0 && receivedBytes.addAndGet(tcp.payloadLength) >= expectedPayload.size) {
                            allBytesLatch.countDown()
                        }
                    }
                }
            },
            compiledIndexProvider = { CompiledFirewallIndex.EMPTY },
            firewallEngine = FirewallDlpEngine(),
            domainAggregator = DomainTrafficAggregator(),
            profileIdProvider = { "prof-mss" },
            epochProvider = { 1L },
            upstreamDnsV4Provider = { "127.0.0.1" }
        )

        try {
            engine.start()
            val clientIp = byteArrayOf(10, 215.toByte(), 0, 1)
            val loopIp = byteArrayOf(127, 0, 0, 1)

            val syn = PacketCodec.buildIpv4TcpPacket(
                srcIp = clientIp,
                srcPort = 57111,
                dstIp = loopIp,
                dstPort = tcpServer.localPort,
                seqNum = 10_000L,
                ackNum = 0L,
                flags = PacketCodec.TCP_SYN,
                windowSize = 65535,
                mssOption = 1000,
                id = 1
            )
            engine.enqueueTunPacket(syn, syn.size)
            assertTrue("Expected SYN-ACK", synAckLatch.await(4, TimeUnit.SECONDS))

            val synAckRaw = tunInbound.first { raw ->
                val ip = PacketCodec.parseIpv4(raw) ?: return@first false
                ip.protocol == PacketCodec.PROTO_TCP && PacketCodec.parseTcp(raw, ip)?.isSyn == true
            }
            val synAckTcp = PacketCodec.parseTcp(synAckRaw, PacketCodec.parseIpv4(synAckRaw)!!)!!
            val serverIsn = synAckTcp.seqNum

            val req = "GET /large HTTP/1.1\r\nHost: mss.test\r\n\r\n".toByteArray()
            val reqPkt = PacketCodec.buildIpv4TcpPacket(
                srcIp = clientIp,
                srcPort = 57111,
                dstIp = loopIp,
                dstPort = tcpServer.localPort,
                seqNum = 10_001L,
                ackNum = serverIsn + 1L,
                flags = PacketCodec.TCP_PSH or PacketCodec.TCP_ACK,
                windowSize = 65535,
                payload = req,
                id = 2
            )
            engine.enqueueTunPacket(reqPkt, reqPkt.size)

            assertTrue("Expected full 4,500B upstream payload via NIO Selector", allBytesLatch.await(5, TimeUnit.SECONDS))

            val bySeq = sortedMapOf<Long, ByteArray>()
            for (raw in tunInbound) {
                val ip = PacketCodec.parseIpv4(raw) ?: continue
                if (ip.protocol != PacketCodec.PROTO_TCP) continue
                assertTrue("Every emitted TUN packet MUST be <= 1500B (was ${raw.size})", raw.size <= 1500)
                val tcp = PacketCodec.parseTcp(raw, ip) ?: continue
                if (tcp.payloadLength > 0) {
                    assertTrue(
                        "TCP segment payload MUST respect negotiated clientMss=1000 (was ${tcp.payloadLength})",
                        tcp.payloadLength <= 1000
                    )
                    bySeq[tcp.seqNum] = raw.copyOfRange(tcp.payloadOffset, tcp.payloadOffset + tcp.payloadLength)
                }
            }
            assertTrue("Multi-MSS 4,500B payload must split into >= 5 segments at MSS=1000", bySeq.size >= 5)
            val reassembled = ByteArrayOutputStream()
            bySeq.values.forEach { reassembled.write(it) }
            assertArrayEquals(expectedPayload, reassembled.toByteArray())
        } finally {
            runCatching { tcpServer.close() }
            engine.stop()
            serverThread.join(1_000)
        }
    }

    @Test(timeout = 15_000)
    fun dnsResponseRecordsDomainTrafficOnceWithoutDoubleCounting() {
        val dnsDomain = "single-count.example"
        val dnsQueryPayload = buildMinimalDnsQuery(dnsDomain, txId = 0x4242)
        val dnsRespPayload = buildMinimalDnsAResponse(dnsDomain, txId = 0x4242, answerIp = byteArrayOf(93, 184.toByte(), 216.toByte(), 34))

        val dnsServer = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val dnsRunning = AtomicBoolean(true)
        val dnsThread = Thread {
            val buf = ByteArray(1024)
            while (dnsRunning.get()) {
                val dp = DatagramPacket(buf, buf.size)
                try {
                    dnsServer.receive(dp)
                    dnsServer.send(DatagramPacket(dnsRespPayload, dnsRespPayload.size, dp.address, dp.port))
                } catch (_: Exception) {
                    break
                }
            }
        }.apply { isDaemon = true; start() }

        val domainAggregator = DomainTrafficAggregator()
        val replyLatch = CountDownLatch(1)
        val engine = VpnNioEngine(
            protectTcpSocket = { true },
            protectUdpSocket = { true },
            writeToTun = { pkt ->
                val ip = PacketCodec.parseIpv4(pkt)
                val udp = ip?.let { PacketCodec.parseUdp(pkt, it) }
                if (udp != null && udp.srcPort == 53) {
                    replyLatch.countDown()
                }
            },
            compiledIndexProvider = { CompiledFirewallIndex.EMPTY },
            firewallEngine = FirewallDlpEngine(),
            domainAggregator = domainAggregator,
            profileIdProvider = { "prof-dns" },
            epochProvider = { 1L },
            upstreamDnsV4Provider = { "127.0.0.1" },
            upstreamDnsPortProvider = { dnsServer.localPort }
        )

        try {
            engine.start()
            val clientIp = byteArrayOf(10, 215.toByte(), 0, 1)
            val virtualDns = byteArrayOf(10, 215.toByte(), 0, 53)
            val queryPkt = PacketCodec.buildIpv4UdpPacket(clientIp, 58111, virtualDns, 53, dnsQueryPayload, id = 1)
            engine.enqueueTunPacket(queryPkt, queryPkt.size)

            assertTrue("Expected DNS reply back to TUN", replyLatch.await(4, TimeUnit.SECONDS))
            val stat = domainAggregator.snapshot("prof-dns").firstOrNull { it.domain == dnsDomain }
            assertNotNull(stat)
            assertEquals("DNS query + response must count as 2 events (never double-counting response)", 2L, stat!!.queryCount)
            assertEquals(queryPkt.size.toLong(), stat.bytesOut)
            assertEquals("DNS response bytesIn must be recorded exactly once", dnsRespPayload.size.toLong(), stat.bytesIn)

            // Regression check for NetSentinelVpnService epoch guard on onTrafficSample
            assertTrue(NetSentinelVpnService.shouldCommitStatsForEpoch(snapshotEpoch = 5L, syncedEpoch = 5L))
            assertFalse(NetSentinelVpnService.shouldCommitStatsForEpoch(snapshotEpoch = 4L, syncedEpoch = 5L))
        } finally {
            dnsRunning.set(false)
            runCatching { dnsServer.close() }
            engine.stop()
            dnsThread.join(1_000)
        }
    }

    private fun buildMinimalDnsQuery(domain: String, txId: Int): ByteArray {
        val out = ByteArrayOutputStream()
        out.write((txId ushr 8) and 0xFF); out.write(txId and 0xFF)
        out.write(0x01); out.write(0x00) // RD=1
        out.write(0x00); out.write(0x01) // QD=1
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        for (lbl in domain.split('.')) {
            val b = lbl.toByteArray(Charsets.US_ASCII)
            out.write(b.size); out.write(b)
        }
        out.write(0x00)
        out.write(0x00); out.write(0x01) // QTYPE=A
        out.write(0x00); out.write(0x01) // QCLASS=IN
        return out.toByteArray()
    }

    private fun buildMinimalDnsAResponse(domain: String, txId: Int, answerIp: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write((txId ushr 8) and 0xFF); out.write(txId and 0xFF)
        out.write(0x81); out.write(0x80) // QR=1, RD=1, RA=1
        out.write(0x00); out.write(0x01) // QD=1
        out.write(0x00); out.write(0x01) // AN=1
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        for (lbl in domain.split('.')) {
            val b = lbl.toByteArray(Charsets.US_ASCII)
            out.write(b.size); out.write(b)
        }
        out.write(0x00)
        out.write(0x00); out.write(0x01)
        out.write(0x00); out.write(0x01)
        out.write(0xC0); out.write(0x0C) // pointer to question name
        out.write(0x00); out.write(0x01) // A
        out.write(0x00); out.write(0x01) // IN
        out.write(0x00); out.write(0x00); out.write(0x00); out.write(0x3C)
        out.write(0x00); out.write(0x04)
        out.write(answerIp)
        return out.toByteArray()
    }

    private fun buildIcmpv4EchoRequest(
        srcIp: ByteArray,
        dstIp: ByteArray,
        identifier: Int,
        sequence: Int,
        payload: ByteArray
    ): ByteArray {
        val reply = PacketCodec.buildIpv4IcmpEchoReply(srcIp, dstIp, identifier, sequence, payload, id = 77)
        reply[20] = PacketCodec.ICMPV4_ECHO_REQUEST.toByte()
        PacketCodec.writeU16(reply, 22, 0)
        PacketCodec.writeU16(reply, 22, PacketCodec.computeChecksum(reply, 20, 8 + payload.size))
        return reply
    }

    private fun buildIcmpv6EchoRequest(
        srcIp: ByteArray,
        dstIp: ByteArray,
        identifier: Int,
        sequence: Int,
        payload: ByteArray
    ): ByteArray {
        val reply = PacketCodec.buildIpv6IcmpEchoReply(srcIp, dstIp, identifier, sequence, payload)
        reply[40] = PacketCodec.ICMPV6_ECHO_REQUEST.toByte()
        PacketCodec.writeU16(reply, 42, 0)
        PacketCodec.writeU16(reply, 42, PacketCodec.computeIpv6TransportChecksum(srcIp, dstIp, PacketCodec.PROTO_ICMPV6, reply, 40, 8 + payload.size))
        return reply
    }

    // ==================== HELPER: REAL RFC 9001 QUIC INITIAL PACKET ====================

    private fun buildTestQuicInitialPacket(sni: String): ByteArray {
        val hostBytes = sni.toByteArray(Charsets.US_ASCII)
        val sniEntryLen = 3 + hostBytes.size
        val sniExtLen = 2 + sniEntryLen
        val extOut = ByteArrayOutputStream().apply {
            write(0x00); write(0x00)
            write((sniExtLen ushr 8) and 0xFF); write(sniExtLen and 0xFF)
            write((sniEntryLen ushr 8) and 0xFF); write(sniEntryLen and 0xFF)
            write(0x00)
            write((hostBytes.size ushr 8) and 0xFF); write(hostBytes.size and 0xFF)
            write(hostBytes)
            // ALPN "h3"
            write(0x00); write(0x10)
            write(0x00); write(0x05)
            write(0x00); write(0x03)
            write(0x02); write('h'.code); write('3'.code)
            // supported_versions TLS 1.3
            write(0x00); write(0x2B); write(0x00); write(0x03); write(0x02); write(0x03); write(0x04)
        }.toByteArray()

        val body = ByteArrayOutputStream().apply {
            write(0x03); write(0x03)
            write(ByteArray(32) { 0x33 })
            write(0x00) // session id
            write(0x00); write(0x02); write(0x13); write(0x01)
            write(0x01); write(0x00)
            write((extOut.size ushr 8) and 0xFF); write(extOut.size and 0xFF)
            write(extOut)
        }.toByteArray()

        val clientHello = ByteArrayOutputStream().apply {
            write(0x01)
            write((body.size ushr 16) and 0xFF)
            write((body.size ushr 8) and 0xFF)
            write(body.size and 0xFF)
            write(body)
        }.toByteArray()

        val dcid = byteArrayOf(0x83.toByte(), 0x94.toByte(), 0xc8.toByte(), 0xf0.toByte(), 0x3e, 0x51, 0x57, 0x08)
        val scid = byteArrayOf(0x01, 0x02, 0x03, 0x04)
        val salt = byteArrayOf(
            0x38, 0x76, 0x2c, 0xf7.toByte(), 0xf5.toByte(), 0x59, 0x34, 0xb3.toByte(),
            0x4d, 0x17, 0x9a.toByte(), 0xe6.toByte(), 0xa4.toByte(), 0xc8.toByte(), 0x0c, 0xad.toByte(),
            0xcc.toByte(), 0xbb.toByte(), 0x7f, 0x0a
        )
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(salt, "HmacSHA256"))
        val initialSecret = mac.doFinal(dcid)
        val clientInitialSecret = hkdfExpandLabel(initialSecret, "client in", 32)
        val key = hkdfExpandLabel(clientInitialSecret, "quic key", 16)
        val iv = hkdfExpandLabel(clientInitialSecret, "quic iv", 12)
        val hpKey = hkdfExpandLabel(clientInitialSecret, "quic hp", 16)

        val frameOut = ByteArrayOutputStream().apply {
            write(0x06)
            writeQuicVarInt(this, 0)
            writeQuicVarInt(this, clientHello.size)
            write(clientHello)
            while (size() < 32) write(0x00)
        }.toByteArray()

        val pnLen = 2
        val pnBytes = byteArrayOf(0x00, 0x01)
        val payloadAndPnLen = pnLen + frameOut.size + 16
        val hdr = ByteArrayOutputStream().apply {
            write(0xC0 or (pnLen - 1))
            write(0x00); write(0x00); write(0x00); write(0x01)
            write(dcid.size); write(dcid)
            write(scid.size); write(scid)
            write(0x00)
            writeQuicVarInt(this, payloadAndPnLen)
        }
        val pnOffset = hdr.size()
        hdr.write(pnBytes)
        val aad = hdr.toByteArray()

        val nonce = iv.copyOf()
        nonce[11] = (nonce[11].toInt() xor 0x01).toByte()
        val gcm = Cipher.getInstance("AES/GCM/NoPadding")
        gcm.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        gcm.updateAAD(aad)
        val ciphertext = gcm.doFinal(frameOut)
        val packet = aad + ciphertext

        val sample = packet.copyOfRange(pnOffset + 4, pnOffset + 20)
        val ecb = Cipher.getInstance("AES/ECB/NoPadding")
        ecb.init(Cipher.ENCRYPT_MODE, SecretKeySpec(hpKey, "AES"))
        val mask = ecb.doFinal(sample)
        packet[0] = (packet[0].toInt() xor (mask[0].toInt() and 0x0F)).toByte()
        for (i in 0 until pnLen) {
            packet[pnOffset + i] = (packet[pnOffset + i].toInt() xor (mask[1 + i].toInt() and 0xFF)).toByte()
        }
        return packet
    }

    private fun writeQuicVarInt(out: ByteArrayOutputStream, v: Int) {
        if (v < 64) out.write(v)
        else {
            out.write(0x40 or ((v ushr 8) and 0x3F))
            out.write(v and 0xFF)
        }
    }

    private fun hkdfExpandLabel(secret: ByteArray, label: String, len: Int): ByteArray {
        val fullLabel = ("tls13 $label").toByteArray(Charsets.US_ASCII)
        val info = ByteArrayOutputStream().apply {
            write((len ushr 8) and 0xFF); write(len and 0xFF)
            write(fullLabel.size); write(fullLabel)
            write(0x00)
        }.toByteArray()
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(secret, "HmacSHA256"))
        val out = ByteArrayOutputStream()
        var prev = ByteArray(0)
        var counter = 1
        while (out.size() < len) {
            mac.reset()
            mac.update(prev); mac.update(info); mac.update(counter.toByte())
            prev = mac.doFinal()
            out.write(prev)
            counter++
        }
        return out.toByteArray().copyOf(len)
    }

    // ==================== 8. FINAL FIX WAVE I6 REGRESSION TESTS ====================

    @Test(timeout = 15_000)
    fun blockedIcmpV4AndV6RecordBlockedActionIncrementHitsAndDropEchoReply() {
        val rules = listOf(
            FirewallRule(id = "blk-icmp-v4", type = RuleType.BLOCK_IP, value = "198.51.100.99", enabled = true),
            FirewallRule(id = "blk-icmp-v6", type = RuleType.BLOCK_IP, value = "2001:db8:bad::99", enabled = true)
        )
        val compiled = CompiledFirewallIndex.compile(rules, emptyMap())
        val recordedPackets = CopyOnWriteArrayList<PacketRecord>()
        val ruleHitIds = CopyOnWriteArrayList<String>()
        val tunInbound = CopyOnWriteArrayList<ByteArray>()
        val allowedLatch = CountDownLatch(1)

        val engine = VpnNioEngine(
            protectTcpSocket = { true },
            protectUdpSocket = { true },
            writeToTun = { pkt ->
                tunInbound += pkt
                val ver = (pkt[0].toInt() ushr 4) and 0x0F
                if (ver == 4) {
                    val ip = PacketCodec.parseIpv4(pkt)
                    if (ip?.srcIp == "1.1.1.1") allowedLatch.countDown()
                }
            },
            compiledIndexProvider = { compiled },
            firewallEngine = FirewallDlpEngine(),
            domainAggregator = DomainTrafficAggregator(),
            profileIdProvider = { "prof-icmp-blk" },
            epochProvider = { 1L },
            upstreamDnsV4Provider = { "127.0.0.1" },
            onPacketRecorded = { pkt, _ -> recordedPackets += pkt },
            onRuleHit = { ruleId, _ -> ruleHitIds += ruleId },
            icmpReachabilityChecker = { true }
        )

        try {
            engine.start()
            val srcV4 = byteArrayOf(10, 215.toByte(), 0, 1)
            val blkV4 = byteArrayOf(198.toByte(), 51, 100, 99)
            val allowV4 = byteArrayOf(1, 1, 1, 1)
            val srcV6 = PacketCodec.parseIpv6Bytes("fd00:215::1")!!
            val blkV6 = PacketCodec.parseIpv6Bytes("2001:db8:bad::99")!!

            val pktBlkV4 = buildIcmpv4EchoRequest(srcV4, blkV4, 0x1010, 1, "B4".toByteArray())
            val pktBlkV6 = buildIcmpv6EchoRequest(srcV6, blkV6, 0x2020, 2, "B6".toByteArray())
            val pktAllowV4 = buildIcmpv4EchoRequest(srcV4, allowV4, 0x3030, 3, "OK".toByteArray())

            engine.enqueueTunPacket(pktBlkV4, pktBlkV4.size)
            engine.enqueueTunPacket(pktBlkV6, pktBlkV6.size)
            engine.enqueueTunPacket(pktAllowV4, pktAllowV4.size)

            assertTrue("Allowed ICMPv4 must still receive reply", allowedLatch.await(4, TimeUnit.SECONDS))
            val waitRecordedDeadline = System.currentTimeMillis() + 2_000L
            while (recordedPackets.size < 3 && System.currentTimeMillis() < waitRecordedDeadline) {
                Thread.sleep(15L)
            }

            val recBlkV4 = recordedPackets.firstOrNull { it.dstIp == "198.51.100.99" }
            val recBlkV6 = recordedPackets.firstOrNull { it.dstIp == "2001:db8:bad::99" }
            val recAllowV4 = recordedPackets.firstOrNull { it.dstIp == "1.1.1.1" }
            assertNotNull(recBlkV4)
            assertNotNull(recBlkV6)
            assertNotNull(recAllowV4)
            assertEquals("Blocked ICMPv4 must record PacketAction.BLOCKED", PacketAction.BLOCKED, recBlkV4!!.action)
            assertEquals("Blocked ICMPv6 must record PacketAction.BLOCKED", PacketAction.BLOCKED, recBlkV6!!.action)
            assertEquals(PacketAction.ALLOWED, recAllowV4!!.action)
            assertTrue("Blocked ICMPv4 rule hit must increment", "blk-icmp-v4" in ruleHitIds)
            assertTrue("Blocked ICMPv6 rule hit must increment", "blk-icmp-v6" in ruleHitIds)
            assertTrue(
                "Blocked ICMP targets must never produce replies",
                tunInbound.none { raw ->
                    val ver = (raw[0].toInt() ushr 4) and 0x0F
                    (ver == 4 && PacketCodec.parseIpv4(raw)?.srcIp == "198.51.100.99") ||
                        (ver == 6 && PacketCodec.parseIpv6Packet(raw)?.srcIp == "2001:db8:bad::99")
                }
            )
        } finally {
            engine.stop()
        }
    }

    @Test(timeout = 15_000)
    fun burstOver256InboundPacketsDrainsWithoutReactorSleep() {
        val totalPackets = 2_048 // 8 turns at 256 cap -> 7 * 50ms = >=350ms if buggy select() sleeps
        val repliesLatch = CountDownLatch(totalPackets)
        val engine = VpnNioEngine(
            protectTcpSocket = { true },
            protectUdpSocket = { true },
            writeToTun = { repliesLatch.countDown() },
            compiledIndexProvider = { CompiledFirewallIndex.EMPTY },
            firewallEngine = FirewallDlpEngine(),
            domainAggregator = DomainTrafficAggregator(),
            profileIdProvider = { "prof-burst" },
            epochProvider = { 1L },
            upstreamDnsV4Provider = { "127.0.0.1" }
        )

        try {
            val clientIp = byteArrayOf(10, 215.toByte(), 0, 1)
            val localTunIp = byteArrayOf(10, 215.toByte(), 0, 1)
            val prebuilt = Array(totalPackets) { i ->
                buildIcmpv4EchoRequest(clientIp, localTunIp, 0x4444, i and 0xFFFF, "P".toByteArray())
            }
            engine.start()
            Thread.sleep(30L) // let reactor thread enter initial select()

            val t0 = System.nanoTime()
            for (pkt in prebuilt) {
                assertTrue(engine.enqueueTunPacket(pkt, pkt.size))
            }
            assertTrue("All $totalPackets burst packets must drain", repliesLatch.await(4, TimeUnit.SECONDS))
            val elapsedMs = (System.nanoTime() - t0) / 1_000_000L
            assertTrue(
                "Burst of $totalPackets packets should drain with selectNow() well under 220ms (took ${elapsedMs}ms)",
                elapsedMs < 220L
            )
        } finally {
            engine.stop()
        }
    }

    @Test
    fun selectUpstreamDnsIpv6StripsZoneAndAllowsRouterUlaAndLinkLocal() {
        // Excludes virtual DNS, loopback, unspecified
        assertEquals(
            "",
            NetSentinelVpnService.selectUpstreamDnsIpv6(listOf("fd00:215::53", "fd00:215::1", "fd00:0215:0000::53", "::1", "::"))
        )
        // Allows router/ISP ULA outside fd00:215::/32
        assertEquals(
            "fd12:3456:789a::1",
            NetSentinelVpnService.selectUpstreamDnsIpv6(listOf("fd00:215::53", "fd12:3456:789a::1"))
        )
        // Allows link-local fe80::/10 and strips %zone interface suffix
        assertEquals(
            "fe80::1",
            NetSentinelVpnService.selectUpstreamDnsIpv6(listOf("fe80::1%wlan0"))
        )
        // Strips %zone on global IPv6 too
        assertEquals(
            "2001:4860:4860::8888",
            NetSentinelVpnService.selectUpstreamDnsIpv6(listOf("::1", "2001:4860:4860::8888%eth0"))
        )
    }
}
