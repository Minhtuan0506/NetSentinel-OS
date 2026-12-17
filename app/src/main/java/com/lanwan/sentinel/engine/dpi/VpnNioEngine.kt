package com.lanwan.sentinel.engine.dpi

import com.lanwan.sentinel.model.*
import java.io.ByteArrayOutputStream
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.StandardSocketOptions
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.SocketChannel
import java.security.SecureRandom
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.math.min

/**
 * Dual-stack (IPv4 + IPv6) single-Selector non-blocking Java NIO VPN data plane.
 *
 * CRITICAL Android ojluni safety invariant:
 * Every [SocketChannel] and [DatagramChannel] calls `configureBlocking(false)` BEFORE
 * `protect(channel.socket())` and `connect()`. Blocking `socket().getInputStream()`,
 * `socket().getOutputStream()`, `soTimeout`, `receive()`, and `send()` are NEVER called.
 */
class VpnNioEngine(
    private val protectTcpSocket: (Socket) -> Boolean,
    private val protectUdpSocket: (DatagramSocket) -> Boolean,
    private val writeToTun: (ByteArray) -> Unit,
    private val compiledIndexProvider: () -> CompiledFirewallIndex,
    private val firewallEngine: FirewallDlpEngine,
    private val domainAggregator: DomainTrafficAggregator,
    private val profileIdProvider: () -> String,
    private val epochProvider: () -> Long,
    private val upstreamDnsV4Provider: () -> String,
    private val upstreamDnsV6Provider: () -> String = { "" },
    private val upstreamDnsPortProvider: () -> Int = { 53 },
    private val dlpThresholdMbProvider: () -> Int = { 25 },
    private val onPacketRecorded: (PacketRecord, Long) -> Unit = { _, _ -> },
    private val onRuleHit: (String, Long) -> Unit = { _, _ -> },
    private val onAlert: (AlertSeverity, AlertCategory, String, String, String, String, Long) -> Unit = { _, _, _, _, _, _, _ -> },
    private val onTrafficSample: (TrafficSample, List<DlpDestinationStat>, List<DomainTrafficStat>, Long, Boolean) -> Unit = { _, _, _, _, _ -> },
    private val onBeforePacketProcessed: () -> Unit = {},
    private val icmpReachabilityChecker: (InetAddress) -> Boolean = { addr ->
        runCatching { addr.isReachable(1500) }.getOrDefault(false)
    },
    private val tunMtuProvider: () -> Int = { TUN_MTU },
    private val lowRamDevice: Boolean = false
) {
    private data class FlowKey(
        val isIpv6: Boolean,
        val srcIp: String,
        val srcPort: Int,
        val dstIp: String,
        val dstPort: Int
    )

    private sealed interface NioSession {
        val key: FlowKey
        var lastActiveMs: Long
    }

    private class UdpNioSession(
        override val key: FlowKey,
        val isIpv6: Boolean,
        val srcIpBytes: ByteArray,
        val dstIpBytes: ByteArray,
        val actualDstIp: String,
        val channel: DatagramChannel,
        var selectionKey: SelectionKey?,
        val profileId: String,
        val profileEpoch: Long,
        var hostOrSni: String = "",
        override var lastActiveMs: Long = System.currentTimeMillis()
    ) : NioSession

    private class TcpNioSession(
        override val key: FlowKey,
        val isIpv6: Boolean,
        val srcIpBytes: ByteArray,
        val dstIpBytes: ByteArray,
        val actualDstIp: String,
        val channel: SocketChannel,
        var selectionKey: SelectionKey?,
        val profileId: String,
        val profileEpoch: Long,
        val stateMachine: TcpSessionStateMachine,
        var hostOrSni: String = "",
        var ja4Fingerprint: String = "",
        var initialDpiEvaluated: Boolean = false,
        var isEncryptedTlsSession: Boolean = false,
        val tcpDnsRespBuffer: ByteArrayOutputStream? = if (key.dstPort == 53) ByteArrayOutputStream(512) else null,
        override var lastActiveMs: Long = System.currentTimeMillis()
    ) : NioSession

    private data class CachedDomainEntry(
        val domain: String,
        val expiresAtMs: Long,
        val ambiguous: Boolean = false
    )

    private val maxTotalSessions: Int = if (lowRamDevice) LOW_RAM_MAX_TOTAL_SESSIONS else MAX_TOTAL_SESSIONS
    private val maxPendingTunPackets: Int = if (lowRamDevice) LOW_RAM_MAX_PENDING_TUN_PACKETS else MAX_PENDING_TUN_PACKETS
    private val maxIpDomainCache: Int = if (lowRamDevice) LOW_RAM_MAX_IP_DOMAIN_CACHE else MAX_IP_DOMAIN_CACHE
    private val tcpOutboundQueueCapacity: Int = if (lowRamDevice) LOW_RAM_TCP_OUTBOUND_QUEUE_CAPACITY else TcpSessionStateMachine.OUTBOUND_QUEUE_CAPACITY
    private val tcpMaxOutboundBytes: Int = if (lowRamDevice) LOW_RAM_TCP_MAX_OUTBOUND_BYTES else TcpSessionStateMachine.DEFAULT_MAX_OUTBOUND_BYTES

    private val running = AtomicBoolean(false)
    private val selectorSleeping = AtomicBoolean(false)
    private val inboundTunQueue = ConcurrentLinkedQueue<ByteArray>()
    private val inboundQueueSize = AtomicInteger(0)

    private val udpSessions = HashMap<FlowKey, UdpNioSession>()
    private val tcpSessions = HashMap<FlowKey, TcpNioSession>()

    private val ipToDomainCache = object : LinkedHashMap<String, CachedDomainEntry>(512, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, CachedDomainEntry>?): Boolean =
            size > maxIpDomainCache
    }

    private val quicInitialCache = DpiInspector.QuicInitialReassemblyCache()
    private val sweepCloseUdpScratch = ArrayList<UdpNioSession>(16)
    private val sweepCloseTcpScratch = ArrayList<Pair<TcpNioSession, Boolean>>(16)

    private val isnKey0: Long
    private val isnKey1: Long

    init {
        val sr = SecureRandom()
        isnKey0 = sr.nextLong()
        isnKey1 = sr.nextLong()
    }

    private val ipIdCounter = AtomicInteger(1)
    private val packetIdSeq = AtomicLong(1L)
    private val secBytesIn = AtomicLong(0L)
    private val secBytesOut = AtomicLong(0L)
    private val secPackets = AtomicInteger(0)
    val protectFailureCount = AtomicLong(0L)

    @Volatile
    private var statsTelemetryActive: Boolean = false

    @Volatile
    private var lastStatsTickMs: Long = System.currentTimeMillis()

    @Volatile
    private var selector: Selector? = null

    @Volatile
    private var reactorThread: Thread? = null

    @Volatile
    private var resetRequested: Boolean = false

    private val icmpProbePool = Executors.newFixedThreadPool(MAX_ICMP_PROBE_THREADS) { r ->
        Thread(r, "NetSentinel-IcmpProbe").apply { isDaemon = true }
    }

    // Direct ByteBuffer slabs owned exclusively by the single Selector reactor thread
    private val udpReadSlab = ByteBuffer.allocateDirect(if (lowRamDevice) LOW_RAM_UDP_READ_SLAB_BYTES else UDP_READ_SLAB_BYTES)
    private val tcpReadSlab = ByteBuffer.allocateDirect(TCP_READ_SLAB_BYTES)
    private val writeSlab = ByteBuffer.allocateDirect(if (lowRamDevice) LOW_RAM_WRITE_SLAB_BYTES else WRITE_SLAB_BYTES)

    fun protectFailureCount(): Long = protectFailureCount.get()

    internal fun maxTotalSessionsLimit(): Int = maxTotalSessions

    internal fun maxPendingTunPacketsLimit(): Int = maxPendingTunPackets

    internal fun cachedDomainEntryCount(): Int = ipToDomainCache.size

    internal fun isCachedDomainAmbiguous(ip: String): Boolean = ipToDomainCache[ip]?.ambiguous == true

    fun start() {
        if (running.getAndSet(true)) return
        val sel = Selector.open()
        selector = sel
        val thread = Thread({ reactorLoop(sel) }, "NetSentinel-NioReactor").apply {
            isDaemon = true
            start()
        }
        reactorThread = thread
    }

    fun stop() {
        if (!running.getAndSet(false)) {
            runCatching { selector?.close() }
            icmpProbePool.shutdownNow()
            return
        }
        wakeSelector(force = true)
        reactorThread?.let { t ->
            runCatching { t.join(1_500L) }
        }
        runCatching { selector?.close() }
        selector = null
        reactorThread = null
        icmpProbePool.shutdownNow()
    }

    fun requestResetSessions() {
        resetRequested = true
        wakeSelectorIfSleeping()
    }

    fun enqueueTunPacket(raw: ByteArray, length: Int = raw.size): Boolean {
        if (!running.get() || length <= 0 || length > raw.size) return false
        if (inboundQueueSize.get() >= maxPendingTunPackets) return false
        val copy = if (length == raw.size) raw.copyOf() else raw.copyOfRange(0, length)
        inboundQueueSize.incrementAndGet()
        inboundTunQueue.offer(copy)
        wakeSelectorIfSleeping()
        return true
    }

    private fun wakeSelectorIfSleeping() {
        if (selectorSleeping.compareAndSet(true, false)) {
            selector?.wakeup()
        }
    }

    private fun wakeSelector(force: Boolean) {
        if (force) {
            selectorSleeping.set(false)
            selector?.wakeup()
        } else {
            wakeSelectorIfSleeping()
        }
    }

    fun activeSessionCount(): Int = udpSessions.size + tcpSessions.size

    internal fun computeNextSelectTimeoutMs(nowMs: Long): Long {
        if (inboundTunQueue.isNotEmpty() || resetRequested) return 0L
        val quicExp = quicInitialCache.nextExpiryAtMs(nowMs)
        val hasSessions = tcpSessions.isNotEmpty() || udpSessions.isNotEmpty()
        val hasPendingTelemetry = statsTelemetryActive || secPackets.get() > 0

        if (!hasSessions && quicExp == null) {
            if (!hasPendingTelemetry) return -1L
            val nextStats = lastStatsTickMs + STATS_TICK_INTERVAL_MS
            return (nextStats - nowMs).coerceIn(1L, STATS_MAX_HEARTBEAT_MS)
        }

        var minDeadlineMs = Long.MAX_VALUE
        for (u in udpSessions.values) {
            val d = u.lastActiveMs + UDP_IDLE_TIMEOUT_MS
            if (d < minDeadlineMs) minDeadlineMs = d
        }
        for (t in tcpSessions.values) {
            val sm = t.stateMachine
            if (!sm.dpiInspected && sm.dpiHoldStartedAtMs > 0L) {
                val dpiD = sm.dpiHoldStartedAtMs + TcpSessionStateMachine.INITIAL_DPI_HOLD_MS
                if (dpiD < minDeadlineMs) minDeadlineMs = dpiD
            }
            sm.nextRetransmitAtMs()?.let { rtoD ->
                if (rtoD < minDeadlineMs) minDeadlineMs = rtoD
            }
            val idleD = sm.nextIdleExpiryAtMs()
            if (idleD < minDeadlineMs) minDeadlineMs = idleD
        }
        if (quicExp != null && quicExp < minDeadlineMs) {
            minDeadlineMs = quicExp
        }
        if (hasPendingTelemetry || hasSessions) {
            val statsD = lastStatsTickMs + STATS_TICK_INTERVAL_MS
            if (statsD < minDeadlineMs) minDeadlineMs = statsD
        }
        if (minDeadlineMs == Long.MAX_VALUE) return -1L
        return (minDeadlineMs - nowMs).coerceIn(1L, STATS_MAX_HEARTBEAT_MS)
    }

    private fun reactorLoop(sel: Selector) {
        lastStatsTickMs = System.currentTimeMillis()
        var statsTickCount = 0

        try {
            while (running.get()) {
                if (resetRequested) {
                    resetRequested = false
                    closeAllSessions(sendRst = true)
                    firewallEngine.reset()
                    ipToDomainCache.clear()
                    quicInitialCache.clear()
                    secBytesIn.set(0L)
                    secBytesOut.set(0L)
                    secPackets.set(0)
                }

                drainInboundTunQueue(sel)

                val preSelectNow = System.currentTimeMillis()
                runTimerSweep(preSelectNow)

                if (statsTelemetryActive || tcpSessions.isNotEmpty() || udpSessions.isNotEmpty() || secPackets.get() > 0) {
                    if (preSelectNow - lastStatsTickMs >= STATS_TICK_INTERVAL_MS) {
                        lastStatsTickMs = preSelectNow
                        statsTickCount++
                        val rx = secBytesIn.getAndSet(0L)
                        val tx = secBytesOut.getAndSet(0L)
                        val pps = secPackets.getAndSet(0)
                        val epoch = epochProvider()
                        val profileId = profileIdProvider()
                        val sample = TrafficSample(preSelectNow, rx, tx, pps)
                        val dlp = firewallEngine.snapshotDlpStats()
                        val domains = domainAggregator.snapshot(profileId)
                        statsTelemetryActive =
                            tcpSessions.isNotEmpty() || udpSessions.isNotEmpty() || rx > 0L || tx > 0L || pps > 0
                        runCatching {
                            onTrafficSample(sample, dlp, domains, epoch, statsTickCount % 5 == 0)
                        }
                    }
                }

                val selectWaitMs = computeNextSelectTimeoutMs(System.currentTimeMillis())
                val readyCount = try {
                    if (selectWaitMs == 0L || inboundTunQueue.isNotEmpty()) {
                        sel.selectNow()
                    } else {
                        selectorSleeping.set(true)
                        if (inboundTunQueue.isNotEmpty() || resetRequested || !running.get()) {
                            selectorSleeping.set(false)
                            sel.selectNow()
                        } else {
                            try {
                                if (selectWaitMs < 0L) sel.select() else sel.select(selectWaitMs)
                            } finally {
                                selectorSleeping.set(false)
                            }
                        }
                    }
                } catch (_: Exception) {
                    break
                }

                if (!running.get()) break

                if (readyCount > 0) {
                    val iter = sel.selectedKeys().iterator()
                    while (iter.hasNext()) {
                        val sk = iter.next()
                        iter.remove()
                        if (!sk.isValid) continue
                        val att = sk.attachment()
                        try {
                            when (att) {
                                is UdpNioSession -> handleUdpKey(att, sk)
                                is TcpNioSession -> handleTcpKey(att, sk)
                            }
                        } catch (_: Throwable) {
                            when (att) {
                                is UdpNioSession -> closeUdpSession(att)
                                is TcpNioSession -> closeTcpSession(att, sendRst = true)
                            }
                        }
                    }
                }

                val afterIoNow = System.currentTimeMillis()
                runTimerSweep(afterIoNow)
            }
        } finally {
            selectorSleeping.set(false)
            closeAllSessions(sendRst = false)
            ipToDomainCache.clear()
            quicInitialCache.clear()
            inboundTunQueue.clear()
            inboundQueueSize.set(0)
            runCatching { sel.close() }
        }
    }

    private fun drainInboundTunQueue(sel: Selector) {
        var processed = 0
        while (processed < MAX_TUN_BATCH_PER_TURN && running.get()) {
            val raw = inboundTunQueue.poll() ?: break
            inboundQueueSize.decrementAndGet()
            processed++
            secPackets.incrementAndGet()
            secBytesOut.addAndGet(raw.size.toLong())
            statsTelemetryActive = true
            try {
                onBeforePacketProcessed()
                processTunPacket(raw, sel)
            } catch (_: Throwable) {
                // Fail-safe: malformed packet never kills the Selector loop
            }
        }
    }

    private fun processTunPacket(raw: ByteArray, sel: Selector) {
        if (raw.isEmpty()) return
        val version = (raw[0].toInt() ushr 4) and 0x0F
        when (version) {
            4 -> {
                val ip = PacketCodec.parseIpv4(raw, raw.size) ?: return
                when (ip.protocol) {
                    PacketCodec.PROTO_UDP -> {
                        if (isMulticastOrBroadcastIpv4(ip.dstIpBytes)) return
                        val udp = PacketCodec.parseUdp(raw, ip) ?: return
                        handleOutboundUdp(
                            sel = sel,
                            raw = raw,
                            isIpv6 = false,
                            totalLength = ip.totalLength,
                            ttl = ip.ttl,
                            srcIpBytes = ip.srcIpBytes,
                            dstIpBytes = ip.dstIpBytes,
                            srcIp = ip.srcIp,
                            dstIp = ip.dstIp,
                            udp = udp
                        )
                    }
                    PacketCodec.PROTO_TCP -> {
                        if (isMulticastOrBroadcastIpv4(ip.dstIpBytes)) return
                        val tcp = PacketCodec.parseTcp(raw, ip) ?: return
                        handleOutboundTcp(
                            sel = sel,
                            raw = raw,
                            isIpv6 = false,
                            totalLength = ip.totalLength,
                            ttl = ip.ttl,
                            srcIpBytes = ip.srcIpBytes,
                            dstIpBytes = ip.dstIpBytes,
                            srcIp = ip.srcIp,
                            dstIp = ip.dstIp,
                            tcp = tcp
                        )
                    }
                    PacketCodec.PROTO_ICMP -> handleOutboundIcmpV4(raw, ip)
                }
            }
            6 -> {
                val ip = PacketCodec.parseIpv6Packet(raw, raw.size) ?: return
                if (PacketCodec.isMulticastOrUnspecifiedIpv6(ip.dstIpBytes)) return
                when (ip.nextHeader) {
                    PacketCodec.PROTO_UDP -> {
                        val udp = PacketCodec.parseUdp(raw, ip) ?: return
                        handleOutboundUdp(
                            sel = sel,
                            raw = raw,
                            isIpv6 = true,
                            totalLength = ip.totalLength,
                            ttl = ip.hopLimit,
                            srcIpBytes = ip.srcIpBytes,
                            dstIpBytes = ip.dstIpBytes,
                            srcIp = ip.srcIp,
                            dstIp = ip.dstIp,
                            udp = udp
                        )
                    }
                    PacketCodec.PROTO_TCP -> {
                        val tcp = PacketCodec.parseTcp(raw, ip) ?: return
                        handleOutboundTcp(
                            sel = sel,
                            raw = raw,
                            isIpv6 = true,
                            totalLength = ip.totalLength,
                            ttl = ip.hopLimit,
                            srcIpBytes = ip.srcIpBytes,
                            dstIpBytes = ip.dstIpBytes,
                            srcIp = ip.srcIp,
                            dstIp = ip.dstIp,
                            tcp = tcp
                        )
                    }
                    PacketCodec.PROTO_ICMPV6 -> handleOutboundIcmpV6(raw, ip)
                }
            }
        }
    }

    private fun handleOutboundUdp(
        sel: Selector,
        raw: ByteArray,
        isIpv6: Boolean,
        totalLength: Int,
        ttl: Int,
        srcIpBytes: ByteArray,
        dstIpBytes: ByteArray,
        srcIp: String,
        dstIp: String,
        udp: PacketCodec.UdpDatagram
    ) {
        val nowMs = System.currentTimeMillis()
        val epoch = epochProvider()
        val profileId = profileIdProvider()

        val verdict = runCatching {
            DpiInspector.inspect(
                ipProto = PacketCodec.PROTO_UDP,
                srcIp = srcIp,
                srcPort = udp.srcPort,
                dstIp = dstIp,
                dstPort = udp.dstPort,
                payload = raw,
                payloadOffset = udp.payloadOffset,
                payloadLength = udp.payloadLength,
                nowMs = nowMs,
                quicCache = quicInitialCache
            )
        }.getOrElse {
            DpiInspector.DpiVerdict(protocol = PacketProtocol.UDP)
        }

        val actualDstIp = resolveTargetIp(isIpv6, dstIp, udp.dstPort)
        val actualDstPort = resolveTargetPort(isIpv6, dstIp, udp.dstPort)
        val flowKey = FlowKey(isIpv6, srcIp, udp.srcPort, dstIp, udp.dstPort)
        val existingSession = udpSessions[flowKey]
        val resolvedDomain = verdict.hostOrSni.ifBlank {
            existingSession?.hostOrSni.orEmpty().ifBlank { lookupNonAmbiguousCachedDomain(actualDstIp, nowMs) }
        }

        val index = compiledIndexProvider()
        val match = if (udp.dstPort == 53) {
            evaluateDnsFirewallPolicy(index, actualDstIp, udp.dstPort, resolvedDomain)
        } else {
            index.evaluate(actualDstIp, udp.dstPort, resolvedDomain)
        }
        val blocked = match.isBlocked

        if (verdict.risk == RiskLevel.HIGH || verdict.risk == RiskLevel.CRITICAL) {
            onAlert(
                if (verdict.risk == RiskLevel.CRITICAL) AlertSeverity.CRITICAL else AlertSeverity.HIGH,
                when {
                    verdict.protocol == PacketProtocol.DNS -> AlertCategory.DNS_TUNNEL
                    verdict.containsSensitiveData -> AlertCategory.EXFILTRATION_DLP
                    else -> AlertCategory.ATTACK_INTRUSION
                },
                "Phát hiện lưu lượng UDP bất thường",
                "${verdict.threatReason} ($srcIp:${udp.srcPort} -> $actualDstIp:${udp.dstPort})",
                srcIp,
                actualDstIp,
                epoch
            )
        }

        val direction = if (PacketCodec.isPrivateOrLanIp(actualDstIp)) TrafficDirection.LAN_INTERNAL else TrafficDirection.OUTBOUND
        val action = when {
            blocked -> PacketAction.BLOCKED
            verdict.risk.weight >= RiskLevel.MEDIUM.weight -> PacketAction.FLAGGED
            else -> PacketAction.ALLOWED
        }
        val safeHex = if (verdict.containsSensitiveData) {
            DpiInspector.REDACTED_HEX_PREVIEW
        } else {
            PacketCodec.formatHexDump(raw, 0, min(raw.size, totalLength), 64)
        }

        onPacketRecorded(
            PacketRecord(
                id = packetIdSeq.getAndIncrement(),
                protocol = verdict.protocol,
                direction = direction,
                srcIp = srcIp,
                srcPort = udp.srcPort,
                dstIp = actualDstIp,
                dstPort = udp.dstPort,
                sizeBytes = totalLength,
                ttl = ttl,
                hostOrSni = resolvedDomain,
                l7Summary = verdict.summary,
                action = action,
                risk = if (blocked) RiskLevel.HIGH else verdict.risk,
                threatReason = if (blocked) match.reason else verdict.threatReason,
                sourceEngine = "VPN-NIO",
                hexPreview = safeHex,
                ja4Fingerprint = verdict.ja4Fingerprint
            ),
            epoch
        )

        if (resolvedDomain.isNotBlank()) {
            domainAggregator.record(
                profileId = profileId,
                domain = resolvedDomain,
                bytesOut = totalLength.toLong(),
                bytesIn = 0L,
                blocked = blocked,
                packId = match.matchedPackId,
                nowMs = nowMs
            )
        }

        if (blocked) {
            if (existingSession != null) {
                closeUdpSession(existingSession)
            }
            if (match.matchedRuleId.isNotEmpty()) {
                onRuleHit(match.matchedRuleId, epoch)
            }
            onAlert(
                AlertSeverity.WARNING,
                AlertCategory.FIREWALL_BLOCK,
                "Đã chặn gói UDP/QUIC/DNS theo tường lửa",
                "${match.reason} (${resolvedDomain.ifBlank { "$actualDstIp:${udp.dstPort}" }})",
                srcIp,
                actualDstIp,
                epoch
            )
            if (udp.dstPort == 53 && udp.payloadLength >= 12) {
                val querySlice = raw.copyOfRange(udp.payloadOffset, udp.payloadOffset + udp.payloadLength)
                val blockedResp = DpiInspector.buildDnsBlockedResponse(querySlice)
                if (blockedResp != null) {
                    val replyPkt = if (isIpv6) {
                        PacketCodec.buildIpv6UdpPacket(dstIpBytes, udp.dstPort, srcIpBytes, udp.srcPort, blockedResp)
                    } else {
                        PacketCodec.buildIpv4UdpPacket(dstIpBytes, udp.dstPort, srcIpBytes, udp.srcPort, blockedResp, id = ipIdCounter.getAndIncrement())
                    }
                    emitTunPacket(replyPkt)
                }
            }
            return
        }

        firewallEngine.recordFlowTraffic(
            dstIp = actualDstIp,
            hostOrSni = resolvedDomain,
            bytesOut = totalLength.toLong(),
            bytesIn = 0L,
            thresholdMb = dlpThresholdMbProvider(),
            nowMs = nowMs
        )?.let { dlp ->
            onAlert(
                AlertSeverity.CRITICAL,
                AlertCategory.EXFILTRATION_DLP,
                "Cảnh báo rò rỉ dữ liệu ra ngoài (DLP)",
                dlp.reason,
                srcIp,
                dlp.ip,
                epoch
            )
        }

        var session = existingSession
        if (session == null) {
            evictOldestSessionIfFull(nowMs)
            val expectedAddr = runCatching { InetAddress.getByName(actualDstIp) }.getOrNull() ?: return
            val dc = try {
                DatagramChannel.open()
            } catch (_: Exception) {
                return
            }
            try {
                // CRITICAL ojluni safety rule: configureBlocking(false) BEFORE protect() and connect()!
                dc.configureBlocking(false)
                if (!protectUdpSocket(dc.socket())) {
                    protectFailureCount.incrementAndGet()
                    runCatching { dc.close() }
                    return
                }
                dc.connect(InetSocketAddress(expectedAddr, actualDstPort))
                val created = UdpNioSession(
                    key = flowKey,
                    isIpv6 = isIpv6,
                    srcIpBytes = srcIpBytes,
                    dstIpBytes = dstIpBytes,
                    actualDstIp = actualDstIp,
                    channel = dc,
                    selectionKey = null,
                    profileId = profileId,
                    profileEpoch = epoch,
                    hostOrSni = resolvedDomain,
                    lastActiveMs = nowMs
                )
                val sk = dc.register(sel, SelectionKey.OP_READ, created)
                created.selectionKey = sk
                udpSessions[flowKey] = created
                session = created
            } catch (_: Exception) {
                runCatching { dc.close() }
                return
            }
        }

        if (resolvedDomain.isNotBlank()) {
            session.hostOrSni = resolvedDomain
        }
        session.lastActiveMs = nowMs

        if (udp.payloadLength > 0) {
            try {
                writeSlab.clear()
                if (udp.payloadLength <= writeSlab.capacity()) {
                    writeSlab.put(raw, udp.payloadOffset, udp.payloadLength)
                    writeSlab.flip()
                    session.channel.write(writeSlab)
                } else {
                    val direct = ByteBuffer.wrap(raw, udp.payloadOffset, udp.payloadLength)
                    session.channel.write(direct)
                }
            } catch (_: Exception) {
                closeUdpSession(session)
            }
        }
    }

    private fun handleUdpKey(session: UdpNioSession, sk: SelectionKey) {
        if (!sk.isReadable) return
        val nowMs = System.currentTimeMillis()
        while (running.get()) {
            udpReadSlab.clear()
            val read = try {
                session.channel.read(udpReadSlab)
            } catch (_: Exception) {
                closeUdpSession(session)
                return
            }
            if (read <= 0) break
            udpReadSlab.flip()
            val respBytes = ByteArray(read)
            udpReadSlab.get(respBytes)
            session.lastActiveMs = nowMs

            var outgoingBytes = respBytes
            if (session.key.dstPort == 53) {
                val dns = runCatching { DpiInspector.parseDnsPacket(respBytes) }.getOrNull()
                if (dns != null) {
                    val cnameBlocked = handleDnsResponsePolicyAndTelemetry(
                        dns = dns,
                        rawDnsWire = respBytes,
                        rawPacketBytes = read,
                        isIpv6 = session.isIpv6,
                        srcIp = session.key.srcIp,
                        srcPort = session.key.srcPort,
                        actualDstIp = session.actualDstIp,
                        profileId = session.profileId,
                        profileEpoch = session.profileEpoch,
                        nowMs = nowMs
                    )
                    if (cnameBlocked != null) {
                        outgoingBytes = cnameBlocked
                    }
                }
            }

            if (session.key.dstPort != 53 && session.hostOrSni.isNotBlank()) {
                domainAggregator.record(
                    profileId = session.profileId,
                    domain = session.hostOrSni,
                    bytesOut = 0L,
                    bytesIn = read.toLong(),
                    blocked = false,
                    nowMs = nowMs,
                    countQuery = false
                )
            }

            firewallEngine.recordFlowTraffic(
                dstIp = session.actualDstIp,
                hostOrSni = session.hostOrSni,
                bytesOut = 0L,
                bytesIn = read.toLong(),
                thresholdMb = dlpThresholdMbProvider(),
                nowMs = nowMs
            )

            // Emit single packet or valid adaptive-MTU IPv4/IPv6 fragments for large DNSSEC/QUIC responses
            val effectiveMtu = tunMtuProvider().coerceIn(1280, TUN_MTU)
            val frames = if (session.isIpv6) {
                PacketCodec.fragmentIpv6UdpPacket(
                    srcIp = session.dstIpBytes,
                    dstIp = session.srcIpBytes,
                    srcPort = session.key.dstPort,
                    dstPort = session.key.srcPort,
                    payload = outgoingBytes,
                    mtu = effectiveMtu,
                    fragId = ipIdCounter.getAndIncrement()
                )
            } else {
                PacketCodec.fragmentIpv4UdpPacket(
                    srcIp = session.dstIpBytes,
                    dstIp = session.srcIpBytes,
                    srcPort = session.key.dstPort,
                    dstPort = session.key.srcPort,
                    payload = outgoingBytes,
                    mtu = effectiveMtu,
                    id = ipIdCounter.getAndIncrement()
                )
            }
            for (frame in frames) {
                secBytesIn.addAndGet(frame.size.toLong())
                secPackets.incrementAndGet()
                emitTunPacket(frame)
            }
        }
    }

    private fun handleOutboundTcp(
        sel: Selector,
        raw: ByteArray,
        isIpv6: Boolean,
        totalLength: Int,
        ttl: Int,
        srcIpBytes: ByteArray,
        dstIpBytes: ByteArray,
        srcIp: String,
        dstIp: String,
        tcp: PacketCodec.TcpSegment
    ) {
        val nowMs = System.currentTimeMillis()
        val epoch = epochProvider()
        val profileId = profileIdProvider()
        val flowKey = FlowKey(isIpv6, srcIp, tcp.srcPort, dstIp, tcp.dstPort)
        val actualDstIp = resolveTargetIp(isIpv6, dstIp, tcp.dstPort)
        val actualDstPort = resolveTargetPort(isIpv6, dstIp, tcp.dstPort)

        if (tcp.isRst) {
            tcpSessions[flowKey]?.let { closeTcpSession(it, sendRst = false) }
            return
        }

        if (tcp.isSyn && !tcp.isAck) {
            val existing = tcpSessions[flowKey]
            if (existing != null) {
                when {
                    existing.stateMachine.isDuplicateConnectingSyn(tcp.seqNum) -> {
                        existing.lastActiveMs = nowMs
                        return
                    }
                    existing.stateMachine.isRetransmittedInitialSynAfterSynAck(tcp.seqNum) -> {
                        existing.lastActiveMs = nowMs
                        existing.stateMachine.peekOldestUnackedPacket()?.let { emitTunPacket(it) }
                        return
                    }
                    else -> closeTcpSession(existing, sendRst = false)
                }
            }

            if (firewallEngine.checkPortScanBurst(srcIp, actualDstIp, tcp.dstPort, nowMs)) {
                onAlert(
                    AlertSeverity.HIGH,
                    AlertCategory.ATTACK_INTRUSION,
                    "Phát hiện quét cổng TCP hàng loạt (Port Scan)",
                    "Nguồn $srcIp mở kết nối tới >= 15 cổng khác nhau trong 5s tới $actualDstIp (cổng ${tcp.dstPort})",
                    srcIp,
                    actualDstIp,
                    epoch
                )
            }
            firewallEngine.recordHorizontalScanProbe(srcIp, actualDstIp, tcp.dstPort, nowMs)?.let { hScan ->
                onAlert(
                    hScan.severity,
                    AlertCategory.ATTACK_INTRUSION,
                    "Phát hiện quét ngang LAN (Horizontal Worm Scan)",
                    "Nguồn $srcIp dò ${hScan.distinctTargetCount} IP trên cổng ${hScan.dstPort}",
                    srcIp,
                    actualDstIp,
                    epoch
                )
            }

            // Only consult non-ambiguous, non-expired cached domain at TCP SYN so shared CDN IPs
            // (Cloudflare/Google/Fastly) are never collaterally RSTed; domain checks run at TLS/HTTP L7.
            val cachedDomain = lookupNonAmbiguousCachedDomain(actualDstIp, nowMs)
            val preMatch = compiledIndexProvider().evaluate(actualDstIp, tcp.dstPort, cachedDomain)
            val preVerdict = DpiInspector.inspect(PacketCodec.PROTO_TCP, srcIp, tcp.srcPort, actualDstIp, tcp.dstPort, ByteArray(0))
            val direction = if (PacketCodec.isPrivateOrLanIp(actualDstIp)) TrafficDirection.LAN_INTERNAL else TrafficDirection.OUTBOUND

            if (preMatch.isBlocked) {
                if (preMatch.matchedRuleId.isNotEmpty()) onRuleHit(preMatch.matchedRuleId, epoch)
                onPacketRecorded(
                    PacketRecord(
                        id = packetIdSeq.getAndIncrement(),
                        protocol = preVerdict.protocol,
                        direction = direction,
                        srcIp = srcIp,
                        srcPort = tcp.srcPort,
                        dstIp = actualDstIp,
                        dstPort = tcp.dstPort,
                        sizeBytes = totalLength,
                        ttl = ttl,
                        tcpFlags = tcp.flagsText(),
                        hostOrSni = cachedDomain,
                        l7Summary = "BLOCKED TCP SYN -> $actualDstIp:${tcp.dstPort}",
                        action = PacketAction.BLOCKED,
                        risk = RiskLevel.HIGH,
                        threatReason = preMatch.reason,
                        sourceEngine = "VPN-NIO",
                        hexPreview = PacketCodec.formatHexDump(raw, 0, min(raw.size, totalLength), 64)
                    ),
                    epoch
                )
                onAlert(
                    AlertSeverity.WARNING,
                    AlertCategory.FIREWALL_BLOCK,
                    "Đã chặn kết nối TCP theo tường lửa",
                    "${preMatch.reason} ($actualDstIp:${tcp.dstPort})",
                    srcIp,
                    actualDstIp,
                    epoch
                )
                val rstPkt = buildTcpResetPacket(
                    isIpv6 = isIpv6,
                    srcIpBytes = dstIpBytes,
                    srcPort = tcp.dstPort,
                    dstIpBytes = srcIpBytes,
                    dstPort = tcp.srcPort,
                    seq = 0L,
                    ack = (tcp.seqNum + 1L) and 0xFFFFFFFFL,
                    flags = PacketCodec.TCP_RST or PacketCodec.TCP_ACK
                )
                emitTunPacket(rstPkt)
                return
            }

            if (preVerdict.risk == RiskLevel.CRITICAL || preVerdict.risk == RiskLevel.HIGH) {
                onAlert(
                    if (preVerdict.risk == RiskLevel.CRITICAL) AlertSeverity.CRITICAL else AlertSeverity.HIGH,
                    AlertCategory.ATTACK_INTRUSION,
                    "Kết nối tới cổng nguy hiểm / nghi C2",
                    "${preVerdict.threatReason} ($srcIp:${tcp.srcPort} -> $actualDstIp:${tcp.dstPort})",
                    srcIp,
                    actualDstIp,
                    epoch
                )
            }

            evictOldestSessionIfFull(nowMs)
            val remoteAddr = runCatching { InetAddress.getByName(actualDstIp) }.getOrNull() ?: return
            val sc = try {
                SocketChannel.open()
            } catch (_: Exception) {
                return
            }
            try {
                // CRITICAL ojluni safety rule: configureBlocking(false) BEFORE protect() and connect()!
                sc.configureBlocking(false)
                if (!protectTcpSocket(sc.socket())) {
                    protectFailureCount.incrementAndGet()
                    runCatching { sc.close() }
                    val rstPkt = buildTcpResetPacket(
                        isIpv6 = isIpv6,
                        srcIpBytes = dstIpBytes,
                        srcPort = tcp.dstPort,
                        dstIpBytes = srcIpBytes,
                        dstPort = tcp.srcPort,
                        seq = 0L,
                        ack = (tcp.seqNum + 1L) and 0xFFFFFFFFL,
                        flags = PacketCodec.TCP_RST or PacketCodec.TCP_ACK,
                        ipId = ipIdCounter.getAndIncrement()
                    )
                    emitTunPacket(rstPkt)
                    return
                }
                runCatching { sc.setOption(StandardSocketOptions.TCP_NODELAY, true) }
                val connectedImmediately = sc.connect(InetSocketAddress(remoteAddr, actualDstPort))

                val sm = TcpSessionStateMachine(
                    isIpv6 = isIpv6,
                    srcIpBytes = srcIpBytes,
                    srcPort = tcp.srcPort,
                    dstIpBytes = dstIpBytes,
                    dstPort = tcp.dstPort,
                    initialClientSeq = (tcp.seqNum + 1L) and 0xFFFFFFFFL,
                    initialServerSeq = generateRfc6528Isn(srcIpBytes, tcp.srcPort, dstIpBytes, tcp.dstPort),
                    initialClientWindow = tcp.windowSize,
                    clientMss = tcp.mssOption ?: (if (isIpv6) TcpSessionStateMachine.TCP_MSS_IPV6 else TcpSessionStateMachine.TCP_MSS),
                    clientWindowScaleShift = tcp.windowScaleOption,
                    outboundQueueCapacity = tcpOutboundQueueCapacity,
                    createdAtMs = nowMs,
                    maxOutboundBytesOverride = tcpMaxOutboundBytes
                )
                val session = TcpNioSession(
                    key = flowKey,
                    isIpv6 = isIpv6,
                    srcIpBytes = srcIpBytes,
                    dstIpBytes = dstIpBytes,
                    actualDstIp = actualDstIp,
                    channel = sc,
                    selectionKey = null,
                    profileId = profileId,
                    profileEpoch = epoch,
                    stateMachine = sm,
                    hostOrSni = cachedDomain,
                    lastActiveMs = nowMs
                )
                val ops = if (connectedImmediately) SelectionKey.OP_READ else SelectionKey.OP_CONNECT
                session.selectionKey = sc.register(sel, ops, session)
                tcpSessions[flowKey] = session

                if (connectedImmediately) {
                    sm.onUpstreamConnected(nowMs, ipIdCounter.getAndIncrement())?.let { emitTunPacket(it) }
                }
            } catch (_: Exception) {
                runCatching { sc.close() }
                tcpSessions.remove(flowKey)
            }
            return
        }

        val session = tcpSessions[flowKey]
        if (session == null) {
            val rstPkt = buildUnknownSessionRstPacket(isIpv6, dstIpBytes, tcp.dstPort, srcIpBytes, tcp.srcPort, tcp, ipIdCounter.getAndIncrement())
            emitTunPacket(rstPkt)
            return
        }

        session.lastActiveMs = nowMs
        val payload = if (tcp.payloadLength > 0) {
            raw.copyOfRange(tcp.payloadOffset, tcp.payloadOffset + tcp.payloadLength)
        } else {
            ByteArray(0)
        }

        var blockedByFirewall = false
        val segRes = session.stateMachine.onClientSegment(
            seqNum = tcp.seqNum,
            ackNum = tcp.ackNum,
            flags = tcp.flags,
            windowSize = tcp.windowSize,
            payload = payload,
            nowMs = nowMs,
            isBlockedEvaluator = { inspectPayload ->
                blockedByFirewall = evaluateAndRecordTcpPayload(session, tcp, inspectPayload, totalLength, ttl, nowMs)
                blockedByFirewall
            },
            ipId = ipIdCounter.getAndIncrement()
        )

        for (pkt in segRes.packetsToTun) {
            emitTunPacket(pkt)
        }

        if (blockedByFirewall || segRes.blocked) {
            closeTcpSession(session, sendRst = true)
            return
        }
        if (segRes.shutdownOutputNow) {
            runCatching { session.channel.shutdownOutput() }
        }
        if (segRes.closeSession) {
            closeTcpSession(session, sendRst = false)
            return
        }
        updateTcpInterestOps(session)
    }

    private fun handleTcpKey(session: TcpNioSession, sk: SelectionKey) {
        val nowMs = System.currentTimeMillis()
        session.lastActiveMs = nowMs

        if (sk.isConnectable) {
            val finished = try {
                session.channel.finishConnect()
            } catch (_: Exception) {
                closeTcpSession(session, sendRst = true)
                return
            }
            if (finished) {
                session.stateMachine.onUpstreamConnected(nowMs, ipIdCounter.getAndIncrement())?.let {
                    emitTunPacket(it)
                }
                updateTcpInterestOps(session)
            }
        }

        if (sk.isValid && sk.isWritable) {
            var steps = 0
            while (steps < 16 && running.get()) {
                steps++
                val drain = session.stateMachine.drainOneOutboundChunk(nowMs, ipIdCounter.getAndIncrement()) { chunk ->
                    writeNonBlockingChunk(session.channel, chunk)
                }
                if (drain.writeError) {
                    closeTcpSession(session, sendRst = true)
                    return
                }
                drain.windowUpdateAck?.let { emitTunPacket(it) }
                if (drain.shutdownOutput) {
                    runCatching { session.channel.shutdownOutput() }
                }
                if (drain.socketFull || !drain.moreToWrite) break
            }
            if (session.stateMachine.state == TcpSessionState.CLOSED && !session.stateMachine.hasOutboundDataPending()) {
                closeTcpSession(session, sendRst = false)
                return
            }
            updateTcpInterestOps(session)
        }

        if (sk.isValid && sk.isReadable) {
            if (session.stateMachine.shouldThrottleUpstreamRead() || session.stateMachine.upstreamEofReceived) {
                updateTcpInterestOps(session)
                return
            }
            var reads = 0
            while (reads < 8 && running.get() && !session.stateMachine.shouldThrottleUpstreamRead()) {
                reads++
                val maxSeg = session.stateMachine.maxUpstreamSegmentBytes()
                tcpReadSlab.clear()
                tcpReadSlab.limit(minOf(tcpReadSlab.capacity(), maxSeg))
                val read = try {
                    session.channel.read(tcpReadSlab)
                } catch (_: Exception) {
                    closeTcpSession(session, sendRst = true)
                    return
                }
                if (read == 0) break
                if (read < 0) {
                    session.stateMachine.onUpstreamEof(nowMs, ipIdCounter.getAndIncrement())?.let { finPkt ->
                        emitTunPacket(finPkt)
                    }
                    if (session.stateMachine.state == TcpSessionState.CLOSED && !session.stateMachine.hasOutboundDataPending()) {
                        closeTcpSession(session, sendRst = false)
                        return
                    }
                    updateTcpInterestOps(session)
                    break
                }

                tcpReadSlab.flip()
                val data = ByteArray(read)
                tcpReadSlab.get(data)
                val outboundData = if (session.key.dstPort == 53 && session.tcpDnsRespBuffer != null) {
                    processInboundTcpDnsChunk(session, data, nowMs)
                } else {
                    data
                }
                if (outboundData.isNotEmpty()) {
                    val pkts = session.stateMachine.onUpstreamDataSegments(outboundData, 0, outboundData.size, nowMs) {
                        ipIdCounter.getAndIncrement()
                    }
                    for (pkt in pkts) {
                        secBytesIn.addAndGet(pkt.size.toLong())
                        secPackets.incrementAndGet()
                        emitTunPacket(pkt)
                    }
                }
                if (session.key.dstPort != 53 && session.hostOrSni.isNotBlank()) {
                    domainAggregator.record(
                        profileId = session.profileId,
                        domain = session.hostOrSni,
                        bytesOut = 0L,
                        bytesIn = read.toLong(),
                        blocked = false,
                        nowMs = nowMs,
                        countQuery = false
                    )
                }
                firewallEngine.recordFlowTraffic(
                    dstIp = session.actualDstIp,
                    hostOrSni = session.hostOrSni,
                    bytesOut = 0L,
                    bytesIn = read.toLong(),
                    thresholdMb = dlpThresholdMbProvider(),
                    nowMs = nowMs
                )
            }
            updateTcpInterestOps(session)
        }
    }

    private fun writeNonBlockingChunk(channel: SocketChannel, chunk: ByteArray): Int {
        return try {
            if (chunk.size <= writeSlab.capacity()) {
                writeSlab.clear()
                writeSlab.put(chunk)
                writeSlab.flip()
                channel.write(writeSlab)
            } else {
                channel.write(ByteBuffer.wrap(chunk))
            }
        } catch (_: Exception) {
            -1
        }
    }

    private fun updateTcpInterestOps(session: TcpNioSession) {
        val sk = session.selectionKey ?: return
        if (!sk.isValid) return
        if (session.stateMachine.state == TcpSessionState.CONNECTING) {
            if (sk.interestOps() != SelectionKey.OP_CONNECT) {
                runCatching { sk.interestOps(SelectionKey.OP_CONNECT) }
            }
            return
        }
        var ops = 0
        if (!session.stateMachine.upstreamEofReceived && !session.stateMachine.shouldThrottleUpstreamRead()) {
            ops = ops or SelectionKey.OP_READ
        }
        if (session.stateMachine.hasOutboundDataPending()) {
            ops = ops or SelectionKey.OP_WRITE
        }
        if (sk.interestOps() != ops) {
            runCatching { sk.interestOps(ops) }
        }
    }

    private fun evaluateAndRecordTcpPayload(
        session: TcpNioSession,
        tcp: PacketCodec.TcpSegment?,
        payload: ByteArray,
        totalLength: Int,
        ttl: Int,
        nowMs: Long
    ): Boolean {
        val isInitial = !session.initialDpiEvaluated
        session.initialDpiEvaluated = true

        // Fast-path for post-handshake encrypted TLS flows: NEVER scan ciphertext with DLP regex
        // or trigger false-positive C2 beacon alerts on normal HTTPS upload chunks.
        if (!isInitial && session.isEncryptedTlsSession) {
            val match = compiledIndexProvider().evaluate(session.actualDstIp, session.key.dstPort, session.hostOrSni)
            if (match.isBlocked) {
                if (match.matchedRuleId.isNotEmpty()) onRuleHit(match.matchedRuleId, session.profileEpoch)
                onAlert(
                    AlertSeverity.WARNING,
                    AlertCategory.FIREWALL_BLOCK,
                    "Chặn tên miền / SNI qua DPI Firewall",
                    "${match.reason} (SNI/Host: ${session.hostOrSni.ifBlank { session.actualDstIp }})",
                    session.key.srcIp,
                    session.actualDstIp,
                    session.profileEpoch
                )
                return true
            }
            if (session.hostOrSni.isNotBlank()) {
                domainAggregator.record(
                    profileId = session.profileId,
                    domain = session.hostOrSni,
                    bytesOut = payload.size.toLong(),
                    bytesIn = 0L,
                    blocked = false,
                    nowMs = nowMs,
                    countQuery = false
                )
            }
            firewallEngine.recordFlowTraffic(
                dstIp = session.actualDstIp,
                hostOrSni = session.hostOrSni,
                bytesOut = payload.size.toLong(),
                bytesIn = 0L,
                thresholdMb = dlpThresholdMbProvider(),
                nowMs = nowMs
            )?.let { dlp ->
                onAlert(
                    AlertSeverity.CRITICAL,
                    AlertCategory.EXFILTRATION_DLP,
                    "Cảnh báo tuồn dữ liệu ra WAN (DLP)",
                    dlp.reason,
                    session.key.srcIp,
                    dlp.ip,
                    session.profileEpoch
                )
            }
            return false
        }

        val inspectLen = min(payload.size, DpiInspector.MAX_TCP_DPI_BUFFER_BYTES)
        val verdict = DpiInspector.inspect(
            ipProto = PacketCodec.PROTO_TCP,
            srcIp = session.key.srcIp,
            srcPort = session.key.srcPort,
            dstIp = session.actualDstIp,
            dstPort = session.key.dstPort,
            payload = payload,
            payloadOffset = 0,
            payloadLength = inspectLen,
            nowMs = nowMs,
            quicCache = quicInitialCache
        )
        if (isInitial && (verdict.protocol == PacketProtocol.TLS || looksLikeTlsHandshakeOrRecord(payload))) {
            session.isEncryptedTlsSession = true
        }
        if (verdict.hostOrSni.isNotBlank()) {
            session.hostOrSni = verdict.hostOrSni
        }
        if (verdict.ja4Fingerprint.isNotBlank()) {
            session.ja4Fingerprint = verdict.ja4Fingerprint
        }
        val hostToCheck = verdict.hostOrSni.ifBlank { session.hostOrSni }
        val ja4ToRecord = verdict.ja4Fingerprint.ifBlank { session.ja4Fingerprint }
        val index = compiledIndexProvider()
        val match = if (session.key.dstPort == 53) {
            evaluateDnsFirewallPolicy(index, session.actualDstIp, session.key.dstPort, hostToCheck)
        } else {
            index.evaluate(session.actualDstIp, session.key.dstPort, hostToCheck)
        }
        val blocked = match.isBlocked

        val direction = if (PacketCodec.isPrivateOrLanIp(session.actualDstIp)) TrafficDirection.LAN_INTERNAL else TrafficDirection.OUTBOUND
        val safeHex = if (verdict.containsSensitiveData) {
            DpiInspector.REDACTED_HEX_PREVIEW
        } else {
            verdict.hexPreview.ifBlank { PacketCodec.formatHexDump(payload, 0, payload.size, 96) }
        }
        onPacketRecorded(
            PacketRecord(
                id = packetIdSeq.getAndIncrement(),
                protocol = verdict.protocol,
                direction = direction,
                srcIp = session.key.srcIp,
                srcPort = session.key.srcPort,
                dstIp = session.actualDstIp,
                dstPort = session.key.dstPort,
                sizeBytes = totalLength,
                ttl = ttl,
                tcpFlags = tcp?.flagsText().orEmpty(),
                hostOrSni = hostToCheck,
                l7Summary = verdict.summary,
                action = when {
                    blocked -> PacketAction.BLOCKED
                    verdict.risk.weight >= RiskLevel.MEDIUM.weight -> PacketAction.FLAGGED
                    else -> PacketAction.ALLOWED
                },
                risk = if (blocked) RiskLevel.HIGH else verdict.risk,
                threatReason = if (blocked) match.reason else verdict.threatReason,
                sourceEngine = "VPN-NIO",
                hexPreview = safeHex,
                ja4Fingerprint = ja4ToRecord
            ),
            session.profileEpoch
        )

        if (hostToCheck.isNotBlank()) {
            domainAggregator.record(
                profileId = session.profileId,
                domain = hostToCheck,
                bytesOut = payload.size.toLong(),
                bytesIn = 0L,
                blocked = blocked,
                packId = match.matchedPackId,
                nowMs = nowMs,
                countQuery = isInitial || verdict.protocol == PacketProtocol.HTTP || verdict.protocol == PacketProtocol.DNS
            )
        }

        if (verdict.risk == RiskLevel.HIGH || verdict.risk == RiskLevel.CRITICAL) {
            onAlert(
                if (verdict.risk == RiskLevel.CRITICAL) AlertSeverity.CRITICAL else AlertSeverity.HIGH,
                when {
                    verdict.protocol == PacketProtocol.DNS -> AlertCategory.DNS_TUNNEL
                    verdict.containsSensitiveData -> AlertCategory.EXFILTRATION_DLP
                    else -> AlertCategory.ATTACK_INTRUSION
                },
                "Cảnh báo DPI gói tin TCP/L7",
                "${verdict.threatReason} (${hostToCheck.ifBlank { session.actualDstIp }}:${session.key.dstPort})",
                session.key.srcIp,
                session.actualDstIp,
                session.profileEpoch
            )
        }

        if (blocked) {
            if (match.matchedRuleId.isNotEmpty()) onRuleHit(match.matchedRuleId, session.profileEpoch)
            onAlert(
                AlertSeverity.WARNING,
                AlertCategory.FIREWALL_BLOCK,
                "Chặn tên miền / SNI qua DPI Firewall",
                "${match.reason} (SNI/Host: ${hostToCheck.ifBlank { session.actualDstIp }})",
                session.key.srcIp,
                session.actualDstIp,
                session.profileEpoch
            )
            return true
        }

        firewallEngine.recordFlowTraffic(
            dstIp = session.actualDstIp,
            hostOrSni = hostToCheck,
            bytesOut = payload.size.toLong(),
            bytesIn = 0L,
            thresholdMb = dlpThresholdMbProvider(),
            nowMs = nowMs
        )?.let { dlp ->
            onAlert(
                AlertSeverity.CRITICAL,
                AlertCategory.EXFILTRATION_DLP,
                "Cảnh báo tuồn dữ liệu ra WAN (DLP)",
                dlp.reason,
                session.key.srcIp,
                dlp.ip,
                session.profileEpoch
            )
        }
        if (isInitial || verdict.protocol == PacketProtocol.HTTP) {
            firewallEngine.recordBeaconFlowSample(
                srcIp = session.key.srcIp,
                dstIp = session.actualDstIp,
                dstPort = session.key.dstPort,
                payloadBytes = payload.size,
                nowMs = nowMs
            )?.let { beacon ->
                onAlert(
                    beacon.severity,
                    AlertCategory.ATTACK_INTRUSION,
                    "Nghi vấn C2 Beaconing định kỳ",
                    "Kết nối ${beacon.srcIp} -> ${beacon.dstIp}:${beacon.dstPort} chu kỳ ${"%.1f".format(beacon.meanIatMs / 1000.0)}s (CV=${"%.2f".format(beacon.iatCv)})",
                    beacon.srcIp,
                    beacon.dstIp,
                    session.profileEpoch
                )
            }
        }
        return false
    }

    private fun runTimerSweep(nowMs: Long) {
        sweepCloseUdpScratch.clear()
        for (u in udpSessions.values) {
            if (nowMs - u.lastActiveMs > UDP_IDLE_TIMEOUT_MS) {
                sweepCloseUdpScratch.add(u)
            }
        }
        if (sweepCloseUdpScratch.isNotEmpty()) {
            for (u in sweepCloseUdpScratch) {
                closeUdpSession(u)
            }
            sweepCloseUdpScratch.clear()
        }

        sweepCloseTcpScratch.clear()
        for (t in tcpSessions.values) {
            // 1. C2 180ms Initial DPI Hold deadline
            val flushedInitial = t.stateMachine.checkInitialDpiTimeout(nowMs)
            if (flushedInitial != null && flushedInitial.isNotEmpty()) {
                val blocked = evaluateAndRecordTcpPayload(t, null, flushedInitial, flushedInitial.size, 64, nowMs)
                if (blocked) {
                    sweepCloseTcpScratch.add(t to true)
                    continue
                }
                t.stateMachine.enqueueOrHoldOverflow(flushedInitial)
                updateTcpInterestOps(t)
            }

            // 2. CONNECTING 12s SYN timeout / Idle / Half-close 60s timeout
            if (t.stateMachine.isConnectTimedOut(nowMs)) {
                sweepCloseTcpScratch.add(t to true)
                continue
            }
            if (t.stateMachine.isIdleExpired(nowMs)) {
                sweepCloseTcpScratch.add(t to false)
                continue
            }

            // 3. Karn/Jacobson RTO retransmission sweep
            when (val dec = t.stateMachine.checkRetransmission(nowMs)) {
                is TcpRetransmitDecision.Retransmit -> emitTunPacket(dec.packet)
                is TcpRetransmitDecision.ResetSession -> sweepCloseTcpScratch.add(t to true)
                TcpRetransmitDecision.None -> Unit
            }
        }
        if (sweepCloseTcpScratch.isNotEmpty()) {
            for ((t, sendRst) in sweepCloseTcpScratch) {
                closeTcpSession(t, sendRst = sendRst, forceRst = sendRst)
            }
            sweepCloseTcpScratch.clear()
        }
    }

    private fun processInboundTcpDnsChunk(session: TcpNioSession, data: ByteArray, nowMs: Long): ByteArray {
        val buf = session.tcpDnsRespBuffer ?: return data
        buf.write(data)
        if (buf.size() > MAX_TCP_DNS_STREAM_BYTES) {
            val raw = buf.toByteArray()
            buf.reset()
            return raw
        }
        val current = buf.toByteArray()
        var pos = 0
        var out: ByteArrayOutputStream? = null
        while (pos + 2 <= current.size) {
            val frame = DpiInspector.extractDnsTcpFrame(current, pos, current.size - pos) ?: break
            val dnsWire = frame.first
            var outWire = dnsWire
            val dns = runCatching { DpiInspector.parseDnsPacket(dnsWire) }.getOrNull()
            if (dns != null) {
                val blockedReplacement = handleDnsResponsePolicyAndTelemetry(
                    dns = dns,
                    rawDnsWire = dnsWire,
                    rawPacketBytes = frame.second,
                    isIpv6 = session.isIpv6,
                    srcIp = session.key.srcIp,
                    srcPort = session.key.srcPort,
                    actualDstIp = session.actualDstIp,
                    profileId = session.profileId,
                    profileEpoch = session.profileEpoch,
                    nowMs = nowMs
                )
                if (blockedReplacement != null) {
                    outWire = blockedReplacement
                }
            }
            if (out == null) out = ByteArrayOutputStream(current.size)
            out.write(DpiInspector.frameDnsTcpMessage(outWire))
            pos += frame.second
        }
        if (pos == 0) return ByteArray(0)
        buf.reset()
        if (pos < current.size) {
            buf.write(current, pos, current.size - pos)
        }
        return out?.toByteArray() ?: ByteArray(0)
    }

    /**
     * Handles DNS response caching, single-per-transaction apex telemetry, and CNAME cloaking blocking.
     * Returns a synthesized NXDOMAIN wire DNS message if a CNAME hop is blocked, or `null` to forward normally.
     */
    private fun handleDnsResponsePolicyAndTelemetry(
        dns: DpiInspector.DnsInspection,
        rawDnsWire: ByteArray,
        rawPacketBytes: Int,
        isIpv6: Boolean,
        srcIp: String,
        srcPort: Int,
        actualDstIp: String,
        profileId: String,
        profileEpoch: Long,
        nowMs: Long
    ): ByteArray? {
        val index = compiledIndexProvider()
        val blockedCname = if (dns.isResponse) {
            findBlockedCnameHop(index, dns.qName, dns.answerCnames)
        } else null

        if (dns.qName.isNotBlank()) {
            // Single observation per DNS transaction (with true upstream rCode) prevents halving NXDOMAIN ratio!
            firewallEngine.recordDnsApexObservation(
                qName = dns.qName,
                qType = dns.qType,
                isNxDomain = (dns.rCode == 3),
                nowMs = nowMs
            )?.let { apexEvt ->
                onAlert(
                    apexEvt.severity,
                    AlertCategory.DNS_TUNNEL,
                    "Nghi DNS Tunneling (${apexEvt.apexDomain})",
                    "NXDOMAIN/TXT bất thường trên ${apexEvt.apexDomain} (ratio=${"%.2f".format(apexEvt.nxdomainRatio)})",
                    srcIp,
                    actualDstIp,
                    profileEpoch
                )
            }
        }

        if (blockedCname != null) {
            val (cloakedCname, match) = blockedCname
            if (match.matchedRuleId.isNotEmpty()) {
                onRuleHit(match.matchedRuleId, profileEpoch)
            }
            if (dns.qName.isNotBlank()) {
                domainAggregator.record(
                    profileId = profileId,
                    domain = dns.qName,
                    bytesOut = 0L,
                    bytesIn = rawPacketBytes.toLong(),
                    blocked = true,
                    packId = match.matchedPackId,
                    nowMs = nowMs
                )
            }
            onPacketRecorded(
                PacketRecord(
                    id = packetIdSeq.getAndIncrement(),
                    protocol = PacketProtocol.DNS,
                    direction = TrafficDirection.INBOUND,
                    srcIp = actualDstIp,
                    srcPort = 53,
                    dstIp = srcIp,
                    dstPort = srcPort,
                    sizeBytes = rawPacketBytes + (if (isIpv6) 48 else 28),
                    hostOrSni = cloakedCname.ifBlank { dns.qName },
                    l7Summary = "BLOCKED CNAME Cloaking ${dns.qName} -> $cloakedCname",
                    action = PacketAction.BLOCKED,
                    risk = RiskLevel.HIGH,
                    threatReason = "CNAME cloaking ($cloakedCname): ${match.reason}",
                    sourceEngine = "VPN-NIO"
                ),
                profileEpoch
            )
            onAlert(
                AlertSeverity.WARNING,
                AlertCategory.FIREWALL_BLOCK,
                "Đã chặn DNS CNAME Cloaking",
                "${match.reason} (${dns.qName} -> $cloakedCname)",
                srcIp,
                actualDstIp,
                profileEpoch
            )
            return DpiInspector.buildDnsBlockedResponse(rawDnsWire) ?: rawDnsWire
        }

        if (dns.qName.isNotBlank()) {
            for (ansIp in dns.answerIps) {
                recordIpDomainMapping(ansIp, dns.qName, dns.minTtlSeconds, nowMs)
            }
            domainAggregator.record(
                profileId = profileId,
                domain = dns.qName,
                bytesOut = 0L,
                bytesIn = rawPacketBytes.toLong(),
                blocked = false,
                nowMs = nowMs
            )
        }
        if (dns.answerIps.isNotEmpty() || dns.answerCnames.isNotEmpty()) {
            onPacketRecorded(
                PacketRecord(
                    id = packetIdSeq.getAndIncrement(),
                    protocol = PacketProtocol.DNS,
                    direction = TrafficDirection.INBOUND,
                    srcIp = actualDstIp,
                    srcPort = 53,
                    dstIp = srcIp,
                    dstPort = srcPort,
                    sizeBytes = rawPacketBytes + (if (isIpv6) 48 else 28),
                    hostOrSni = dns.qName,
                    l7Summary = "DNS Reply ${dns.qName} -> ${(dns.answerCnames + dns.answerIps).joinToString()}",
                    sourceEngine = "VPN-NIO"
                ),
                profileEpoch
            )
        }
        return null
    }

    private fun evaluateDnsFirewallPolicy(
        index: CompiledFirewallIndex,
        actualDstIp: String,
        dstPort: Int,
        domain: String?
    ): FirewallMatchResult {
        if (!domain.isNullOrBlank()) {
            val domMatch = index.evaluateDomainOnly(domain)
            if (domMatch.isBlocked || domMatch.verdict == FirewallVerdict.ALLOW_WHITELIST) {
                return domMatch
            }
        }
        return index.evaluate(actualDstIp, dstPort, domain)
    }

    private fun findBlockedCnameHop(
        index: CompiledFirewallIndex,
        qName: String,
        cnames: List<String>
    ): Pair<String, FirewallMatchResult>? {
        if (cnames.isEmpty()) return null
        if (qName.isNotBlank() && index.evaluateDomainOnly(qName).verdict == FirewallVerdict.ALLOW_WHITELIST) {
            return null
        }
        for (cname in cnames) {
            val res = index.evaluateDomainOnly(cname)
            if (res.isBlocked) return cname to res
        }
        return null
    }

    private fun recordIpDomainMapping(ip: String, domain: String, ttlSeconds: Long, nowMs: Long) {
        val cleanDomain = CompiledFirewallIndex.normalizeDomain(domain)
        if (ip.isBlank() || cleanDomain.isEmpty()) return
        val clampedTtlMs = ttlSeconds.coerceIn(MIN_DNS_CACHE_TTL_SEC, MAX_DNS_CACHE_TTL_SEC) * 1000L
        val expiresAt = nowMs + clampedTtlMs
        val newApex = FirewallDlpEngine.splitApexAndSubdomain(cleanDomain)?.first ?: cleanDomain
        val existing = ipToDomainCache[ip]
        if (existing != null && nowMs < existing.expiresAtMs) {
            val existingApex = FirewallDlpEngine.splitApexAndSubdomain(existing.domain)?.first ?: existing.domain
            val nowAmbiguous = existing.ambiguous || (existingApex != newApex)
            ipToDomainCache[ip] = CachedDomainEntry(
                domain = existing.domain,
                expiresAtMs = maxOf(existing.expiresAtMs, expiresAt),
                ambiguous = nowAmbiguous
            )
        } else {
            ipToDomainCache[ip] = CachedDomainEntry(
                domain = cleanDomain,
                expiresAtMs = expiresAt,
                ambiguous = false
            )
        }
    }

    private fun lookupNonAmbiguousCachedDomain(ip: String, nowMs: Long): String {
        val entry = ipToDomainCache[ip] ?: return ""
        if (nowMs >= entry.expiresAtMs) {
            ipToDomainCache.remove(ip)
            return ""
        }
        return if (entry.ambiguous) "" else entry.domain
    }

    private fun looksLikeTlsHandshakeOrRecord(payload: ByteArray): Boolean {
        if (payload.size < 5) return false
        val contentType = payload[0].toInt() and 0xFF
        val major = payload[1].toInt() and 0xFF
        val minor = payload[2].toInt() and 0xFF
        return (contentType == 0x16 || contentType == 0x17) && major == 0x03 && minor in 0..4
    }

    /**
     * RFC 6528 SipHash-2-4 Initial Sequence Number generator keyed with per-engine SecureRandom secret.
     */
    private fun generateRfc6528Isn(
        srcIpBytes: ByteArray,
        srcPort: Int,
        dstIpBytes: ByteArray,
        dstPort: Int
    ): Long {
        var v0 = 0x736f6d6570736575L xor isnKey0
        var v1 = 0x646f72616e646f6dL xor isnKey1
        var v2 = 0x6c7967656e657261L xor isnKey0
        var v3 = 0x7465646279746573L xor isnKey1

        fun sipRound() {
            v0 += v1; v1 = java.lang.Long.rotateLeft(v1, 13); v1 = v1 xor v0; v0 = java.lang.Long.rotateLeft(v0, 32)
            v2 += v3; v3 = java.lang.Long.rotateLeft(v3, 16); v3 = v3 xor v2
            v0 += v3; v3 = java.lang.Long.rotateLeft(v3, 21); v3 = v3 xor v0
            v2 += v1; v1 = java.lang.Long.rotateLeft(v1, 17); v1 = v1 xor v2; v2 = java.lang.Long.rotateLeft(v2, 32)
        }

        fun absorbWord(m: Long) {
            v3 = v3 xor m
            sipRound(); sipRound()
            v0 = v0 xor m
        }

        val srcHi = packAddrWord(srcIpBytes, 0)
        val dstHi = packAddrWord(dstIpBytes, 0)
        val portsWord = ((srcPort.toLong() and 0xFFFFL) shl 16) or (dstPort.toLong() and 0xFFFFL)
        absorbWord(srcHi)
        absorbWord(dstHi)
        if (srcIpBytes.size >= 16) absorbWord(packAddrWord(srcIpBytes, 8))
        if (dstIpBytes.size >= 16) absorbWord(packAddrWord(dstIpBytes, 8))
        absorbWord(portsWord)

        v2 = v2 xor 0xffL
        sipRound(); sipRound(); sipRound(); sipRound()
        val hash = v0 xor v1 xor v2 xor v3
        val timer4us = System.nanoTime() ushr 12
        return (hash + timer4us) and 0xFFFFFFFFL
    }

    private fun packAddrWord(bytes: ByteArray, offset: Int): Long {
        var acc = 0L
        val end = min(bytes.size, offset + 8)
        for (i in offset until end) {
            acc = (acc shl 8) or (bytes[i].toLong() and 0xFFL)
        }
        return acc
    }

    private fun handleOutboundIcmpV4(raw: ByteArray, ip: PacketCodec.Ipv4Packet) {
        val epoch = epochProvider()
        val icmp = PacketCodec.parseIcmp(raw, ip)
        val match = compiledIndexProvider().evaluate(ip.dstIp, 0, null)
        val blocked = match.isBlocked
        onPacketRecorded(
            PacketRecord(
                id = packetIdSeq.getAndIncrement(),
                protocol = PacketProtocol.ICMP,
                direction = if (PacketCodec.isPrivateOrLanIp(ip.dstIp)) TrafficDirection.LAN_INTERNAL else TrafficDirection.OUTBOUND,
                srcIp = ip.srcIp,
                srcPort = 0,
                dstIp = ip.dstIp,
                dstPort = 0,
                sizeBytes = ip.totalLength,
                ttl = ip.ttl,
                l7Summary = if (icmp?.type == PacketCodec.ICMPV4_ECHO_REQUEST) "ICMPv4 Echo Request -> ${ip.dstIp}" else "ICMPv4 Control",
                action = if (blocked) PacketAction.BLOCKED else PacketAction.ALLOWED,
                risk = if (blocked) RiskLevel.HIGH else RiskLevel.SAFE,
                threatReason = if (blocked) match.reason else "",
                sourceEngine = "VPN-NIO",
                hexPreview = PacketCodec.formatHexDump(raw, 0, min(raw.size, ip.totalLength), 48)
            ),
            epoch
        )
        if (blocked) {
            if (match.matchedRuleId.isNotEmpty()) {
                onRuleHit(match.matchedRuleId, epoch)
            }
            return
        }
        if (icmp == null || icmp.type != PacketCodec.ICMPV4_ECHO_REQUEST) return

        val echoData = if (icmp.payloadLength > 0) {
            raw.copyOfRange(icmp.payloadOffset, icmp.payloadOffset + icmp.payloadLength)
        } else ByteArray(0)

        if (ip.dstIp == VPN_LOCAL_IPV4 || ip.dstIp == VIRTUAL_DNS_IPV4 || ip.dstIp == LEGACY_VIRTUAL_DNS_IPV4) {
            emitTunPacket(
                PacketCodec.buildIpv4IcmpEchoReply(
                    srcIp = ip.dstIpBytes,
                    dstIp = ip.srcIpBytes,
                    identifier = icmp.identifier,
                    sequence = icmp.sequence,
                    payload = echoData,
                    id = ipIdCounter.getAndIncrement()
                )
            )
            return
        }

        runCatching {
            icmpProbePool.execute {
                val targetAddr = runCatching { InetAddress.getByAddress(ip.dstIpBytes) }.getOrNull() ?: return@execute
                if (icmpReachabilityChecker(targetAddr)) {
                    emitTunPacket(
                        PacketCodec.buildIpv4IcmpEchoReply(
                            srcIp = ip.dstIpBytes,
                            dstIp = ip.srcIpBytes,
                            identifier = icmp.identifier,
                            sequence = icmp.sequence,
                            payload = echoData,
                            id = ipIdCounter.getAndIncrement()
                        )
                    )
                }
            }
        }
    }

    private fun handleOutboundIcmpV6(raw: ByteArray, ip: PacketCodec.Ipv6Packet) {
        val epoch = epochProvider()
        val icmp = PacketCodec.parseIcmpv6(raw, ip)
        val match = compiledIndexProvider().evaluate(ip.dstIp, 0, null)
        val blocked = match.isBlocked
        onPacketRecorded(
            PacketRecord(
                id = packetIdSeq.getAndIncrement(),
                protocol = PacketProtocol.ICMP,
                direction = if (PacketCodec.isPrivateOrLanIp(ip.dstIp)) TrafficDirection.LAN_INTERNAL else TrafficDirection.OUTBOUND,
                srcIp = ip.srcIp,
                srcPort = 0,
                dstIp = ip.dstIp,
                dstPort = 0,
                sizeBytes = ip.totalLength,
                ttl = ip.hopLimit,
                l7Summary = if (icmp?.type == PacketCodec.ICMPV6_ECHO_REQUEST) "ICMPv6 Echo Request -> ${ip.dstIp}" else "ICMPv6 Control",
                action = if (blocked) PacketAction.BLOCKED else PacketAction.ALLOWED,
                risk = if (blocked) RiskLevel.HIGH else RiskLevel.SAFE,
                threatReason = if (blocked) match.reason else "",
                sourceEngine = "VPN-NIO",
                hexPreview = PacketCodec.formatHexDump(raw, 0, min(raw.size, ip.totalLength), 48)
            ),
            epoch
        )
        if (blocked) {
            if (match.matchedRuleId.isNotEmpty()) {
                onRuleHit(match.matchedRuleId, epoch)
            }
            return
        }
        if (icmp == null || icmp.type != PacketCodec.ICMPV6_ECHO_REQUEST) return

        val echoData = if (icmp.payloadLength > 0) {
            raw.copyOfRange(icmp.payloadOffset, icmp.payloadOffset + icmp.payloadLength)
        } else ByteArray(0)

        if (ip.dstIp == VPN_LOCAL_IPV6 || ip.dstIp == VIRTUAL_DNS_IPV6) {
            emitTunPacket(
                PacketCodec.buildIpv6IcmpEchoReply(
                    srcIp = ip.dstIpBytes,
                    dstIp = ip.srcIpBytes,
                    identifier = icmp.identifier,
                    sequence = icmp.sequence,
                    payload = echoData
                )
            )
            return
        }

        runCatching {
            icmpProbePool.execute {
                val targetAddr = runCatching { InetAddress.getByAddress(ip.dstIpBytes) }.getOrNull() ?: return@execute
                if (icmpReachabilityChecker(targetAddr)) {
                    emitTunPacket(
                        PacketCodec.buildIpv6IcmpEchoReply(
                            srcIp = ip.dstIpBytes,
                            dstIp = ip.srcIpBytes,
                            identifier = icmp.identifier,
                            sequence = icmp.sequence,
                            payload = echoData
                        )
                    )
                }
            }
        }
    }

    private fun isVirtualDnsTarget(isIpv6: Boolean, dstIp: String, dstPort: Int): Boolean {
        if (dstPort != 53) return false
        return if (!isIpv6) {
            dstIp == VIRTUAL_DNS_IPV4 || dstIp == LEGACY_VIRTUAL_DNS_IPV4
        } else {
            dstIp.equals(VIRTUAL_DNS_IPV6, ignoreCase = true)
        }
    }

    private fun resolveTargetIp(isIpv6: Boolean, dstIp: String, dstPort: Int): String {
        if (!isVirtualDnsTarget(isIpv6, dstIp, dstPort)) return dstIp
        return if (!isIpv6) {
            upstreamDnsV4Provider()
        } else {
            upstreamDnsV6Provider().ifBlank { upstreamDnsV4Provider() }
        }
    }

    private fun resolveTargetPort(isIpv6: Boolean, dstIp: String, dstPort: Int): Int =
        if (isVirtualDnsTarget(isIpv6, dstIp, dstPort)) upstreamDnsPortProvider() else dstPort

    private fun evictOldestSessionIfFull(nowMs: Long) {
        while (udpSessions.size + tcpSessions.size >= maxTotalSessions) {
            val oldestUdp = udpSessions.values.minByOrNull { it.lastActiveMs }
            val oldestTcp = tcpSessions.values.minByOrNull { it.lastActiveMs }
            when {
                oldestUdp != null && (oldestTcp == null || oldestUdp.lastActiveMs <= oldestTcp.lastActiveMs) ->
                    closeUdpSession(oldestUdp)
                oldestTcp != null ->
                    closeTcpSession(oldestTcp, sendRst = true)
                else -> break
            }
        }
    }

    private fun closeUdpSession(session: UdpNioSession) {
        udpSessions.remove(session.key)
        runCatching { session.selectionKey?.cancel() }
        runCatching { session.channel.close() }
    }

    private fun closeTcpSession(session: TcpNioSession, sendRst: Boolean, forceRst: Boolean = false) {
        val removed = tcpSessions.remove(session.key)
        if (removed != null && sendRst && (forceRst || session.stateMachine.state != TcpSessionState.CLOSED)) {
            emitTunPacket(session.stateMachine.buildRstPacket(ipIdCounter.getAndIncrement()))
        }
        runCatching { session.selectionKey?.cancel() }
        runCatching { session.channel.close() }
    }

    private fun closeAllSessions(sendRst: Boolean) {
        if (udpSessions.isNotEmpty()) {
            sweepCloseUdpScratch.clear()
            sweepCloseUdpScratch.addAll(udpSessions.values)
            for (u in sweepCloseUdpScratch) closeUdpSession(u)
            sweepCloseUdpScratch.clear()
        }
        if (tcpSessions.isNotEmpty()) {
            sweepCloseTcpScratch.clear()
            for (t in tcpSessions.values) sweepCloseTcpScratch.add(t to sendRst)
            for ((t, rst) in sweepCloseTcpScratch) closeTcpSession(t, sendRst = rst)
            sweepCloseTcpScratch.clear()
        }
    }

    private fun emitTunPacket(packet: ByteArray) {
        runCatching { writeToTun(packet) }
    }

    companion object {
        const val MAX_TOTAL_SESSIONS = 1_024
        const val LOW_RAM_MAX_TOTAL_SESSIONS = 256
        const val TUN_MTU = 1500
        const val VPN_LOCAL_IPV4 = "10.215.0.1"
        const val VIRTUAL_DNS_IP = "10.215.0.53"
        const val VIRTUAL_DNS_IPV4 = "10.215.0.53"
        const val LEGACY_VIRTUAL_DNS_IPV4 = "10.215.0.2"
        const val VPN_LOCAL_IPV6 = "fd00:215::1"
        const val VIRTUAL_DNS_IPV6 = "fd00:215::53"

        private const val MAX_PENDING_TUN_PACKETS = 4_096
        private const val LOW_RAM_MAX_PENDING_TUN_PACKETS = 1_024
        private const val MAX_TUN_BATCH_PER_TURN = 256
        private const val MAX_IP_DOMAIN_CACHE = 2_048
        private const val LOW_RAM_MAX_IP_DOMAIN_CACHE = 512
        private const val LOW_RAM_TCP_OUTBOUND_QUEUE_CAPACITY = 16
        private const val LOW_RAM_TCP_MAX_OUTBOUND_BYTES = 24 * 1024
        private const val MAX_ICMP_PROBE_THREADS = 4
        private const val STATS_TICK_INTERVAL_MS = 1_000L
        private const val STATS_MAX_HEARTBEAT_MS = 5_000L
        private const val UDP_IDLE_TIMEOUT_MS = 60_000L
        private const val UDP_READ_SLAB_BYTES = 16_384
        private const val LOW_RAM_UDP_READ_SLAB_BYTES = 8_192
        private const val TCP_READ_SLAB_BYTES = 2_048
        private const val WRITE_SLAB_BYTES = 16_384
        private const val LOW_RAM_WRITE_SLAB_BYTES = 8_192
        private const val MIN_DNS_CACHE_TTL_SEC = 30L
        private const val MAX_DNS_CACHE_TTL_SEC = 3_600L
        private const val MAX_TCP_DNS_STREAM_BYTES = 64 * 1024

        private fun isMulticastOrBroadcastIpv4(ipBytes: ByteArray): Boolean {
            if (ipBytes.size < 4) return false
            val b0 = ipBytes[0].toInt() and 0xFF
            if (b0 in 224..239) return true
            return b0 == 255 &&
                (ipBytes[1].toInt() and 0xFF) == 255 &&
                (ipBytes[2].toInt() and 0xFF) == 255 &&
                (ipBytes[3].toInt() and 0xFF) == 255
        }

        private fun buildTcpResetPacket(
            isIpv6: Boolean,
            srcIpBytes: ByteArray,
            srcPort: Int,
            dstIpBytes: ByteArray,
            dstPort: Int,
            seq: Long,
            ack: Long,
            flags: Int,
            ipId: Int = 1
        ): ByteArray = if (isIpv6) {
            PacketCodec.buildIpv6TcpPacket(
                srcIp = srcIpBytes,
                srcPort = srcPort,
                dstIp = dstIpBytes,
                dstPort = dstPort,
                seqNum = seq,
                ackNum = ack,
                flags = flags,
                windowSize = 0
            )
        } else {
            PacketCodec.buildIpv4TcpPacket(
                srcIp = srcIpBytes,
                srcPort = srcPort,
                dstIp = dstIpBytes,
                dstPort = dstPort,
                seqNum = seq,
                ackNum = ack,
                flags = flags,
                windowSize = 0,
                id = ipId
            )
        }

        private fun buildUnknownSessionRstPacket(
            isIpv6: Boolean,
            srcIpBytes: ByteArray,
            srcPort: Int,
            dstIpBytes: ByteArray,
            dstPort: Int,
            incomingTcp: PacketCodec.TcpSegment,
            ipId: Int = 1
        ): ByteArray {
            val (seq, ack, flags) = if (incomingTcp.isAck) {
                Triple(incomingTcp.ackNum and 0xFFFFFFFFL, 0L, PacketCodec.TCP_RST)
            } else {
                val segLen = incomingTcp.payloadLength.toLong() + if (incomingTcp.isFin) 1L else 0L
                Triple(0L, (incomingTcp.seqNum + segLen) and 0xFFFFFFFFL, PacketCodec.TCP_RST or PacketCodec.TCP_ACK)
            }
            return buildTcpResetPacket(isIpv6, srcIpBytes, srcPort, dstIpBytes, dstPort, seq, ack, flags, ipId)
        }
    }
}
