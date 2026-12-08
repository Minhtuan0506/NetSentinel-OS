package com.lanwan.sentinel.engine.dpi

import com.lanwan.sentinel.model.*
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
    }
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
        override var lastActiveMs: Long = System.currentTimeMillis()
    ) : NioSession

    private val running = AtomicBoolean(false)
    private val inboundTunQueue = ConcurrentLinkedQueue<ByteArray>()
    private val inboundQueueSize = AtomicInteger(0)

    private val udpSessions = HashMap<FlowKey, UdpNioSession>()
    private val tcpSessions = HashMap<FlowKey, TcpNioSession>()

    private val ipToDomainCache = object : LinkedHashMap<String, String>(512, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, String>?): Boolean =
            size > MAX_IP_DOMAIN_CACHE
    }

    private val ipIdCounter = AtomicInteger(1)
    private val packetIdSeq = AtomicLong(1L)
    private val secBytesIn = AtomicLong(0L)
    private val secBytesOut = AtomicLong(0L)
    private val secPackets = AtomicInteger(0)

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
    private val udpReadSlab = ByteBuffer.allocateDirect(UDP_READ_SLAB_BYTES)
    private val tcpReadSlab = ByteBuffer.allocateDirect(TCP_READ_SLAB_BYTES)
    private val writeSlab = ByteBuffer.allocateDirect(WRITE_SLAB_BYTES)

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
        selector?.wakeup()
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
        selector?.wakeup()
    }

    fun enqueueTunPacket(raw: ByteArray, length: Int = raw.size): Boolean {
        if (!running.get() || length <= 0 || length > raw.size) return false
        if (inboundQueueSize.get() >= MAX_PENDING_TUN_PACKETS) return false
        val copy = if (length == raw.size) raw.copyOf() else raw.copyOfRange(0, length)
        inboundQueueSize.incrementAndGet()
        inboundTunQueue.offer(copy)
        selector?.wakeup()
        return true
    }

    fun activeSessionCount(): Int = udpSessions.size + tcpSessions.size

    private fun reactorLoop(sel: Selector) {
        var lastTimerSweepMs = System.currentTimeMillis()
        var lastStatsTickMs = lastTimerSweepMs
        var statsTickCount = 0

        try {
            while (running.get()) {
                if (resetRequested) {
                    resetRequested = false
                    closeAllSessions(sendRst = true)
                    firewallEngine.reset()
                    ipToDomainCache.clear()
                    secBytesIn.set(0L)
                    secBytesOut.set(0L)
                    secPackets.set(0)
                }

                drainInboundTunQueue(sel)

                val hasTightTimers = tcpSessions.values.any {
                    !it.stateMachine.dpiInspected || it.stateMachine.unackedCount() > 0
                }
                val selectWaitMs = if (hasTightTimers) SELECT_ACTIVE_TIMEOUT_MS else SELECT_IDLE_TIMEOUT_MS
                val readyCount = try {
                    if (inboundTunQueue.isNotEmpty()) sel.selectNow() else sel.select(selectWaitMs)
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

                val nowMs = System.currentTimeMillis()
                if (nowMs - lastTimerSweepMs >= SELECT_ACTIVE_TIMEOUT_MS) {
                    lastTimerSweepMs = nowMs
                    runTimerSweep(nowMs)
                }

                if (nowMs - lastStatsTickMs >= 1_000L) {
                    lastStatsTickMs = nowMs
                    statsTickCount++
                    val rx = secBytesIn.getAndSet(0L)
                    val tx = secBytesOut.getAndSet(0L)
                    val pps = secPackets.getAndSet(0)
                    val epoch = epochProvider()
                    val profileId = profileIdProvider()
                    val sample = TrafficSample(nowMs, rx, tx, pps)
                    val dlp = firewallEngine.snapshotDlpStats()
                    val domains = domainAggregator.snapshot(profileId)
                    runCatching {
                        onTrafficSample(sample, dlp, domains, epoch, statsTickCount % 5 == 0)
                    }
                }
            }
        } finally {
            closeAllSessions(sendRst = false)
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
                payloadLength = udp.payloadLength
            )
        }.getOrElse {
            DpiInspector.DpiVerdict(protocol = PacketProtocol.UDP)
        }

        val actualDstIp = resolveTargetIp(isIpv6, dstIp, udp.dstPort)
        val actualDstPort = resolveTargetPort(isIpv6, dstIp, udp.dstPort)
        val flowKey = FlowKey(isIpv6, srcIp, udp.srcPort, dstIp, udp.dstPort)
        val existingSession = udpSessions[flowKey]
        val resolvedDomain = verdict.hostOrSni.ifBlank {
            existingSession?.hostOrSni.orEmpty().ifBlank { ipToDomainCache[actualDstIp].orEmpty() }
        }

        val match = compiledIndexProvider().evaluate(actualDstIp, udp.dstPort, resolvedDomain)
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

        if (udp.dstPort == 53 && udp.payloadLength >= 12) {
            val dnsQueryBytes = raw.copyOfRange(udp.payloadOffset, udp.payloadOffset + udp.payloadLength)
            DpiInspector.parseDnsPacket(dnsQueryBytes)?.let { dns ->
                firewallEngine.recordDnsApexObservation(dns.qName, dns.qType, isNxDomain = false, nowMs = nowMs)
                    ?.let { apexEvt ->
                        onAlert(
                            apexEvt.severity,
                            AlertCategory.DNS_TUNNEL,
                            "Nghi DNS Tunneling đa truy vấn (${apexEvt.apexDomain})",
                            "Phát hiện ${apexEvt.uniqueSubdomains} subdomain bất thường trên ${apexEvt.apexDomain} (Entropy=${"%.2f".format(apexEvt.meanSubdomainEntropy)})",
                            srcIp,
                            actualDstIp,
                            epoch
                        )
                    }
            }
        }

        if (blocked) {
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

            if (session.key.dstPort == 53) {
                val dns = runCatching { DpiInspector.parseDnsPacket(respBytes) }.getOrNull()
                if (dns != null) {
                    if (dns.qName.isNotBlank()) {
                        for (ansIp in dns.answerIps) {
                            ipToDomainCache[ansIp] = dns.qName
                        }
                        domainAggregator.record(
                            profileId = session.profileId,
                            domain = dns.qName,
                            bytesOut = 0L,
                            bytesIn = read.toLong(),
                            blocked = false,
                            nowMs = nowMs
                        )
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
                                session.key.srcIp,
                                session.actualDstIp,
                                session.profileEpoch
                            )
                        }
                    }
                    if (dns.answerIps.isNotEmpty() || dns.answerCnames.isNotEmpty()) {
                        onPacketRecorded(
                            PacketRecord(
                                id = packetIdSeq.getAndIncrement(),
                                protocol = PacketProtocol.DNS,
                                direction = TrafficDirection.INBOUND,
                                srcIp = session.actualDstIp,
                                srcPort = 53,
                                dstIp = session.key.srcIp,
                                dstPort = session.key.srcPort,
                                sizeBytes = read + (if (session.isIpv6) 48 else 28),
                                hostOrSni = dns.qName,
                                l7Summary = "DNS Reply ${dns.qName} -> ${(dns.answerCnames + dns.answerIps).joinToString()}",
                                sourceEngine = "VPN-NIO"
                            ),
                            session.profileEpoch
                        )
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
                    nowMs = nowMs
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

            // Emit single packet or valid MTU-1500 IPv4/IPv6 fragments for large DNSSEC/QUIC responses
            val frames = if (session.isIpv6) {
                PacketCodec.fragmentIpv6UdpPacket(
                    srcIp = session.dstIpBytes,
                    dstIp = session.srcIpBytes,
                    srcPort = session.key.dstPort,
                    dstPort = session.key.srcPort,
                    payload = respBytes,
                    mtu = TUN_MTU,
                    fragId = ipIdCounter.getAndIncrement()
                )
            } else {
                PacketCodec.fragmentIpv4UdpPacket(
                    srcIp = session.dstIpBytes,
                    dstIp = session.srcIpBytes,
                    srcPort = session.key.dstPort,
                    dstPort = session.key.srcPort,
                    payload = respBytes,
                    mtu = TUN_MTU,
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

            val cachedDomain = ipToDomainCache[actualDstIp].orEmpty()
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
                    runCatching { sc.close() }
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
                    initialServerSeq = (System.nanoTime() and 0x7FFFFFFFL),
                    initialClientWindow = tcp.windowSize,
                    clientMss = tcp.mssOption ?: (if (isIpv6) TcpSessionStateMachine.TCP_MSS_IPV6 else TcpSessionStateMachine.TCP_MSS),
                    clientWindowScaleShift = tcp.windowScaleOption,
                    createdAtMs = nowMs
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
                val pkts = session.stateMachine.onUpstreamDataSegments(data, 0, read, nowMs) {
                    ipIdCounter.getAndIncrement()
                }
                for (pkt in pkts) {
                    secBytesIn.addAndGet(pkt.size.toLong())
                    secPackets.incrementAndGet()
                    emitTunPacket(pkt)
                }
                if (session.hostOrSni.isNotBlank()) {
                    domainAggregator.record(
                        profileId = session.profileId,
                        domain = session.hostOrSni,
                        bytesOut = 0L,
                        bytesIn = read.toLong(),
                        blocked = false,
                        nowMs = nowMs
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
        val inspectLen = min(payload.size, DpiInspector.MAX_TCP_DPI_BUFFER_BYTES)
        val verdict = DpiInspector.inspect(
            ipProto = PacketCodec.PROTO_TCP,
            srcIp = session.key.srcIp,
            srcPort = session.key.srcPort,
            dstIp = session.actualDstIp,
            dstPort = session.key.dstPort,
            payload = payload,
            payloadOffset = 0,
            payloadLength = inspectLen
        )
        if (verdict.hostOrSni.isNotBlank()) {
            session.hostOrSni = verdict.hostOrSni
        }
        if (verdict.ja4Fingerprint.isNotBlank()) {
            session.ja4Fingerprint = verdict.ja4Fingerprint
        }
        val hostToCheck = verdict.hostOrSni.ifBlank { session.hostOrSni }
        val ja4ToRecord = verdict.ja4Fingerprint.ifBlank { session.ja4Fingerprint }
        val match = compiledIndexProvider().evaluate(session.actualDstIp, session.key.dstPort, hostToCheck)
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
                nowMs = nowMs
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
        return false
    }

    private fun runTimerSweep(nowMs: Long) {
        val udpSnapshot = udpSessions.values.toList()
        for (u in udpSnapshot) {
            if (nowMs - u.lastActiveMs > UDP_IDLE_TIMEOUT_MS) {
                closeUdpSession(u)
            }
        }

        val tcpSnapshot = tcpSessions.values.toList()
        for (t in tcpSnapshot) {
            // 1. C2 180ms Initial DPI Hold deadline
            val flushedInitial = t.stateMachine.checkInitialDpiTimeout(nowMs)
            if (flushedInitial != null && flushedInitial.isNotEmpty()) {
                val blocked = evaluateAndRecordTcpPayload(t, null, flushedInitial, flushedInitial.size, 64, nowMs)
                if (blocked) {
                    closeTcpSession(t, sendRst = true)
                    continue
                }
                t.stateMachine.enqueueOrHoldOverflow(flushedInitial)
                updateTcpInterestOps(t)
            }

            // 2. Idle / Half-close 60s timeout
            if (t.stateMachine.isIdleExpired(nowMs)) {
                closeTcpSession(t, sendRst = false)
                continue
            }

            // 3. Karn/Jacobson RTO retransmission sweep
            when (val dec = t.stateMachine.checkRetransmission(nowMs)) {
                is TcpRetransmitDecision.Retransmit -> emitTunPacket(dec.packet)
                is TcpRetransmitDecision.ResetSession -> closeTcpSession(t, sendRst = true, forceRst = true)
                TcpRetransmitDecision.None -> Unit
            }
        }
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
        while (udpSessions.size + tcpSessions.size >= MAX_TOTAL_SESSIONS) {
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
        udpSessions.values.toList().forEach { closeUdpSession(it) }
        tcpSessions.values.toList().forEach { closeTcpSession(it, sendRst = sendRst) }
    }

    private fun emitTunPacket(packet: ByteArray) {
        runCatching { writeToTun(packet) }
    }

    companion object {
        const val MAX_TOTAL_SESSIONS = 1_024
        const val TUN_MTU = 1500
        const val VPN_LOCAL_IPV4 = "10.215.0.1"
        const val VIRTUAL_DNS_IPV4 = "10.215.0.53"
        const val LEGACY_VIRTUAL_DNS_IPV4 = "10.215.0.2"
        const val VPN_LOCAL_IPV6 = "fd00:215::1"
        const val VIRTUAL_DNS_IPV6 = "fd00:215::53"

        private const val MAX_PENDING_TUN_PACKETS = 4_096
        private const val MAX_TUN_BATCH_PER_TURN = 256
        private const val MAX_IP_DOMAIN_CACHE = 2_048
        private const val MAX_ICMP_PROBE_THREADS = 4
        private const val SELECT_ACTIVE_TIMEOUT_MS = 20L
        private const val SELECT_IDLE_TIMEOUT_MS = 50L
        private const val UDP_IDLE_TIMEOUT_MS = 60_000L
        private const val UDP_READ_SLAB_BYTES = 16_384
        private const val TCP_READ_SLAB_BYTES = 2_048
        private const val WRITE_SLAB_BYTES = 16_384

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
