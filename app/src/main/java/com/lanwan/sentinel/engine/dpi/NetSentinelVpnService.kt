package com.lanwan.sentinel.engine.dpi

import android.app.Notification
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.IpPrefix
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import com.lanwan.sentinel.MainActivity
import com.lanwan.sentinel.SentinelApplication
import com.lanwan.sentinel.model.*
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Local unrooted Android VpnService providing real IPv4 UDP NAT + user-space TCP proxy forwarding,
 * Layer-7 Deep Packet Inspection (TLS SNI, HTTP Host/Auth, DNS Queries & Tunneling),
 * Rule-based Firewall blocking, DLP exfiltration telemetry, and Wireshark-compatible .pcap recording.
 */
class NetSentinelVpnService : VpnService() {

    private var tunInterface: ParcelFileDescriptor? = null
    private var tunOut: FileOutputStream? = null
    private val tunWriteLock = Any()
    private val running = AtomicBoolean(false)
    private val ipIdCounter = AtomicInteger(1)

    private var ioPool: ExecutorService? = null
    private val udpSessions = ConcurrentHashMap<FlowKey, UdpSession>()
    private val tcpSessions = ConcurrentHashMap<FlowKey, TcpSession>()
    private val firewallEngine = FirewallDlpEngine()

    @Volatile
    private var activeProfileEpoch: Long = -1L

    @Volatile
    private var pcapWriter: PcapWriter? = null

    private val secBytesIn = AtomicLong(0)
    private val secBytesOut = AtomicLong(0)
    private val secPackets = AtomicInteger(0)

    private data class FlowKey(
        val srcIp: String,
        val srcPort: Int,
        val dstIp: String,
        val dstPort: Int
    )

    private class UdpSession(
        val key: FlowKey,
        val srcIpBytes: ByteArray,
        val dstIpBytes: ByteArray,
        val socket: DatagramSocket,
        @Volatile var lastActiveMs: Long = System.currentTimeMillis()
    )

    private class TcpSession(
        val key: FlowKey,
        val srcIpBytes: ByteArray,
        val dstIpBytes: ByteArray,
        @Volatile var clientSeq: Long,
        @Volatile var serverSeq: Long,
        @Volatile var hostOrSni: String = "",
        @Volatile var socket: Socket? = null,
        @Volatile var closed: Boolean = false,
        @Volatile var inspectedFirstPayload: Boolean = false,
        @Volatile var lastActiveMs: Long = System.currentTimeMillis()
    )

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action
        when (action) {
            ACTION_STOP -> {
                stopVpnEngine()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_TOGGLE_PCAP -> {
                if (!running.get()) {
                    stopSelf()
                    return START_NOT_STICKY
                }
                togglePcapRecording()
                return START_NOT_STICKY
            }
            ACTION_RESET_NETWORK_STATE -> {
                if (!running.get()) {
                    stopSelf()
                    return START_NOT_STICKY
                }
                resetLiveNetworkState()
                return START_NOT_STICKY
            }
            ACTION_RESTART_MODE -> {
                if (running.get()) {
                    stopVpnEngine()
                }
                startVpnEngine()
                return START_NOT_STICKY
            }
            else -> {
                startVpnEngine()
                return START_NOT_STICKY
            }
        }
    }

    private fun startForegroundSafe(mode: VpnInspectionMode): Boolean {
        val fgsType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else 0
        return try {
            ServiceCompat.startForeground(this, NOTIFICATION_ID, buildNotification(mode), fgsType)
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun resetLiveNetworkState() {
        firewallEngine.reset()
        secBytesIn.set(0L)
        secBytesOut.set(0L)
        secPackets.set(0)
        activeProfileEpoch = runCatching { SentinelApplication.instance.repository.currentProfileEpoch() }.getOrDefault(-1L)
        // Drop NAT sessions bound to the outgoing physical network so connections recover cleanly on new Wi-Fi/Cellular
        val udpSnapshot = udpSessions.entries.toList()
        for ((k, s) in udpSnapshot) {
            if (udpSessions.remove(k, s)) {
                runCatching { s.socket.close() }
            }
        }
        val tcpSnapshot = tcpSessions.entries.toList()
        for ((k, s) in tcpSnapshot) {
            closeTcpSession(k, s, sendRst = true)
        }
    }

    /**
     * Synchronously detects any Network Profile switch/creation/reset BEFORE emitting packets, DLP stats, or alerts,
     * eliminating the async Intent race window where old-profile DLP/alerts could leak into the new profile.
     */
    private fun syncEpochWithRepository(repo: com.lanwan.sentinel.data.SentinelRepository): Long {
        val current = repo.currentProfileEpoch()
        if (activeProfileEpoch != current) {
            synchronized(this) {
                val rechecked = repo.currentProfileEpoch()
                if (activeProfileEpoch != rechecked) {
                    firewallEngine.reset()
                    secBytesIn.set(0L)
                    secBytesOut.set(0L)
                    secPackets.set(0)
                    val udpSnapshot = udpSessions.entries.toList()
                    for ((k, s) in udpSnapshot) {
                        if (udpSessions.remove(k, s)) {
                            runCatching { s.socket.close() }
                        }
                    }
                    val tcpSnapshot = tcpSessions.entries.toList()
                    for ((k, s) in tcpSnapshot) {
                        closeTcpSession(k, s, sendRst = true)
                    }
                    activeProfileEpoch = rechecked
                }
                return rechecked
            }
        }
        return current
    }

    private fun submitIoTask(task: Runnable): Boolean {
        val pool = ioPool ?: return false
        return try {
            pool.execute(task)
            true
        } catch (_: RejectedExecutionException) {
            false
        }
    }

    private fun startVpnEngine() {
        val repo = SentinelApplication.instance.repository
        val mode = repo.vpnMode.value
        if (!startForegroundSafe(mode)) {
            running.set(false)
            repo.setVpnRunning(false)
            stopSelf()
            return
        }
        if (running.getAndSet(true)) return

        try {
            val builder = Builder()
                .setSession("NetSentinel OS DPI Shield")
                .setMtu(1500)
                .addAddress(VPN_LOCAL_IP, 24)
                .addDnsServer(VIRTUAL_DNS_IP)
                .addDisallowedApplication(packageName)

            when (mode) {
                VpnInspectionMode.FULL_DPI -> {
                    builder.addRoute("0.0.0.0", 0)
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        // Exclude multicast so LAN mDNS/SSDP/ONVIF/Chromecast stays unaffected
                        runCatching {
                            builder.excludeRoute(IpPrefix(InetAddress.getByName("224.0.0.0"), 4))
                        }
                    }
                }
                VpnInspectionMode.DNS_GUARD -> {
                    builder.addRoute(VIRTUAL_DNS_IP, 32)
                    builder.addRoute("8.8.8.8", 32)
                    builder.addRoute("8.8.4.4", 32)
                    builder.addRoute("1.1.1.1", 32)
                    builder.addRoute("1.0.0.1", 32)
                }
            }

            val established = builder.establish()
            tunInterface = established
            if (established == null) {
                running.set(false)
                repo.setVpnRunning(false)
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return
            }

            tunOut = FileOutputStream(established.fileDescriptor)
            ioPool = ThreadPoolExecutor(
                4,
                96,
                30L,
                TimeUnit.SECONDS,
                SynchronousQueue()
            )
            firewallEngine.reset()
            activeProfileEpoch = repo.currentProfileEpoch()
            repo.setVpnRunning(true)

            submitIoTask { tunReadLoop() }
            submitIoTask { statsAndHousekeepingLoop() }
        } catch (e: Exception) {
            repo.addAlert(
                severity = AlertSeverity.WARNING,
                category = AlertCategory.FIREWALL_BLOCK,
                title = "Không thể khởi động DPI VPN Shield",
                detail = e.message ?: "Lỗi thiết lập giao diện TUN"
            )
            stopVpnEngine()
            stopSelf()
        }
    }

    private fun togglePcapRecording() {
        val repo = SentinelApplication.instance.repository
        synchronized(this) {
            val activeWriter = pcapWriter
            if (activeWriter != null) {
                val path = activeWriter.outputFile.absolutePath
                pcapWriter = null
                runCatching { activeWriter.close() }
                repo.setPcapRecording(false, path)
            } else {
                val created = runCatching {
                    val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
                    val outDir = File(filesDir, "exports")
                    outDir.mkdirs()
                    val file = File(outDir, "netsentinel_$stamp.pcap")
                    PcapWriter(file)
                }.getOrNull()
                if (created != null) {
                    pcapWriter = created
                    repo.setPcapRecording(true, created.outputFile.absolutePath)
                } else {
                    repo.setPcapRecording(false)
                }
            }
        }
    }

    private fun tunReadLoop() {
        val fd = tunInterface?.fileDescriptor ?: return
        val buffer = ByteArray(32768)

        FileInputStream(fd).use { tunIn ->
            while (running.get()) {
                val len = try {
                    tunIn.read(buffer)
                } catch (_: Exception) {
                    break
                }
                if (len <= 0) continue

                val rawCopy = buffer.copyOf(len)
                runCatching { pcapWriter?.writePacket(rawCopy, len) }
                secPackets.incrementAndGet()
                secBytesOut.addAndGet(len.toLong())

                val ip = PacketCodec.parseIpv4(rawCopy, len) ?: continue
                when (ip.protocol) {
                    PacketCodec.PROTO_UDP -> handleOutboundUdp(rawCopy, ip)
                    PacketCodec.PROTO_TCP -> handleOutboundTcp(rawCopy, ip)
                    PacketCodec.PROTO_ICMP -> logGenericPacket(rawCopy, ip, 0, 0, PacketProtocol.ICMP, "ICMP Echo/Control")
                }
            }
        }
    }

    private fun handleOutboundUdp(raw: ByteArray, ip: PacketCodec.Ipv4Packet) {
        val udp = PacketCodec.parseUdp(raw, ip) ?: return
        val repo = SentinelApplication.instance.repository
        val epoch = syncEpochWithRepository(repo)
        val verdict = DpiInspector.inspect(
            ipProto = PacketCodec.PROTO_UDP,
            srcIp = ip.srcIp,
            srcPort = udp.srcPort,
            dstIp = ip.dstIp,
            dstPort = udp.dstPort,
            payload = raw,
            payloadOffset = udp.payloadOffset,
            payloadLength = udp.payloadLength
        )

        val actualDstIp = if (ip.dstIp == VIRTUAL_DNS_IP && udp.dstPort == 53) UPSTREAM_DNS_IP else ip.dstIp
        val ruleMatch = firewallEngine.evaluateRules(repo.rules.value, actualDstIp, udp.dstPort, verdict.hostOrSni)

        if (verdict.risk == RiskLevel.HIGH || verdict.risk == RiskLevel.CRITICAL) {
            repo.addAlert(
                severity = if (verdict.risk == RiskLevel.CRITICAL) AlertSeverity.CRITICAL else AlertSeverity.HIGH,
                category = if (verdict.protocol == PacketProtocol.DNS) AlertCategory.DNS_TUNNEL else AlertCategory.ATTACK_INTRUSION,
                title = "Phát hiện lưu lượng UDP bất thường",
                detail = "${verdict.threatReason} (${ip.srcIp}:${udp.srcPort} -> $actualDstIp:${udp.dstPort})",
                sourceIp = ip.srcIp,
                targetIp = actualDstIp,
                expectedEpoch = epoch
            )
        }

        val direction = if (PacketCodec.isPrivateOrLanIp(actualDstIp)) TrafficDirection.LAN_INTERNAL else TrafficDirection.OUTBOUND
        val action = when {
            ruleMatch.blocked -> PacketAction.BLOCKED
            verdict.risk.weight >= RiskLevel.MEDIUM.weight -> PacketAction.FLAGGED
            else -> PacketAction.ALLOWED
        }

        repo.recordPacket(
            PacketRecord(
                id = repo.nextPacketId(),
                protocol = verdict.protocol,
                direction = direction,
                srcIp = ip.srcIp,
                srcPort = udp.srcPort,
                dstIp = actualDstIp,
                dstPort = udp.dstPort,
                sizeBytes = ip.totalLength,
                ttl = ip.ttl,
                hostOrSni = verdict.hostOrSni,
                l7Summary = verdict.summary,
                action = action,
                risk = if (ruleMatch.blocked) RiskLevel.HIGH else verdict.risk,
                threatReason = if (ruleMatch.blocked) ruleMatch.reason else verdict.threatReason,
                sourceEngine = "VPN-DPI",
                hexPreview = PacketCodec.formatHexDump(raw, 0, ip.totalLength, 64)
            ),
            expectedEpoch = epoch
        )

        if (ruleMatch.blocked) {
            ruleMatch.matchedRule?.let { repo.incrementRuleHit(it.id) }
            repo.addAlert(
                severity = AlertSeverity.WARNING,
                category = AlertCategory.FIREWALL_BLOCK,
                title = "Đã chặn gói UDP/DNS theo luật tường lửa",
                detail = "${ruleMatch.reason} (${verdict.hostOrSni.ifBlank { "$actualDstIp:${udp.dstPort}" }})",
                sourceIp = ip.srcIp,
                targetIp = actualDstIp,
                expectedEpoch = epoch
            )
            // If blocked DNS query, immediately reply NXDOMAIN so client does not stall
            if (udp.dstPort == 53 && udp.payloadLength >= 12) {
                val querySlice = raw.copyOfRange(udp.payloadOffset, udp.payloadOffset + udp.payloadLength)
                val blockedResp = DpiInspector.buildDnsBlockedResponse(querySlice)
                if (blockedResp != null) {
                    val replyPkt = PacketCodec.buildIpv4UdpPacket(
                        srcIp = ip.dstIpBytes,
                        srcPort = udp.dstPort,
                        dstIp = ip.srcIpBytes,
                        dstPort = udp.srcPort,
                        payload = blockedResp,
                        id = ipIdCounter.getAndIncrement()
                    )
                    writeToTun(replyPkt)
                }
            }
            return
        }

        // Track DLP outbound bytes
        firewallEngine.recordFlowTraffic(
            dstIp = actualDstIp,
            hostOrSni = verdict.hostOrSni,
            bytesOut = ip.totalLength.toLong(),
            bytesIn = 0L,
            thresholdMb = repo.dlpThresholdMb.value
        )?.let { dlp ->
            repo.addAlert(
                severity = AlertSeverity.CRITICAL,
                category = AlertCategory.EXFILTRATION_DLP,
                title = "Cảnh báo rò rỉ dữ liệu ra ngoài (DLP)",
                detail = dlp.reason,
                sourceIp = ip.srcIp,
                targetIp = dlp.ip,
                expectedEpoch = epoch
            )
        }

        // Bounded UDP NAT table to prevent FD exhaustion under traffic floods
        if (udpSessions.size >= MAX_SESSIONS) {
            udpSessions.entries.minByOrNull { it.value.lastActiveMs }?.let { oldest ->
                if (udpSessions.remove(oldest.key, oldest.value)) {
                    runCatching { oldest.value.socket.close() }
                }
            }
        }
        val key = FlowKey(ip.srcIp, udp.srcPort, ip.dstIp, udp.dstPort)
        var session = udpSessions[key]
        if (session == null) {
            val sock = try {
                DatagramSocket()
            } catch (_: Exception) {
                return
            }
            if (!protect(sock)) {
                runCatching { sock.close() }
                return
            }
            sock.soTimeout = 15_000
            val created = UdpSession(key, ip.srcIpBytes, ip.dstIpBytes, sock)
            val prev = udpSessions.putIfAbsent(key, created)
            if (prev != null) {
                runCatching { sock.close() }
                session = prev
            } else {
                if (!submitIoTask { udpReceiveLoop(created) }) {
                    udpSessions.remove(key, created)
                    runCatching { sock.close() }
                    return
                }
                session = created
            }
        }
        session.lastActiveMs = System.currentTimeMillis()
        try {
            val dstAddr = InetAddress.getByName(actualDstIp)
            val payload = raw.copyOfRange(udp.payloadOffset, udp.payloadOffset + udp.payloadLength)
            session.socket.send(DatagramPacket(payload, payload.size, dstAddr, udp.dstPort))
        } catch (_: Exception) {
            if (udpSessions.remove(key, session)) {
                runCatching { session.socket.close() }
            }
        }
    }

    private fun udpReceiveLoop(session: UdpSession) {
        val buf = ByteArray(16384)
        val repo = SentinelApplication.instance.repository
        while (running.get() && !session.socket.isClosed) {
            try {
                val dp = DatagramPacket(buf, buf.size)
                session.socket.receive(dp)
                session.lastActiveMs = System.currentTimeMillis()
                val respLen = dp.length
                val respBytes = buf.copyOf(respLen)

                if (session.key.dstPort == 53) {
                    val dns = DpiInspector.parseDnsPacket(respBytes)
                    if (dns != null && dns.answerIps.isNotEmpty()) {
                        repo.recordPacket(
                            PacketRecord(
                                id = repo.nextPacketId(),
                                protocol = PacketProtocol.DNS,
                                direction = TrafficDirection.INBOUND,
                                srcIp = session.key.dstIp,
                                srcPort = 53,
                                dstIp = session.key.srcIp,
                                dstPort = session.key.srcPort,
                                sizeBytes = respLen + 28,
                                hostOrSni = dns.qName,
                                l7Summary = "DNS Reply ${dns.qName} -> ${dns.answerIps.joinToString()}",
                                sourceEngine = "VPN-DPI"
                            ),
                            expectedEpoch = activeProfileEpoch
                        )
                    }
                }

                val ipPkt = PacketCodec.buildIpv4UdpPacket(
                    srcIp = session.dstIpBytes,
                    srcPort = session.key.dstPort,
                    dstIp = session.srcIpBytes,
                    dstPort = session.key.srcPort,
                    payload = respBytes,
                    payloadLen = respLen,
                    id = ipIdCounter.getAndIncrement()
                )
                secBytesIn.addAndGet(ipPkt.size.toLong())
                secPackets.incrementAndGet()
                writeToTun(ipPkt)
            } catch (_: Exception) {
                break
            }
        }
        udpSessions.remove(session.key, session)
        runCatching { session.socket.close() }
    }

    private fun handleOutboundTcp(raw: ByteArray, ip: PacketCodec.Ipv4Packet) {
        val tcp = PacketCodec.parseTcp(raw, ip) ?: return
        val repo = SentinelApplication.instance.repository
        val epoch = syncEpochWithRepository(repo)
        val key = FlowKey(ip.srcIp, tcp.srcPort, ip.dstIp, tcp.dstPort)

        if (tcp.isRst) {
            closeTcpSession(key, sendRst = false)
            return
        }

        if (tcp.isSyn && !tcp.isAck) {
            // Check port-scan anomaly
            if (firewallEngine.checkPortScanBurst(ip.srcIp, tcp.dstPort)) {
                repo.addAlert(
                    severity = AlertSeverity.HIGH,
                    category = AlertCategory.ATTACK_INTRUSION,
                    title = "Phát hiện quét cổng TCP hàng loạt (Port Scan)",
                    detail = "Nguồn ${ip.srcIp} mở kết nối tới >= 15 cổng khác nhau trong 5 giây (đích gần nhất ${ip.dstIp}:${tcp.dstPort})",
                    sourceIp = ip.srcIp,
                    targetIp = ip.dstIp,
                    expectedEpoch = epoch
                )
            }

            // Evaluate IP / Port firewall rules right at SYN
            val ruleMatch = firewallEngine.evaluateRules(repo.rules.value, ip.dstIp, tcp.dstPort, "")
            val preVerdict = DpiInspector.inspect(PacketCodec.PROTO_TCP, ip.srcIp, tcp.srcPort, ip.dstIp, tcp.dstPort, ByteArray(0))
            val direction = if (PacketCodec.isPrivateOrLanIp(ip.dstIp)) TrafficDirection.LAN_INTERNAL else TrafficDirection.OUTBOUND

            if (ruleMatch.blocked) {
                ruleMatch.matchedRule?.let { repo.incrementRuleHit(it.id) }
                repo.recordPacket(
                    PacketRecord(
                        id = repo.nextPacketId(),
                        protocol = preVerdict.protocol,
                        direction = direction,
                        srcIp = ip.srcIp,
                        srcPort = tcp.srcPort,
                        dstIp = ip.dstIp,
                        dstPort = tcp.dstPort,
                        sizeBytes = ip.totalLength,
                        ttl = ip.ttl,
                        tcpFlags = tcp.flagsText(),
                        l7Summary = "BLOCKED TCP SYN -> ${ip.dstIp}:${tcp.dstPort}",
                        action = PacketAction.BLOCKED,
                        risk = RiskLevel.HIGH,
                        threatReason = ruleMatch.reason,
                        sourceEngine = "VPN-DPI",
                        hexPreview = PacketCodec.formatHexDump(raw, 0, ip.totalLength, 64)
                    ),
                    expectedEpoch = epoch
                )
                repo.addAlert(
                    severity = AlertSeverity.WARNING,
                    category = AlertCategory.FIREWALL_BLOCK,
                    title = "Đã chặn kết nối TCP theo tường lửa",
                    detail = "${ruleMatch.reason} (${ip.dstIp}:${tcp.dstPort})",
                    sourceIp = ip.srcIp,
                    targetIp = ip.dstIp,
                    expectedEpoch = epoch
                )
                sendTcpRst(ip.dstIpBytes, tcp.dstPort, ip.srcIpBytes, tcp.srcPort, 0L, (tcp.seqNum + 1) and 0xFFFFFFFFL)
                return
            }

            if (preVerdict.risk == RiskLevel.CRITICAL || preVerdict.risk == RiskLevel.HIGH) {
                repo.addAlert(
                    severity = AlertSeverity.CRITICAL,
                    category = AlertCategory.ATTACK_INTRUSION,
                    title = "Kết nối tới cổng nguy hiểm / nghi C2",
                    detail = "${preVerdict.threatReason} (${ip.srcIp}:${tcp.srcPort} -> ${ip.dstIp}:${tcp.dstPort})",
                    sourceIp = ip.srcIp,
                    targetIp = ip.dstIp,
                    expectedEpoch = epoch
                )
            }

            // Bounded TCP proxy table to prevent thread/FD exhaustion
            if (tcpSessions.size >= MAX_SESSIONS) {
                tcpSessions.entries.minByOrNull { it.value.lastActiveMs }?.let { oldest ->
                    closeTcpSession(oldest.key, sendRst = true)
                }
            }
            // Close stale session if any, create new TCP proxy session
            closeTcpSession(key, sendRst = false)
            val initServerSeq = (System.nanoTime() and 0x7FFFFFFFL)
            val session = TcpSession(
                key = key,
                srcIpBytes = ip.srcIpBytes,
                dstIpBytes = ip.dstIpBytes,
                clientSeq = (tcp.seqNum + 1) and 0xFFFFFFFFL,
                serverSeq = initServerSeq
            )
            tcpSessions[key] = session

            if (!submitIoTask { connectTcpUpstream(session) }) {
                closeTcpSession(key, session, sendRst = true)
            }
            return
        }

        val session = tcpSessions[key] ?: return
        session.lastActiveMs = System.currentTimeMillis()

        if (tcp.payloadLength > 0) {
            val (seqMatches, payloadReadySock) = synchronized(session) {
                if (session.closed || session.socket == null) {
                    return
                }
                if (tcp.seqNum != session.clientSeq) {
                    false to null
                } else {
                    session.clientSeq = (session.clientSeq + tcp.payloadLength) and 0xFFFFFFFFL
                    true to session.socket
                }
            }
            if (!seqMatches) {
                // Handle retransmission or slight out-of-order gracefully by re-acking expectedSeq
                sendTcpAck(session)
                return
            }
            val payload = raw.copyOfRange(tcp.payloadOffset, tcp.payloadOffset + tcp.payloadLength)

            // Deep Packet Inspection on payload (especially first TLS ClientHello / HTTP request)
            val verdict = DpiInspector.inspect(
                ipProto = PacketCodec.PROTO_TCP,
                srcIp = ip.srcIp,
                srcPort = tcp.srcPort,
                dstIp = ip.dstIp,
                dstPort = tcp.dstPort,
                payload = payload
            )
            if (verdict.hostOrSni.isNotBlank()) {
                session.hostOrSni = verdict.hostOrSni
            }

            val hostToCheck = verdict.hostOrSni.ifBlank { session.hostOrSni }
            val ruleMatch = firewallEngine.evaluateRules(repo.rules.value, ip.dstIp, tcp.dstPort, hostToCheck)
            val direction = if (PacketCodec.isPrivateOrLanIp(ip.dstIp)) TrafficDirection.LAN_INTERNAL else TrafficDirection.OUTBOUND

            if (!session.inspectedFirstPayload || verdict.risk.weight >= RiskLevel.MEDIUM.weight || ruleMatch.blocked) {
                session.inspectedFirstPayload = true
                repo.recordPacket(
                    PacketRecord(
                        id = repo.nextPacketId(),
                        protocol = verdict.protocol,
                        direction = direction,
                        srcIp = ip.srcIp,
                        srcPort = tcp.srcPort,
                        dstIp = ip.dstIp,
                        dstPort = tcp.dstPort,
                        sizeBytes = ip.totalLength,
                        ttl = ip.ttl,
                        tcpFlags = tcp.flagsText(),
                        hostOrSni = hostToCheck,
                        l7Summary = verdict.summary,
                        action = when {
                            ruleMatch.blocked -> PacketAction.BLOCKED
                            verdict.risk.weight >= RiskLevel.MEDIUM.weight -> PacketAction.FLAGGED
                            else -> PacketAction.ALLOWED
                        },
                        risk = if (ruleMatch.blocked) RiskLevel.HIGH else verdict.risk,
                        threatReason = if (ruleMatch.blocked) ruleMatch.reason else verdict.threatReason,
                        sourceEngine = "VPN-DPI",
                        hexPreview = PacketCodec.formatHexDump(payload, 0, payload.size, 96)
                    ),
                    expectedEpoch = epoch
                )
            }

            if (verdict.risk == RiskLevel.HIGH || verdict.risk == RiskLevel.CRITICAL) {
                repo.addAlert(
                    severity = AlertSeverity.HIGH,
                    category = AlertCategory.EXFILTRATION_DLP,
                    title = "Cảnh báo DPI gói tin TCP/L7",
                    detail = "${verdict.threatReason} (${hostToCheck.ifBlank { ip.dstIp }}:${tcp.dstPort})",
                    sourceIp = ip.srcIp,
                    targetIp = ip.dstIp,
                    expectedEpoch = epoch
                )
            }

            if (ruleMatch.blocked) {
                ruleMatch.matchedRule?.let { repo.incrementRuleHit(it.id) }
                repo.addAlert(
                    severity = AlertSeverity.WARNING,
                    category = AlertCategory.FIREWALL_BLOCK,
                    title = "Chặn tên miền / SNI qua DPI Firewall",
                    detail = "${ruleMatch.reason} (SNI/Host: $hostToCheck)",
                    sourceIp = ip.srcIp,
                    targetIp = ip.dstIp,
                    expectedEpoch = epoch
                )
                closeTcpSession(key, sendRst = true)
                return
            }

            // DLP outbound volume monitor
            firewallEngine.recordFlowTraffic(
                dstIp = ip.dstIp,
                hostOrSni = hostToCheck,
                bytesOut = payload.size.toLong(),
                bytesIn = 0L,
                thresholdMb = repo.dlpThresholdMb.value
            )?.let { dlp ->
                repo.addAlert(
                    severity = AlertSeverity.CRITICAL,
                    category = AlertCategory.EXFILTRATION_DLP,
                    title = "Cảnh báo tuồn dữ liệu ra WAN (DLP)",
                    detail = dlp.reason,
                    sourceIp = ip.srcIp,
                    targetIp = dlp.ip,
                    expectedEpoch = epoch
                )
            }

            // Forward payload to upstream socket & ACK client
            val upstreamSock = payloadReadySock
            if (upstreamSock == null || session.closed) {
                closeTcpSession(key, session, sendRst = true)
                return
            }
            try {
                upstreamSock.getOutputStream().write(payload)
                sendTcpAck(session)
            } catch (_: Exception) {
                closeTcpSession(key, session, sendRst = true)
                return
            }
        }

        if (tcp.isFin) {
            val finAck = synchronized(session) {
                if (session.closed) return
                session.clientSeq = (session.clientSeq + 1) and 0xFFFFFFFFL
                val pkt = PacketCodec.buildIpv4TcpPacket(
                    srcIp = session.dstIpBytes,
                    srcPort = session.key.dstPort,
                    dstIp = session.srcIpBytes,
                    dstPort = session.key.srcPort,
                    seqNum = session.serverSeq,
                    ackNum = session.clientSeq,
                    flags = PacketCodec.TCP_FIN or PacketCodec.TCP_ACK,
                    id = ipIdCounter.getAndIncrement()
                )
                session.serverSeq = (session.serverSeq + 1) and 0xFFFFFFFFL
                pkt
            }
            writeToTun(finAck)
            closeTcpSession(key, session, sendRst = false)
        }
    }

    private fun connectTcpUpstream(session: TcpSession) {
        val sock = Socket()
        try {
            if (!protect(sock)) {
                throw java.io.IOException("VpnService.protect() thất bại cho TCP socket")
            }
            sock.tcpNoDelay = true
            sock.soTimeout = 30_000
            sock.connect(InetSocketAddress(session.key.dstIp, session.key.dstPort), 7_000)

            val synAck = synchronized(session) {
                if (session.closed || !running.get()) {
                    runCatching { sock.close() }
                    return
                }
                session.socket = sock
                val pkt = PacketCodec.buildIpv4TcpPacket(
                    srcIp = session.dstIpBytes,
                    srcPort = session.key.dstPort,
                    dstIp = session.srcIpBytes,
                    dstPort = session.key.srcPort,
                    seqNum = session.serverSeq,
                    ackNum = session.clientSeq,
                    flags = PacketCodec.TCP_SYN or PacketCodec.TCP_ACK,
                    mssOption = TCP_MSS,
                    id = ipIdCounter.getAndIncrement()
                )
                session.serverSeq = (session.serverSeq + 1) and 0xFFFFFFFFL
                pkt
            }
            writeToTun(synAck)

            // Relay upstream -> TUN client
            val input = sock.getInputStream()
            val buf = ByteArray(TCP_MSS)
            while (running.get() && !session.closed) {
                val read = try {
                    input.read(buf)
                } catch (_: java.net.SocketTimeoutException) {
                    if (System.currentTimeMillis() - session.lastActiveMs > 90_000L) break
                    continue
                } catch (_: Exception) {
                    break
                }
                if (read <= 0) break
                session.lastActiveMs = System.currentTimeMillis()

                val dataPkt = synchronized(session) {
                    if (session.closed) {
                        null
                    } else {
                        val pkt = PacketCodec.buildIpv4TcpPacket(
                            srcIp = session.dstIpBytes,
                            srcPort = session.key.dstPort,
                            dstIp = session.srcIpBytes,
                            dstPort = session.key.srcPort,
                            seqNum = session.serverSeq,
                            ackNum = session.clientSeq,
                            flags = PacketCodec.TCP_PSH or PacketCodec.TCP_ACK,
                            payload = buf,
                            payloadOffset = 0,
                            payloadLen = read,
                            id = ipIdCounter.getAndIncrement()
                        )
                        session.serverSeq = (session.serverSeq + read) and 0xFFFFFFFFL
                        pkt
                    }
                } ?: break
                secBytesIn.addAndGet(dataPkt.size.toLong())
                secPackets.incrementAndGet()
                firewallEngine.recordFlowTraffic(
                    dstIp = session.key.dstIp,
                    hostOrSni = session.hostOrSni,
                    bytesOut = 0L,
                    bytesIn = read.toLong(),
                    thresholdMb = SentinelApplication.instance.repository.dlpThresholdMb.value
                )
                writeToTun(dataPkt)
            }

            val finPkt = synchronized(session) {
                if (!session.closed && running.get()) {
                    val pkt = PacketCodec.buildIpv4TcpPacket(
                        srcIp = session.dstIpBytes,
                        srcPort = session.key.dstPort,
                        dstIp = session.srcIpBytes,
                        dstPort = session.key.srcPort,
                        seqNum = session.serverSeq,
                        ackNum = session.clientSeq,
                        flags = PacketCodec.TCP_FIN or PacketCodec.TCP_ACK,
                        id = ipIdCounter.getAndIncrement()
                    )
                    session.serverSeq = (session.serverSeq + 1) and 0xFFFFFFFFL
                    pkt
                } else null
            }
            if (finPkt != null) writeToTun(finPkt)
        } catch (_: Exception) {
            val rstCoords = synchronized(session) {
                if (!session.closed && running.get()) session.serverSeq to session.clientSeq else null
            }
            if (rstCoords != null) {
                sendTcpRst(
                    session.dstIpBytes,
                    session.key.dstPort,
                    session.srcIpBytes,
                    session.key.srcPort,
                    rstCoords.first,
                    rstCoords.second
                )
            }
        } finally {
            runCatching { sock.close() }
            closeTcpSession(session.key, session, sendRst = false)
        }
    }

    private fun sendTcpAck(session: TcpSession) {
        val ackPkt = synchronized(session) {
            if (session.closed) return
            PacketCodec.buildIpv4TcpPacket(
                srcIp = session.dstIpBytes,
                srcPort = session.key.dstPort,
                dstIp = session.srcIpBytes,
                dstPort = session.key.srcPort,
                seqNum = session.serverSeq,
                ackNum = session.clientSeq,
                flags = PacketCodec.TCP_ACK,
                id = ipIdCounter.getAndIncrement()
            )
        }
        writeToTun(ackPkt)
    }

    private fun sendTcpRst(
        srcIp: ByteArray,
        srcPort: Int,
        dstIp: ByteArray,
        dstPort: Int,
        seq: Long,
        ack: Long
    ) {
        val rstPkt = PacketCodec.buildIpv4TcpPacket(
            srcIp = srcIp,
            srcPort = srcPort,
            dstIp = dstIp,
            dstPort = dstPort,
            seqNum = seq,
            ackNum = ack,
            flags = PacketCodec.TCP_RST or PacketCodec.TCP_ACK,
            id = ipIdCounter.getAndIncrement()
        )
        writeToTun(rstPkt)
    }

    private fun closeTcpSession(key: FlowKey, expectedSession: TcpSession? = null, sendRst: Boolean) {
        val session = if (expectedSession != null) {
            if (tcpSessions.remove(key, expectedSession)) expectedSession else return
        } else {
            tcpSessions.remove(key) ?: return
        }
        val (rstSeq, rstAck, sockToClose) = synchronized(session) {
            val alreadyClosed = session.closed
            session.closed = true
            val s = session.socket
            session.socket = null
            Triple(if (sendRst && !alreadyClosed) session.serverSeq else -1L, session.clientSeq, s)
        }
        if (rstSeq >= 0L) {
            sendTcpRst(
                session.dstIpBytes,
                session.key.dstPort,
                session.srcIpBytes,
                session.key.srcPort,
                rstSeq,
                rstAck
            )
        }
        runCatching { sockToClose?.close() }
    }

    private fun logGenericPacket(
        raw: ByteArray,
        ip: PacketCodec.Ipv4Packet,
        srcPort: Int,
        dstPort: Int,
        proto: PacketProtocol,
        summary: String
    ) {
        val repo = SentinelApplication.instance.repository
        val epoch = syncEpochWithRepository(repo)
        repo.recordPacket(
            PacketRecord(
                id = repo.nextPacketId(),
                protocol = proto,
                direction = if (PacketCodec.isPrivateOrLanIp(ip.dstIp)) TrafficDirection.LAN_INTERNAL else TrafficDirection.OUTBOUND,
                srcIp = ip.srcIp,
                srcPort = srcPort,
                dstIp = ip.dstIp,
                dstPort = dstPort,
                sizeBytes = ip.totalLength,
                ttl = ip.ttl,
                l7Summary = summary,
                sourceEngine = "VPN-DPI",
                hexPreview = PacketCodec.formatHexDump(raw, 0, ip.totalLength, 48)
            ),
            expectedEpoch = epoch
        )
    }

    private fun writeToTun(packet: ByteArray) {
        runCatching { pcapWriter?.writePacket(packet, packet.size) }
        synchronized(tunWriteLock) {
            try {
                tunOut?.write(packet)
            } catch (_: Exception) {
            }
        }
    }

    private fun statsAndHousekeepingLoop() {
        val repo = SentinelApplication.instance.repository
        var ticks = 0
        while (running.get()) {
            try {
                Thread.sleep(1000L)
            } catch (_: InterruptedException) {
                break
            }
            val epoch = syncEpochWithRepository(repo)
            val rx = secBytesIn.getAndSet(0)
            val tx = secBytesOut.getAndSet(0)
            val pps = secPackets.getAndSet(0)
            repo.appendTrafficSample(TrafficSample(System.currentTimeMillis(), rx, tx, pps), expectedEpoch = epoch)
            repo.updateDlpStats(firewallEngine.snapshotDlpStats(), expectedEpoch = epoch)
            if (++ticks % 5 == 0 && epoch == repo.currentProfileEpoch()) {
                repo.recomputeCorrelation()
            }

            val now = System.currentTimeMillis()
            for ((k, s) in udpSessions.entries) {
                if (now - s.lastActiveMs > 30_000L) {
                    if (udpSessions.remove(k, s)) {
                        runCatching { s.socket.close() }
                    }
                }
            }
            for ((k, s) in tcpSessions.entries) {
                if (now - s.lastActiveMs > 120_000L) {
                    closeTcpSession(k, s, sendRst = false)
                }
            }
        }
    }

    private fun stopVpnEngine() {
        running.set(false)
        val repo = SentinelApplication.instance.repository
        repo.setVpnRunning(false)
        synchronized(this) {
            val activeWriter = pcapWriter
            pcapWriter = null
            runCatching { activeWriter?.close() }
            repo.setPcapRecording(false)
        }
        val udpSnapshot = udpSessions.entries.toList()
        for ((k, s) in udpSnapshot) {
            if (udpSessions.remove(k, s)) {
                runCatching { s.socket.close() }
            }
        }
        tcpSessions.entries.toList().forEach { (k, s) -> closeTcpSession(k, s, sendRst = false) }
        runCatching { tunOut?.close() }
        runCatching { tunInterface?.close() }
        tunOut = null
        tunInterface = null
        ioPool?.shutdownNow()
        ioPool = null
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    private fun buildNotification(mode: VpnInspectionMode): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, SentinelApplication.CHANNEL_SHIELD)
            .setContentTitle("NetSentinel OS • ${mode.labelVi}")
            .setContentText("Đang giám sát gói tin LAN/WAN, lọc tường lửa & chống rò rỉ DLP")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .setContentIntent(openIntent)
            .build()
    }

    override fun onRevoke() {
        stopVpnEngine()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpnEngine()
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "com.lanwan.sentinel.VPN_START"
        const val ACTION_STOP = "com.lanwan.sentinel.VPN_STOP"
        const val ACTION_TOGGLE_PCAP = "com.lanwan.sentinel.VPN_TOGGLE_PCAP"
        const val ACTION_RESET_NETWORK_STATE = "com.lanwan.sentinel.VPN_RESET_NETWORK"
        const val ACTION_RESTART_MODE = "com.lanwan.sentinel.VPN_RESTART_MODE"

        private const val NOTIFICATION_ID = 4101
        private const val VPN_LOCAL_IP = "10.215.0.1"
        private const val VIRTUAL_DNS_IP = "10.215.0.2"
        private const val UPSTREAM_DNS_IP = "1.1.1.1"
        private const val TCP_MSS = 1360
        private const val MAX_SESSIONS = 256
    }
}
