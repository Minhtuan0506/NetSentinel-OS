package com.lanwan.sentinel.engine.dpi

import android.app.Notification
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.IpPrefix
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import com.lanwan.sentinel.MainActivity
import com.lanwan.sentinel.SentinelApplication
import com.lanwan.sentinel.engine.lan.LocalNetworkInfoProvider
import com.lanwan.sentinel.model.*
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.text.SimpleDateFormat
import java.util.ArrayDeque
import java.util.Date
import java.util.Locale
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Local unrooted Android VpnService providing real IPv4 UDP NAT + user-space TCP proxy forwarding,
 * Layer-7 Deep Packet Inspection (multi-segment TLS 1.3 SNI, HTTP Host/Auth, DNS Queries & Tunneling),
 * Rule-based Firewall blocking, DLP exfiltration telemetry, and Wireshark-compatible .pcap recording.
 */
class NetSentinelVpnService : VpnService() {

    enum class TcpState {
        CONNECTING,
        ESTABLISHED,
        CLOSE_WAIT,
        FIN_WAIT_1,
        LAST_ACK,
        CLOSED
    }

    data class UnackedSegment(
        val seqStart: Long,
        val seqEnd: Long,
        val packet: ByteArray,
        var sentAtMs: Long,
        var retries: Int = 0
    )

    sealed class RetransmitDecision {
        object None : RetransmitDecision()
        data class Retransmit(val packet: ByteArray) : RetransmitDecision()
        object ResetSession : RetransmitDecision()
    }

    enum class FinResult {
        IGNORED_OUT_OF_ORDER,
        ENTERED_CLOSE_WAIT_SEND_ACK,
        CLOSED_SEND_ACK
    }

    /**
     * Pure-Kotlin TCP proxy state machine, 32-bit wrap-safe receive-window flow controller,
     * half-close coordinator, and bounded retransmission queue.
     * Caller holds synchronization when mutating/reading concurrently.
     */
    class TcpProxyControl(
        initialClientSeq: Long,
        initialServerSeq: Long,
        initialClientWindow: Int = 65535
    ) {
        var state: TcpState = TcpState.CONNECTING
        var clientSeq: Long = initialClientSeq and 0xFFFFFFFFL
        val initialServerSeq: Long = initialServerSeq and 0xFFFFFFFFL
        var serverSeq: Long = initialServerSeq and 0xFFFFFFFFL
        var clientAckNum: Long = initialServerSeq and 0xFFFFFFFFL
        var clientWindowSize: Int = initialClientWindow.coerceIn(0, 65535)
        var clientFinReceived: Boolean = false
        private val unackedQueue = ArrayDeque<UnackedSegment>()

        fun isDuplicateConnectingSyn(synSeqNum: Long): Boolean {
            if (state != TcpState.CONNECTING) return false
            val expectedNext = (synSeqNum + 1L) and 0xFFFFFFFFL
            return expectedNext == clientSeq
        }

        fun isRetransmittedInitialSynAfterSynAck(synSeqNum: Long): Boolean {
            if (state != TcpState.ESTABLISHED) return false
            val expectedNext = (synSeqNum + 1L) and 0xFFFFFFFFL
            return expectedNext == clientSeq &&
                serverSeq == ((initialServerSeq + 1L) and 0xFFFFFFFFL) &&
                clientAckNum == initialServerSeq
        }

        fun onSynAckSent(synAckPacket: ByteArray, nowMs: Long) {
            val start = serverSeq
            serverSeq = (serverSeq + 1L) and 0xFFFFFFFFL
            state = TcpState.ESTABLISHED
            enqueueUnacked(UnackedSegment(start, serverSeq, synAckPacket, nowMs))
        }

        /**
         * Updates client receive window and ACK progress.
         * Returns true if LAST_ACK finished and the session transitioned to CLOSED.
         */
        fun onClientAck(ackNum: Long, windowSize: Int): Boolean {
            clientWindowSize = windowSize.coerceIn(0, 65535)
            val normAck = ackNum and 0xFFFFFFFFL
            if (isSeqAfter(normAck, clientAckNum) && isSeqAtOrAfter(serverSeq, normAck)) {
                clientAckNum = normAck
                while (unackedQueue.isNotEmpty() && isSeqAtOrAfter(clientAckNum, unackedQueue.peekFirst()!!.seqEnd)) {
                    unackedQueue.removeFirst()
                }
            }
            if (state == TcpState.LAST_ACK && clientAckNum == serverSeq) {
                state = TcpState.CLOSED
                unackedQueue.clear()
                return true
            }
            return false
        }

        fun inFlightBytes(): Long {
            val diff = (serverSeq - clientAckNum) and 0xFFFFFFFFL
            return if (diff > 0x7FFFFFFFL) 0L else diff
        }

        fun shouldThrottleUpstreamRead(mss: Int = TCP_MSS): Boolean {
            val inFlight = inFlightBytes()
            val windowLimit = maxOf(clientWindowSize, mss).toLong()
            return inFlight >= windowLimit
        }

        fun recordServerDataSent(payloadLen: Int, packet: ByteArray, nowMs: Long) {
            if (payloadLen <= 0) return
            val start = serverSeq
            serverSeq = (serverSeq + payloadLen.toLong()) and 0xFFFFFFFFL
            enqueueUnacked(UnackedSegment(start, serverSeq, packet, nowMs))
        }

        fun onClientFin(finSeqNum: Long): FinResult {
            val normFinSeq = finSeqNum and 0xFFFFFFFFL
            if (normFinSeq != clientSeq) {
                return FinResult.IGNORED_OUT_OF_ORDER
            }
            clientSeq = (clientSeq + 1L) and 0xFFFFFFFFL
            clientFinReceived = true
            return if (state == TcpState.FIN_WAIT_1) {
                state = TcpState.CLOSED
                FinResult.CLOSED_SEND_ACK
            } else {
                state = TcpState.CLOSE_WAIT
                FinResult.ENTERED_CLOSE_WAIT_SEND_ACK
            }
        }

        fun onUpstreamEof(finAckPacket: ByteArray, nowMs: Long) {
            val start = serverSeq
            serverSeq = (serverSeq + 1L) and 0xFFFFFFFFL
            state = if (clientFinReceived || state == TcpState.CLOSE_WAIT) {
                TcpState.LAST_ACK
            } else {
                TcpState.FIN_WAIT_1
            }
            enqueueUnacked(UnackedSegment(start, serverSeq, finAckPacket, nowMs))
        }

        fun checkRetransmission(
            nowMs: Long,
            rtoMs: Long = TCP_RETRANSMIT_RTO_MS,
            maxRetries: Int = TCP_MAX_RETRANSMITS
        ): RetransmitDecision {
            val oldest = unackedQueue.peekFirst() ?: return RetransmitDecision.None
            if (nowMs - oldest.sentAtMs < rtoMs) return RetransmitDecision.None
            if (oldest.retries >= maxRetries) {
                unackedQueue.clear()
                state = TcpState.CLOSED
                return RetransmitDecision.ResetSession
            }
            oldest.retries++
            oldest.sentAtMs = nowMs
            return RetransmitDecision.Retransmit(oldest.packet)
        }

        fun peekOldestUnackedPacket(): ByteArray? = unackedQueue.peekFirst()?.packet

        fun unackedCount(): Int = unackedQueue.size

        private fun enqueueUnacked(seg: UnackedSegment) {
            while (unackedQueue.size >= MAX_UNACKED_SEGMENTS) {
                unackedQueue.removeFirst()
            }
            unackedQueue.addLast(seg)
        }
    }

    /**
     * Bounded initial outbound TCP payload reassembly buffer (up to 8 KB inspection threshold)
     * for multi-segment TLS 1.3 PQ ClientHellos and split HTTP requests.
     * Preserves the full final chunk crossing [maxBytes] so zero outbound TCP bytes are ever dropped.
     */
    class InitialDpiBuffer(private val maxBytes: Int = DpiInspector.MAX_TCP_DPI_BUFFER_BYTES) {
        private val out = ByteArrayOutputStream(minOf(maxBytes, 2048))

        fun append(chunk: ByteArray): ByteArray? {
            if (chunk.isEmpty()) return null
            out.write(chunk)
            val current = out.toByteArray()
            val inspectLen = minOf(current.size, maxBytes)
            return if (current.size >= maxBytes || DpiInspector.isTcpInitialPayloadComplete(current, inspectLen)) {
                out.reset()
                current
            } else {
                null
            }
        }

        fun flushRemaining(): ByteArray {
            if (out.size() == 0) return ByteArray(0)
            val data = out.toByteArray()
            out.reset()
            return data
        }

        fun size(): Int = out.size()
    }

    /**
     * Bounded async outbound queue with race-free graceful half-close draining.
     * Guarantees every queued upload chunk is written before [onShutdownOutput] runs even when client FIN
     * arrives while the queue is 100% full.
     */
    class OutboundHalfCloseQueue(val capacity: Int = OUTBOUND_QUEUE_CAPACITY) {
        private val queue = ArrayBlockingQueue<ByteArray>(capacity)

        @Volatile
        var pendingShutdownOutput: Boolean = false
            private set

        @Volatile
        private var aborted: Boolean = false

        val size: Int get() = queue.size

        fun enqueueData(payload: ByteArray): Boolean {
            if (aborted || pendingShutdownOutput || payload.isEmpty()) return false
            return queue.offer(payload)
        }

        fun requestGracefulHalfClose() {
            pendingShutdownOutput = true
            queue.offer(FIN_SENTINEL)
        }

        fun signalAbortClose() {
            aborted = true
            queue.clear()
            queue.offer(CLOSE_SENTINEL)
        }

        fun drainStep(
            timeoutMs: Long,
            onWrite: (ByteArray) -> Unit,
            onShutdownOutput: () -> Unit
        ): Boolean {
            if (aborted) return false
            val chunk = try {
                queue.poll(timeoutMs, TimeUnit.MILLISECONDS)
            } catch (_: InterruptedException) {
                return false
            }
            if (aborted) return false
            if (chunk == null) {
                if (pendingShutdownOutput && queue.isEmpty()) {
                    onShutdownOutput()
                    return false
                }
                return true
            }
            if (chunk === CLOSE_SENTINEL) return false
            if (chunk === FIN_SENTINEL) {
                onShutdownOutput()
                return false
            }
            onWrite(chunk)
            if (pendingShutdownOutput && queue.isEmpty()) {
                onShutdownOutput()
                return false
            }
            return true
        }
    }

    enum class SubsequentPayloadOutcome {
        BLOCKED_BEFORE_ENQUEUE,
        BACKPRESSURE_ZERO_WINDOW,
        SESSION_CLOSED_OR_SEQ_MISMATCH,
        ENQUEUED_AND_ADVANCED
    }

    data class SubsequentPayloadEvaluation(
        val outcome: SubsequentPayloadOutcome,
        val verdict: DpiInspector.DpiVerdict,
        val hostToCheck: String,
        val ruleMatch: FirewallDlpEngine.RuleMatch
    )

    private class EngineGeneration(
        val active: AtomicBoolean = AtomicBoolean(true),
        val pool: ExecutorService
    )

    private val lifecycleExecutor: ExecutorService = Executors.newSingleThreadExecutor { r ->
        Thread(r, "NetSentinel-VpnLifecycle").apply { isDaemon = true }
    }
    private val lifecycleLock = Any()

    @Volatile
    private var destroyed: Boolean = false

    private fun runOnLifecycle(task: () -> Unit) {
        if (destroyed || lifecycleExecutor.isShutdown) return
        runCatching { lifecycleExecutor.execute(task) }
    }

    @Volatile
    private var tunInterface: ParcelFileDescriptor? = null

    @Volatile
    private var tunOut: FileOutputStream? = null

    private val tunWriteLock = Any()
    private val running = AtomicBoolean(false)

    @Volatile
    private var currentGeneration: EngineGeneration? = null

    private val ipIdCounter = AtomicInteger(1)

    private val udpSessions = ConcurrentHashMap<FlowKey, UdpSession>()
    private val tcpSessions = ConcurrentHashMap<FlowKey, TcpSession>()
    private val firewallEngine = FirewallDlpEngine()

    @Volatile
    private var activeProfileEpoch: Long = -1L

    @Volatile
    private var resolvedUpstreamDnsIp: String = UPSTREAM_DNS_IP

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
        val actualDstIp: String,
        val expectedAddress: InetAddress,
        val socket: DatagramSocket,
        val profileEpoch: Long,
        @Volatile var hostOrSni: String = "",
        @Volatile var lastActiveMs: Long = System.currentTimeMillis()
    )

    private class TcpSession(
        val key: FlowKey,
        val srcIpBytes: ByteArray,
        val dstIpBytes: ByteArray,
        val actualDstIp: String,
        val profileEpoch: Long,
        val control: TcpProxyControl,
        val stateLock: ReentrantLock = ReentrantLock(),
        val outboundQueue: OutboundHalfCloseQueue = OutboundHalfCloseQueue(OUTBOUND_QUEUE_CAPACITY),
        val dpiBuffer: InitialDpiBuffer = InitialDpiBuffer(),
        @Volatile var hostOrSni: String = "",
        @Volatile var socket: Socket? = null,
        @Volatile var closed: Boolean = false,
        @Volatile var dpiInspected: Boolean = false,
        @Volatile var zeroWindowAdvertised: Boolean = false,
        @Volatile var lastActiveMs: Long = System.currentTimeMillis()
    ) {
        val ackOrCloseCond = stateLock.newCondition()
        val pendingShutdownOutput: Boolean get() = outboundQueue.pendingShutdownOutput
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action
        when (action) {
            ACTION_STOP -> {
                runOnLifecycle {
                    stopVpnEngineInternal()
                    stopSelf()
                }
                return START_NOT_STICKY
            }
            ACTION_TOGGLE_PCAP -> {
                if (!running.get()) {
                    stopSelf()
                    return START_NOT_STICKY
                }
                runOnLifecycle { togglePcapRecordingInternal() }
                return START_NOT_STICKY
            }
            ACTION_RESET_NETWORK_STATE -> {
                if (!running.get()) {
                    stopSelf()
                    return START_NOT_STICKY
                }
                runOnLifecycle { resetLiveNetworkStateInternal() }
                return START_NOT_STICKY
            }
            ACTION_RESTART_MODE -> {
                val mode = runCatching { SentinelApplication.instance.repository.vpnMode.value }
                    .getOrDefault(VpnInspectionMode.FULL_DPI)
                if (!startForegroundSafe(mode)) {
                    running.set(false)
                    runCatching { SentinelApplication.instance.repository.setVpnRunning(false) }
                    stopSelf()
                    return START_NOT_STICKY
                }
                runOnLifecycle {
                    if (running.get()) {
                        stopVpnEngineInternal(removeForeground = false)
                    }
                    startVpnEngineInternal(foregroundAlreadyStarted = true)
                }
                return START_NOT_STICKY
            }
            else -> {
                val mode = runCatching { SentinelApplication.instance.repository.vpnMode.value }
                    .getOrDefault(VpnInspectionMode.FULL_DPI)
                if (!startForegroundSafe(mode)) {
                    running.set(false)
                    runCatching { SentinelApplication.instance.repository.setVpnRunning(false) }
                    stopSelf()
                    return START_NOT_STICKY
                }
                runOnLifecycle { startVpnEngineInternal(foregroundAlreadyStarted = true) }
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

    private fun refreshUpstreamDnsIp() {
        val resolved = runCatching {
            val snap = LocalNetworkInfoProvider.readSnapshot(this)
            selectUpstreamDnsIp(snap.dnsServers)
        }.getOrDefault(UPSTREAM_DNS_IP)
        resolvedUpstreamDnsIp = resolved
    }

    private fun resetLiveNetworkStateInternal() {
        firewallEngine.reset()
        secBytesIn.set(0L)
        secBytesOut.set(0L)
        secPackets.set(0)
        refreshUpstreamDnsIp()
        activeProfileEpoch = runCatching { SentinelApplication.instance.repository.currentProfileEpoch() }.getOrDefault(-1L)
        val gen = currentGeneration
        val udpSnapshot = udpSessions.entries.toList()
        for ((k, s) in udpSnapshot) {
            if (udpSessions.remove(k, s)) {
                runCatching { s.socket.close() }
            }
        }
        val tcpSnapshot = tcpSessions.entries.toList()
        for ((k, s) in tcpSnapshot) {
            closeTcpSession(k, s, sendRst = true, generation = gen)
        }
    }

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
                    refreshUpstreamDnsIp()
                    val gen = currentGeneration
                    val udpSnapshot = udpSessions.entries.toList()
                    for ((k, s) in udpSnapshot) {
                        if (udpSessions.remove(k, s)) {
                            runCatching { s.socket.close() }
                        }
                    }
                    val tcpSnapshot = tcpSessions.entries.toList()
                    for ((k, s) in tcpSnapshot) {
                        closeTcpSession(k, s, sendRst = true, generation = gen)
                    }
                    activeProfileEpoch = rechecked
                }
                return rechecked
            }
        }
        return current
    }

    private fun submitIoTask(generation: EngineGeneration, task: Runnable): Boolean {
        if (!generation.active.get()) return false
        return try {
            generation.pool.execute(task)
            true
        } catch (_: RejectedExecutionException) {
            false
        }
    }

    private fun evictOldestSessionIfFull(generation: EngineGeneration) {
        while (udpSessions.size + tcpSessions.size >= MAX_TOTAL_SESSIONS) {
            val oldestUdp = udpSessions.entries.minByOrNull { it.value.lastActiveMs }
            val oldestTcp = tcpSessions.entries.minByOrNull { it.value.lastActiveMs }
            when {
                oldestUdp != null && (oldestTcp == null || oldestUdp.value.lastActiveMs <= oldestTcp.value.lastActiveMs) -> {
                    if (udpSessions.remove(oldestUdp.key, oldestUdp.value)) {
                        runCatching { oldestUdp.value.socket.close() }
                    } else {
                        break
                    }
                }
                oldestTcp != null -> {
                    closeTcpSession(oldestTcp.key, oldestTcp.value, sendRst = true, generation = generation)
                }
                else -> break
            }
        }
    }

    private fun startVpnEngineInternal(foregroundAlreadyStarted: Boolean = false) {
        synchronized(lifecycleLock) {
        if (destroyed) return
        val repo = SentinelApplication.instance.repository
        val mode = repo.vpnMode.value
        if (!foregroundAlreadyStarted && !startForegroundSafe(mode)) {
            running.set(false)
            repo.setVpnRunning(false)
            stopSelf()
            return
        }
        if (running.getAndSet(true)) return

        try {
            refreshUpstreamDnsIp()
            val builder = Builder()
                .setSession("NetSentinel OS DPI Shield")
                .setMtu(TUN_MTU)
                .setBlocking(true)
                .addAddress(VPN_LOCAL_IP, 24)
                .addDnsServer(VIRTUAL_DNS_IP)
                .addDisallowedApplication(packageName)

            // Never silently blackhole IPv6 traffic on 4G/5G/Wi-Fi in DNS_GUARD or FULL_DPI
            runCatching { builder.allowFamily(OsConstants.AF_INET6) }

            when (mode) {
                VpnInspectionMode.FULL_DPI -> {
                    builder.addRoute("0.0.0.0", 0)
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        // Exclude multicast & broadcast so LAN mDNS/SSDP/ONVIF/Chromecast/DHCP stays unaffected
                        runCatching {
                            builder.excludeRoute(IpPrefix(InetAddress.getByName("224.0.0.0"), 4))
                        }
                        runCatching {
                            builder.excludeRoute(IpPrefix(InetAddress.getByName("255.255.255.255"), 32))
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
            if (established == null) {
                running.set(false)
                repo.setVpnRunning(false)
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return
            }

            val newPool = ThreadPoolExecutor(
                4,
                IO_POOL_MAX_THREADS,
                30L,
                TimeUnit.SECONDS,
                SynchronousQueue()
            )
            val generation = EngineGeneration(AtomicBoolean(true), newPool)
            synchronized(tunWriteLock) {
                tunInterface = established
                tunOut = FileOutputStream(established.fileDescriptor)
                currentGeneration = generation
            }

            firewallEngine.reset()
            activeProfileEpoch = repo.currentProfileEpoch()
            repo.setVpnRunning(true)

            submitIoTask(generation) { tunReadLoop(established, generation) }
            submitIoTask(generation) { statsAndHousekeepingLoop(generation) }
        } catch (e: Exception) {
            repo.addAlert(
                severity = AlertSeverity.WARNING,
                category = AlertCategory.FIREWALL_BLOCK,
                title = "Không thể khởi động DPI VPN Shield",
                detail = e.message ?: "Lỗi thiết lập giao diện TUN"
            )
            stopVpnEngineInternal()
            stopSelf()
        }
        }
    }

    private fun togglePcapRecordingInternal() {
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

    private fun tunReadLoop(tunPfd: ParcelFileDescriptor, generation: EngineGeneration) {
        val fd = tunPfd.fileDescriptor ?: return
        val buffer = ByteArray(32768)

        FileInputStream(fd).use { tunIn ->
            while (generation.active.get()) {
                val len = try {
                    tunIn.read(buffer)
                } catch (_: Exception) {
                    break
                }
                if (len < 0) break
                if (len == 0) continue

                try {
                    val rawCopy = buffer.copyOf(len)
                    runCatching { pcapWriter?.writePacket(rawCopy, len) }
                    secPackets.incrementAndGet()
                    secBytesOut.addAndGet(len.toLong())

                    val ip = PacketCodec.parseIpv4(rawCopy, len) ?: continue
                    when (ip.protocol) {
                        PacketCodec.PROTO_UDP -> handleOutboundUdp(rawCopy, ip, generation)
                        PacketCodec.PROTO_TCP -> handleOutboundTcp(rawCopy, ip, generation)
                        PacketCodec.PROTO_ICMP -> logGenericPacket(rawCopy, ip, 0, 0, PacketProtocol.ICMP, "ICMP Echo/Control")
                    }
                } catch (_: Throwable) {
                    // Never allow a malformed packet or unexpected runtime error to terminate tunReadLoop
                }
            }
        }
    }

    private fun handleOutboundUdp(raw: ByteArray, ip: PacketCodec.Ipv4Packet, generation: EngineGeneration) {
        // Skip forwarding multicast (224.0.0.0/4) and broadcast (255.255.255.255)
        if (isMulticastOrBroadcastIpv4(ip.dstIpBytes)) return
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

        val actualDstIp = resolveTargetIp(ip.dstIp, udp.dstPort, resolvedUpstreamDnsIp)
        val ruleMatch = firewallEngine.evaluateRules(repo.rules.value, actualDstIp, udp.dstPort, verdict.hostOrSni)

        if (verdict.risk == RiskLevel.HIGH || verdict.risk == RiskLevel.CRITICAL) {
            repo.addAlert(
                severity = if (verdict.risk == RiskLevel.CRITICAL) AlertSeverity.CRITICAL else AlertSeverity.HIGH,
                category = when {
                    verdict.protocol == PacketProtocol.DNS -> AlertCategory.DNS_TUNNEL
                    verdict.containsSensitiveData -> AlertCategory.EXFILTRATION_DLP
                    else -> AlertCategory.ATTACK_INTRUSION
                },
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

        val safeHex = if (verdict.containsSensitiveData) {
            DpiInspector.REDACTED_HEX_PREVIEW
        } else {
            PacketCodec.formatHexDump(raw, 0, ip.totalLength, 64)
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
                hexPreview = safeHex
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
                    writeToTun(replyPkt, generation)
                }
            }
            return
        }

        if (epoch == activeProfileEpoch) {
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
        }

        val key = FlowKey(ip.srcIp, udp.srcPort, ip.dstIp, udp.dstPort)
        var session = udpSessions[key]
        if (session == null) {
            evictOldestSessionIfFull(generation)
            val expectedAddr = runCatching { InetAddress.getByName(actualDstIp) }.getOrNull() ?: return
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
            val created = UdpSession(
                key = key,
                srcIpBytes = ip.srcIpBytes,
                dstIpBytes = ip.dstIpBytes,
                actualDstIp = actualDstIp,
                expectedAddress = expectedAddr,
                socket = sock,
                profileEpoch = epoch,
                hostOrSni = verdict.hostOrSni
            )
            val prev = udpSessions.putIfAbsent(key, created)
            if (prev != null) {
                runCatching { sock.close() }
                session = prev
            } else {
                if (!submitIoTask(generation) { udpReceiveLoop(created, generation) }) {
                    udpSessions.remove(key, created)
                    runCatching { sock.close() }
                    return
                }
                session = created
            }
        }
        if (verdict.hostOrSni.isNotBlank()) {
            session.hostOrSni = verdict.hostOrSni
        }
        session.lastActiveMs = System.currentTimeMillis()
        try {
            val payload = raw.copyOfRange(udp.payloadOffset, udp.payloadOffset + udp.payloadLength)
            session.socket.send(DatagramPacket(payload, payload.size, session.expectedAddress, udp.dstPort))
        } catch (_: Exception) {
            if (udpSessions.remove(key, session)) {
                runCatching { session.socket.close() }
            }
        }
    }

    private fun udpReceiveLoop(session: UdpSession, generation: EngineGeneration) {
        val buf = ByteArray(16384)
        val repo = SentinelApplication.instance.repository
        val maxUdpPayload = TUN_MTU - 28
        while (generation.active.get() && !session.socket.isClosed) {
            try {
                val dp = DatagramPacket(buf, buf.size)
                session.socket.receive(dp)
                // Strictly verify source IP & port against expected upstream peer
                if (dp.address != session.expectedAddress || dp.port != session.key.dstPort) {
                    continue
                }
                session.lastActiveMs = System.currentTimeMillis()
                val respLen = dp.length
                if (respLen <= 0 || respLen > maxUdpPayload) {
                    continue
                }
                val respBytes = buf.copyOf(respLen)

                if (session.key.dstPort == 53) {
                    val dns = DpiInspector.parseDnsPacket(respBytes)
                    if (dns != null && dns.answerIps.isNotEmpty()) {
                        repo.recordPacket(
                            PacketRecord(
                                id = repo.nextPacketId(),
                                protocol = PacketProtocol.DNS,
                                direction = TrafficDirection.INBOUND,
                                srcIp = session.actualDstIp,
                                srcPort = 53,
                                dstIp = session.key.srcIp,
                                dstPort = session.key.srcPort,
                                sizeBytes = respLen + 28,
                                hostOrSni = dns.qName,
                                l7Summary = "DNS Reply ${dns.qName} -> ${dns.answerIps.joinToString()}",
                                sourceEngine = "VPN-DPI"
                            ),
                            expectedEpoch = session.profileEpoch
                        )
                    }
                }

                if (session.profileEpoch == activeProfileEpoch) {
                    firewallEngine.recordFlowTraffic(
                        dstIp = session.actualDstIp,
                        hostOrSni = session.hostOrSni,
                        bytesOut = 0L,
                        bytesIn = respLen.toLong(),
                        thresholdMb = repo.dlpThresholdMb.value
                    )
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
                writeToTun(ipPkt, generation)
            } catch (_: SocketTimeoutException) {
                if (System.currentTimeMillis() - session.lastActiveMs > UDP_IDLE_TIMEOUT_MS) {
                    break
                }
            } catch (_: Exception) {
                break
            }
        }
        udpSessions.remove(session.key, session)
        runCatching { session.socket.close() }
    }

    private fun handleOutboundTcp(raw: ByteArray, ip: PacketCodec.Ipv4Packet, generation: EngineGeneration) {
        val tcp = PacketCodec.parseTcp(raw, ip) ?: return
        val repo = SentinelApplication.instance.repository
        val epoch = syncEpochWithRepository(repo)
        val key = FlowKey(ip.srcIp, tcp.srcPort, ip.dstIp, tcp.dstPort)
        val actualDstIp = resolveTargetIp(ip.dstIp, tcp.dstPort, resolvedUpstreamDnsIp)

        if (tcp.isRst) {
            closeTcpSession(key, sendRst = false, generation = generation)
            return
        }

        if (tcp.isSyn && !tcp.isAck) {
            // Check existing session for duplicate SYN during CONNECTING or missed SYN-ACK
            val existing = tcpSessions[key]
            if (existing != null) {
                var handledDup = false
                var resendSynAck: ByteArray? = null
                existing.stateLock.withLock {
                    if (!existing.closed) {
                        when {
                            existing.control.isDuplicateConnectingSyn(tcp.seqNum) -> {
                                existing.lastActiveMs = System.currentTimeMillis()
                                handledDup = true
                            }
                            existing.control.isRetransmittedInitialSynAfterSynAck(tcp.seqNum) -> {
                                existing.lastActiveMs = System.currentTimeMillis()
                                resendSynAck = existing.control.peekOldestUnackedPacket()
                                handledDup = true
                            }
                        }
                    }
                }
                if (resendSynAck != null) {
                    writeToTun(resendSynAck!!, generation)
                }
                if (handledDup) return
            }

            // Per-destination port-scan anomaly detection
            if (firewallEngine.checkPortScanBurst(ip.srcIp, actualDstIp, tcp.dstPort)) {
                repo.addAlert(
                    severity = AlertSeverity.HIGH,
                    category = AlertCategory.ATTACK_INTRUSION,
                    title = "Phát hiện quét cổng TCP hàng loạt (Port Scan)",
                    detail = "Nguồn ${ip.srcIp} mở kết nối tới >= 15 cổng khác nhau trong 5 giây tới $actualDstIp (cổng gần nhất ${tcp.dstPort})",
                    sourceIp = ip.srcIp,
                    targetIp = actualDstIp,
                    expectedEpoch = epoch
                )
            }

            val ruleMatch = firewallEngine.evaluateRules(repo.rules.value, actualDstIp, tcp.dstPort, "")
            val preVerdict = DpiInspector.inspect(PacketCodec.PROTO_TCP, ip.srcIp, tcp.srcPort, actualDstIp, tcp.dstPort, ByteArray(0))
            val direction = if (PacketCodec.isPrivateOrLanIp(actualDstIp)) TrafficDirection.LAN_INTERNAL else TrafficDirection.OUTBOUND

            if (ruleMatch.blocked) {
                ruleMatch.matchedRule?.let { repo.incrementRuleHit(it.id) }
                repo.recordPacket(
                    PacketRecord(
                        id = repo.nextPacketId(),
                        protocol = preVerdict.protocol,
                        direction = direction,
                        srcIp = ip.srcIp,
                        srcPort = tcp.srcPort,
                        dstIp = actualDstIp,
                        dstPort = tcp.dstPort,
                        sizeBytes = ip.totalLength,
                        ttl = ip.ttl,
                        tcpFlags = tcp.flagsText(),
                        l7Summary = "BLOCKED TCP SYN -> $actualDstIp:${tcp.dstPort}",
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
                    detail = "${ruleMatch.reason} ($actualDstIp:${tcp.dstPort})",
                    sourceIp = ip.srcIp,
                    targetIp = actualDstIp,
                    expectedEpoch = epoch
                )
                sendTcpRst(ip.dstIpBytes, tcp.dstPort, ip.srcIpBytes, tcp.srcPort, 0L, (tcp.seqNum + 1) and 0xFFFFFFFFL, generation)
                return
            }

            if (preVerdict.risk == RiskLevel.CRITICAL || preVerdict.risk == RiskLevel.HIGH) {
                repo.addAlert(
                    severity = if (preVerdict.risk == RiskLevel.CRITICAL) AlertSeverity.CRITICAL else AlertSeverity.HIGH,
                    category = AlertCategory.ATTACK_INTRUSION,
                    title = "Kết nối tới cổng nguy hiểm / nghi C2",
                    detail = "${preVerdict.threatReason} (${ip.srcIp}:${tcp.srcPort} -> $actualDstIp:${tcp.dstPort})",
                    sourceIp = ip.srcIp,
                    targetIp = actualDstIp,
                    expectedEpoch = epoch
                )
            }

            closeTcpSession(key, sendRst = false, generation = generation)
            evictOldestSessionIfFull(generation)

            val initServerSeq = (System.nanoTime() and 0x7FFFFFFFL)
            val ctrl = TcpProxyControl(
                initialClientSeq = (tcp.seqNum + 1L) and 0xFFFFFFFFL,
                initialServerSeq = initServerSeq,
                initialClientWindow = tcp.windowSize
            )
            val session = TcpSession(
                key = key,
                srcIpBytes = ip.srcIpBytes,
                dstIpBytes = ip.dstIpBytes,
                actualDstIp = actualDstIp,
                profileEpoch = epoch,
                control = ctrl
            )
            tcpSessions[key] = session

            if (!submitIoTask(generation) { connectTcpUpstream(session, generation) }) {
                closeTcpSession(key, session, sendRst = true, generation = generation)
            }
            return
        }

        val session = tcpSessions[key]
        if (session == null) {
            // RFC 793: reply RST to non-SYN, non-RST TCP packets for unknown sessions instead of blackholing
            val rstPkt = buildUnknownSessionRstPacket(
                srcIpBytes = ip.dstIpBytes,
                srcPort = tcp.dstPort,
                dstIpBytes = ip.srcIpBytes,
                dstPort = tcp.srcPort,
                incomingTcp = tcp,
                ipId = ipIdCounter.getAndIncrement()
            )
            writeToTun(rstPkt, generation)
            return
        }

        session.lastActiveMs = System.currentTimeMillis()

        // Update client receive window & ACK progress on every inbound client segment
        if (tcp.isAck) {
            var completedLastAck = false
            session.stateLock.withLock {
                if (!session.closed) {
                    completedLastAck = session.control.onClientAck(tcp.ackNum, tcp.windowSize)
                    session.ackOrCloseCond.signalAll()
                }
            }
            if (completedLastAck) {
                closeTcpSession(key, session, sendRst = false, generation = generation)
                return
            }
        }

        if (tcp.payloadLength > 0) {
            val payload = raw.copyOfRange(tcp.payloadOffset, tcp.payloadOffset + tcp.payloadLength)
            var seqMatches = false
            var sessionClosed = false
            var alreadyInspected = false

            session.stateLock.withLock {
                if (session.closed || session.control.state == TcpState.CONNECTING || session.control.state == TcpState.CLOSED) {
                    sessionClosed = true
                } else if (tcp.seqNum != session.control.clientSeq) {
                    seqMatches = false
                } else {
                    seqMatches = true
                    alreadyInspected = session.dpiInspected
                    if (!alreadyInspected) {
                        session.control.clientSeq = (session.control.clientSeq + tcp.payloadLength.toLong()) and 0xFFFFFFFFL
                    }
                }
            }
            if (sessionClosed) return
            if (!seqMatches) {
                sendTcpAck(session, generation)
                return
            }

            // Multi-segment initial DPI reassembly (up to 8 KB) for TLS 1.3 PQ SNI / split HTTP headers
            if (!alreadyInspected) {
                val reassembled = session.dpiBuffer.append(payload)
                if (reassembled == null) {
                    // Still waiting for second TCP segment of TLS ClientHello / HTTP headers: ACK segment 1 immediately!
                    sendTcpAck(session, generation)
                } else {
                    session.dpiInspected = true
                    val blocked = inspectAndEnforceTcpPayload(session, ip, tcp, reassembled, epoch, generation)
                    if (blocked) {
                        closeTcpSession(key, session, sendRst = true, generation = generation)
                        return
                    }
                    if (!enqueueOutboundChunks(session, reassembled)) {
                        closeTcpSession(key, session, sendRst = true, generation = generation)
                        return
                    }
                    sendTcpAck(session, generation)
                }
            } else {
                // Subsequent payloads: inspect & enforce firewall rules BEFORE enqueuing or advancing clientSeq!
                val eval = evaluateAndEnqueueSubsequentTcpPayload(
                    firewallEngine = firewallEngine,
                    rules = repo.rules.value,
                    srcIp = ip.srcIp,
                    srcPort = tcp.srcPort,
                    actualDstIp = session.actualDstIp,
                    dstPort = tcp.dstPort,
                    sessionHostOrSni = session.hostOrSni,
                    payload = payload,
                    expectedSeq = tcp.seqNum,
                    stateLock = session.stateLock,
                    isSessionClosed = { session.closed },
                    control = session.control,
                    outboundQueue = session.outboundQueue
                )
                if (eval.verdict.hostOrSni.isNotBlank() && session.hostOrSni.isBlank()) {
                    session.hostOrSni = eval.verdict.hostOrSni
                }
                if (eval.verdict.risk.weight >= RiskLevel.MEDIUM.weight || eval.ruleMatch.blocked) {
                    recordTcpPacketAndAlerts(repo, session, ip, tcp, payload, eval.verdict, eval.hostToCheck, eval.ruleMatch, epoch)
                }
                when (eval.outcome) {
                    SubsequentPayloadOutcome.BLOCKED_BEFORE_ENQUEUE -> {
                        closeTcpSession(key, session, sendRst = true, generation = generation)
                        return
                    }
                    SubsequentPayloadOutcome.BACKPRESSURE_ZERO_WINDOW -> {
                        session.zeroWindowAdvertised = true
                        sendTcpAck(session, generation, overrideWindow = 0)
                        return
                    }
                    SubsequentPayloadOutcome.SESSION_CLOSED_OR_SEQ_MISMATCH -> {
                        if (!session.closed) sendTcpAck(session, generation)
                        return
                    }
                    SubsequentPayloadOutcome.ENQUEUED_AND_ADVANCED -> {
                        recordTcpOutboundDlp(repo, session, ip.srcIp, eval.hostToCheck, payload.size.toLong(), epoch)
                        sendTcpAck(session, generation)
                    }
                }
            }
        }

        if (tcp.isFin) {
            // Flush any partial buffered initial payload before half-close
            if (!session.dpiInspected) {
                val partial = session.dpiBuffer.flushRemaining()
                session.dpiInspected = true
                if (partial.isNotEmpty()) {
                    val blocked = inspectAndEnforceTcpPayload(session, ip, tcp, partial, epoch, generation)
                    if (blocked) {
                        closeTcpSession(key, session, sendRst = true, generation = generation)
                        return
                    }
                    enqueueOutboundChunks(session, partial)
                }
            }

            val finSeq = (tcp.seqNum + tcp.payloadLength.toLong()) and 0xFFFFFFFFL
            var finResult = FinResult.IGNORED_OUT_OF_ORDER
            var ackPkt: ByteArray? = null
            session.stateLock.withLock {
                if (session.closed) return
                finResult = session.control.onClientFin(finSeq)
                if (finResult != FinResult.IGNORED_OUT_OF_ORDER) {
                    ackPkt = buildPureAckLocked(session)
                    session.ackOrCloseCond.signalAll()
                }
            }

            when (finResult) {
                FinResult.IGNORED_OUT_OF_ORDER -> sendTcpAck(session, generation)
                FinResult.ENTERED_CLOSE_WAIT_SEND_ACK -> {
                    ackPkt?.let { writeToTun(it, generation) }
                    // Defer shutdownOutput() until tcpWriteLoop finishes draining every queued chunk (never drop queued data!)
                    session.outboundQueue.requestGracefulHalfClose()
                }
                FinResult.CLOSED_SEND_ACK -> {
                    ackPkt?.let { writeToTun(it, generation) }
                    closeTcpSession(key, session, sendRst = false, generation = generation)
                }
            }
        }
    }

    private fun enqueueOutboundChunks(session: TcpSession, data: ByteArray): Boolean {
        if (data.isEmpty()) return true
        // Deliver full reassembled payload atomically to tcpWriteLoop
        return session.outboundQueue.enqueueData(data)
    }

    private fun inspectAndEnforceTcpPayload(
        session: TcpSession,
        ip: PacketCodec.Ipv4Packet,
        tcp: PacketCodec.TcpSegment,
        payload: ByteArray,
        epoch: Long,
        generation: EngineGeneration
    ): Boolean {
        val repo = SentinelApplication.instance.repository
        val inspectLen = minOf(payload.size, DpiInspector.MAX_TCP_DPI_BUFFER_BYTES)
        val verdict = DpiInspector.inspect(
            ipProto = PacketCodec.PROTO_TCP,
            srcIp = ip.srcIp,
            srcPort = tcp.srcPort,
            dstIp = session.actualDstIp,
            dstPort = tcp.dstPort,
            payload = payload,
            payloadOffset = 0,
            payloadLength = inspectLen
        )
        if (verdict.hostOrSni.isNotBlank()) {
            session.hostOrSni = verdict.hostOrSni
        }
        val hostToCheck = verdict.hostOrSni.ifBlank { session.hostOrSni }
        val ruleMatch = firewallEngine.evaluateRules(repo.rules.value, session.actualDstIp, tcp.dstPort, hostToCheck)

        recordTcpPacketAndAlerts(repo, session, ip, tcp, payload, verdict, hostToCheck, ruleMatch, epoch)
        if (ruleMatch.blocked) {
            return true
        }
        recordTcpOutboundDlp(repo, session, ip.srcIp, hostToCheck, payload.size.toLong(), epoch)
        return false
    }

    private fun recordTcpPacketAndAlerts(
        repo: com.lanwan.sentinel.data.SentinelRepository,
        session: TcpSession,
        ip: PacketCodec.Ipv4Packet,
        tcp: PacketCodec.TcpSegment,
        payload: ByteArray,
        verdict: DpiInspector.DpiVerdict,
        hostToCheck: String,
        ruleMatch: FirewallDlpEngine.RuleMatch,
        epoch: Long
    ) {
        val direction = if (PacketCodec.isPrivateOrLanIp(session.actualDstIp)) TrafficDirection.LAN_INTERNAL else TrafficDirection.OUTBOUND
        val safeHex = if (verdict.containsSensitiveData) {
            DpiInspector.REDACTED_HEX_PREVIEW
        } else {
            verdict.hexPreview.ifBlank { PacketCodec.formatHexDump(payload, 0, payload.size, 96) }
        }

        repo.recordPacket(
            PacketRecord(
                id = repo.nextPacketId(),
                protocol = verdict.protocol,
                direction = direction,
                srcIp = ip.srcIp,
                srcPort = tcp.srcPort,
                dstIp = session.actualDstIp,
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
                hexPreview = safeHex
            ),
            expectedEpoch = epoch
        )

        if (verdict.risk == RiskLevel.HIGH || verdict.risk == RiskLevel.CRITICAL) {
            val alertSeverity = if (verdict.risk == RiskLevel.CRITICAL) AlertSeverity.CRITICAL else AlertSeverity.HIGH
            val alertCategory = when {
                verdict.protocol == PacketProtocol.DNS -> AlertCategory.DNS_TUNNEL
                verdict.containsSensitiveData -> AlertCategory.EXFILTRATION_DLP
                else -> AlertCategory.ATTACK_INTRUSION
            }
            repo.addAlert(
                severity = alertSeverity,
                category = alertCategory,
                title = "Cảnh báo DPI gói tin TCP/L7",
                detail = "${verdict.threatReason} (${hostToCheck.ifBlank { session.actualDstIp }}:${tcp.dstPort})",
                sourceIp = ip.srcIp,
                targetIp = session.actualDstIp,
                expectedEpoch = epoch
            )
        }

        if (ruleMatch.blocked) {
            ruleMatch.matchedRule?.let { repo.incrementRuleHit(it.id) }
            repo.addAlert(
                severity = AlertSeverity.WARNING,
                category = AlertCategory.FIREWALL_BLOCK,
                title = "Chặn tên miền / SNI qua DPI Firewall",
                detail = "${ruleMatch.reason} (SNI/Host: ${hostToCheck.ifBlank { session.actualDstIp }})",
                sourceIp = ip.srcIp,
                targetIp = session.actualDstIp,
                expectedEpoch = epoch
            )
        }
    }

    private fun recordTcpOutboundDlp(
        repo: com.lanwan.sentinel.data.SentinelRepository,
        session: TcpSession,
        srcIp: String,
        hostToCheck: String,
        bytesOut: Long,
        epoch: Long
    ) {
        if (session.profileEpoch != activeProfileEpoch) return
        firewallEngine.recordFlowTraffic(
            dstIp = session.actualDstIp,
            hostOrSni = hostToCheck,
            bytesOut = bytesOut,
            bytesIn = 0L,
            thresholdMb = repo.dlpThresholdMb.value
        )?.let { dlp ->
            repo.addAlert(
                severity = AlertSeverity.CRITICAL,
                category = AlertCategory.EXFILTRATION_DLP,
                title = "Cảnh báo tuồn dữ liệu ra WAN (DLP)",
                detail = dlp.reason,
                sourceIp = srcIp,
                targetIp = dlp.ip,
                expectedEpoch = epoch
            )
        }
    }

    private fun connectTcpUpstream(session: TcpSession, generation: EngineGeneration) {
        var sock: Socket? = null
        try {
            // Allocate native OS FD via PlainSocketImpl (Socket().bind(null)) BEFORE VpnService.protect()
            // to guarantee full-duplex read/write concurrency without Android ojluni SocketAdaptor blockingLock() deadlocks.
            val created = createBoundFullDuplexTcpSocket()
            sock = created
            if (!protect(created)) {
                throw java.io.IOException("VpnService.protect() thất bại cho TCP socket")
            }
            created.tcpNoDelay = true
            created.soTimeout = 30_000

            // Attach session.socket under stateLock BEFORE connect() so closeTcpSession() can immediately
            // interrupt an in-flight connect during eviction or VPN teardown.
            val attached = session.stateLock.withLock {
                if (session.closed || !generation.active.get()) {
                    false
                } else {
                    session.socket = created
                    true
                }
            }
            if (!attached) {
                runCatching { created.close() }
                return
            }

            created.connect(InetSocketAddress(session.actualDstIp, session.key.dstPort), 7_000)

            val stillAlive = session.stateLock.withLock { !session.closed && generation.active.get() }
            if (!stillAlive) {
                runCatching { created.close() }
                return
            }

            // Start dedicated async outbound writer task BEFORE sending SYN-ACK to client
            if (!submitIoTask(generation) { tcpWriteLoop(session, created, generation) }) {
                throw java.io.IOException("Không đủ worker thread cho TCP outbound writer")
            }

            var synAck: ByteArray? = null
            session.stateLock.withLock {
                if (session.closed || !generation.active.get()) {
                    return
                }
                val pkt = PacketCodec.buildIpv4TcpPacket(
                    srcIp = session.dstIpBytes,
                    srcPort = session.key.dstPort,
                    dstIp = session.srcIpBytes,
                    dstPort = session.key.srcPort,
                    seqNum = session.control.serverSeq,
                    ackNum = session.control.clientSeq,
                    flags = PacketCodec.TCP_SYN or PacketCodec.TCP_ACK,
                    windowSize = advertisedWindowForQueue(session.outboundQueue.size),
                    mssOption = TCP_MSS,
                    id = ipIdCounter.getAndIncrement()
                )
                session.control.onSynAckSent(pkt, System.currentTimeMillis())
                synAck = pkt
            }
            synAck?.let { writeToTun(it, generation) }

            // Relay upstream -> TUN client with receive-window throttling & retransmission
            val input = created.getInputStream()
            val buf = ByteArray(TCP_MSS)
            while (generation.active.get() && !session.closed) {
                // Throttle upstream read when unacked in-flight bytes exceed client receive window
                if (!waitForClientWindowOrRetransmit(session, generation)) {
                    closeTcpSession(session.key, session, sendRst = true, generation = generation)
                    return
                }
                if (session.closed || !generation.active.get()) break

                val read = try {
                    input.read(buf)
                } catch (_: SocketTimeoutException) {
                    if (System.currentTimeMillis() - session.lastActiveMs > TCP_IDLE_TIMEOUT_MS) break
                    continue
                } catch (_: Exception) {
                    break
                }
                if (read <= 0) break
                session.lastActiveMs = System.currentTimeMillis()

                val dataPkt = session.stateLock.withLock {
                    if (session.closed) {
                        null
                    } else {
                        val pkt = PacketCodec.buildIpv4TcpPacket(
                            srcIp = session.dstIpBytes,
                            srcPort = session.key.dstPort,
                            dstIp = session.srcIpBytes,
                            dstPort = session.key.srcPort,
                            seqNum = session.control.serverSeq,
                            ackNum = session.control.clientSeq,
                            flags = PacketCodec.TCP_PSH or PacketCodec.TCP_ACK,
                            windowSize = advertisedWindowForQueue(session.outboundQueue.size),
                            payload = buf,
                            payloadOffset = 0,
                            payloadLen = read,
                            id = ipIdCounter.getAndIncrement()
                        )
                        session.control.recordServerDataSent(read, pkt, System.currentTimeMillis())
                        pkt
                    }
                } ?: break

                secBytesIn.addAndGet(dataPkt.size.toLong())
                secPackets.incrementAndGet()
                if (session.profileEpoch == activeProfileEpoch) {
                    firewallEngine.recordFlowTraffic(
                        dstIp = session.actualDstIp,
                        hostOrSni = session.hostOrSni,
                        bytesOut = 0L,
                        bytesIn = read.toLong(),
                        thresholdMb = SentinelApplication.instance.repository.dlpThresholdMb.value
                    )
                }
                writeToTun(dataPkt, generation)
            }

            // Upstream EOF -> send FIN+ACK and transition to FIN_WAIT_1 / LAST_ACK cleanly
            val finPkt = session.stateLock.withLock {
                if (!session.closed && generation.active.get()) {
                    val pkt = PacketCodec.buildIpv4TcpPacket(
                        srcIp = session.dstIpBytes,
                        srcPort = session.key.dstPort,
                        dstIp = session.srcIpBytes,
                        dstPort = session.key.srcPort,
                        seqNum = session.control.serverSeq,
                        ackNum = session.control.clientSeq,
                        flags = PacketCodec.TCP_FIN or PacketCodec.TCP_ACK,
                        windowSize = advertisedWindowForQueue(session.outboundQueue.size),
                        id = ipIdCounter.getAndIncrement()
                    )
                    session.control.onUpstreamEof(pkt, System.currentTimeMillis())
                    pkt
                } else null
            }
            if (finPkt != null) {
                writeToTun(finPkt, generation)
                // Brief grace wait so client ACK/FIN can arrive cleanly (with FIN retransmit if needed)
                val graceDeadline = System.currentTimeMillis() + TCP_FIN_GRACE_MS
                while (generation.active.get() && !session.closed && System.currentTimeMillis() < graceDeadline) {
                    var retransmitPkt: ByteArray? = null
                    var done = false
                    session.stateLock.withLock {
                        if (session.closed || session.control.state == TcpState.CLOSED) {
                            done = true
                        } else {
                            when (val dec = session.control.checkRetransmission(System.currentTimeMillis())) {
                                is RetransmitDecision.Retransmit -> retransmitPkt = dec.packet
                                is RetransmitDecision.ResetSession -> done = true
                                RetransmitDecision.None -> {
                                    runCatching { session.ackOrCloseCond.await(100L, TimeUnit.MILLISECONDS) }
                                }
                            }
                        }
                    }
                    retransmitPkt?.let { writeToTun(it, generation) }
                    if (done) break
                }
            }
        } catch (_: Exception) {
            val rstCoords = session.stateLock.withLock {
                if (!session.closed && generation.active.get()) {
                    session.control.serverSeq to session.control.clientSeq
                } else null
            }
            if (rstCoords != null) {
                sendTcpRst(
                    session.dstIpBytes,
                    session.key.dstPort,
                    session.srcIpBytes,
                    session.key.srcPort,
                    rstCoords.first,
                    rstCoords.second,
                    generation
                )
            }
        } finally {
            runCatching { sock?.close() }
            closeTcpSession(session.key, session, sendRst = false, generation = generation)
        }
    }

    private fun waitForClientWindowOrRetransmit(session: TcpSession, generation: EngineGeneration): Boolean {
        val waitStart = System.currentTimeMillis()
        while (generation.active.get() && !session.closed) {
            var retransmitPkt: ByteArray? = null
            var resetNeeded = false
            var canProceed = false
            session.stateLock.withLock {
                if (session.closed) {
                    canProceed = true
                } else if (!session.control.shouldThrottleUpstreamRead(TCP_MSS)) {
                    canProceed = true
                } else {
                    val now = System.currentTimeMillis()
                    when (val dec = session.control.checkRetransmission(now)) {
                        is RetransmitDecision.Retransmit -> retransmitPkt = dec.packet
                        is RetransmitDecision.ResetSession -> resetNeeded = true
                        RetransmitDecision.None -> {
                            if (now - waitStart > TCP_WINDOW_STALL_TIMEOUT_MS) {
                                resetNeeded = true
                            } else {
                                runCatching { session.ackOrCloseCond.await(50L, TimeUnit.MILLISECONDS) }
                            }
                        }
                    }
                }
            }
            if (retransmitPkt != null) {
                writeToTun(retransmitPkt!!, generation)
            }
            if (resetNeeded) return false
            if (canProceed) return true
        }
        return false
    }

    private fun tcpWriteLoop(session: TcpSession, sock: Socket, generation: EngineGeneration) {
        try {
            val out = sock.getOutputStream()
            while (generation.active.get() && !session.closed) {
                val keepRunning = session.outboundQueue.drainStep(
                    timeoutMs = 500L,
                    onWrite = { chunk ->
                        out.write(chunk)
                        session.lastActiveMs = System.currentTimeMillis()
                        // Reopen advertised receive window once outbound queue drains below backpressure watermark
                        if (session.zeroWindowAdvertised && (OUTBOUND_QUEUE_CAPACITY - session.outboundQueue.size) >= 8) {
                            session.zeroWindowAdvertised = false
                            sendTcpAck(session, generation)
                        }
                    },
                    onShutdownOutput = {
                        runCatching { sock.shutdownOutput() }
                    }
                )
                if (!keepRunning) break
            }
        } catch (_: Exception) {
            closeTcpSession(session.key, session, sendRst = true, generation = generation)
        }
    }

    private fun buildPureAckLocked(session: TcpSession, overrideWindow: Int? = null): ByteArray {
        val win = overrideWindow ?: advertisedWindowForQueue(session.outboundQueue.size)
        return PacketCodec.buildIpv4TcpPacket(
            srcIp = session.dstIpBytes,
            srcPort = session.key.dstPort,
            dstIp = session.srcIpBytes,
            dstPort = session.key.srcPort,
            seqNum = session.control.serverSeq,
            ackNum = session.control.clientSeq,
            flags = PacketCodec.TCP_ACK,
            windowSize = win,
            id = ipIdCounter.getAndIncrement()
        )
    }

    private fun sendTcpAck(session: TcpSession, generation: EngineGeneration, overrideWindow: Int? = null) {
        val ackPkt = session.stateLock.withLock {
            if (session.closed) return
            buildPureAckLocked(session, overrideWindow)
        }
        writeToTun(ackPkt, generation)
    }

    private fun sendTcpRst(
        srcIp: ByteArray,
        srcPort: Int,
        dstIp: ByteArray,
        dstPort: Int,
        seq: Long,
        ack: Long,
        generation: EngineGeneration?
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
        writeToTun(rstPkt, generation)
    }

    private fun closeTcpSession(
        key: FlowKey,
        expectedSession: TcpSession? = null,
        sendRst: Boolean,
        generation: EngineGeneration?
    ) {
        val session = if (expectedSession != null) {
            if (tcpSessions.remove(key, expectedSession)) expectedSession else return
        } else {
            tcpSessions.remove(key) ?: return
        }
        var rstSeq = -1L
        var rstAck = 0L
        var sockToClose: Socket? = null
        session.stateLock.withLock {
            val alreadyClosed = session.closed
            session.closed = true
            session.control.state = TcpState.CLOSED
            sockToClose = session.socket
            session.socket = null
            if (sendRst && !alreadyClosed) {
                rstSeq = session.control.serverSeq
                rstAck = session.control.clientSeq
            }
            session.ackOrCloseCond.signalAll()
        }
        session.outboundQueue.signalAbortClose()
        if (rstSeq >= 0L) {
            sendTcpRst(
                session.dstIpBytes,
                session.key.dstPort,
                session.srcIpBytes,
                session.key.srcPort,
                rstSeq,
                rstAck,
                generation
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

    private fun writeToTun(packet: ByteArray, generation: EngineGeneration?) {
        if (generation != null && !generation.active.get()) return
        runCatching { pcapWriter?.writePacket(packet, packet.size) }
        synchronized(tunWriteLock) {
            if (generation != null && (!generation.active.get() || currentGeneration !== generation)) return
            try {
                tunOut?.write(packet)
            } catch (_: Exception) {
            }
        }
    }

    private fun statsAndHousekeepingLoop(generation: EngineGeneration) {
        val repo = SentinelApplication.instance.repository
        var ticks = 0
        while (generation.active.get()) {
            try {
                Thread.sleep(1000L)
            } catch (_: InterruptedException) {
                break
            }
            if (!generation.active.get()) break
            val epoch = syncEpochWithRepository(repo)
            val rx = secBytesIn.getAndSet(0)
            val tx = secBytesOut.getAndSet(0)
            val pps = secPackets.getAndSet(0)
            repo.appendTrafficSample(TrafficSample(System.currentTimeMillis(), rx, tx, pps), expectedEpoch = epoch)
            repo.updateDlpStats(firewallEngine.snapshotDlpStats(), expectedEpoch = epoch)

            ticks++
            if (ticks % 5 == 0) {
                pcapWriter?.flushSafe()
                if (epoch == repo.currentProfileEpoch()) {
                    repo.recomputeCorrelation()
                }
            }

            val now = System.currentTimeMillis()
            for ((k, s) in udpSessions.entries) {
                if (now - s.lastActiveMs > UDP_IDLE_TIMEOUT_MS) {
                    if (udpSessions.remove(k, s)) {
                        runCatching { s.socket.close() }
                    }
                }
            }
            for ((k, s) in tcpSessions.entries) {
                if (now - s.lastActiveMs > TCP_IDLE_TIMEOUT_MS) {
                    closeTcpSession(k, s, sendRst = false, generation = generation)
                    continue
                }
                var retransmitPkt: ByteArray? = null
                var resetNeeded = false
                s.stateLock.withLock {
                    if (!s.closed && s.control.unackedCount() > 0) {
                        when (val dec = s.control.checkRetransmission(now)) {
                            is RetransmitDecision.Retransmit -> retransmitPkt = dec.packet
                            is RetransmitDecision.ResetSession -> resetNeeded = true
                            RetransmitDecision.None -> Unit
                        }
                    }
                }
                if (retransmitPkt != null) {
                    writeToTun(retransmitPkt!!, generation)
                } else if (resetNeeded) {
                    closeTcpSession(k, s, sendRst = true, generation = generation)
                }
            }
        }
    }

    private fun stopVpnEngineInternal(removeForeground: Boolean = true) {
        synchronized(lifecycleLock) {
        running.set(false)
        val prevGen = currentGeneration
        prevGen?.active?.set(false)

        val repo = runCatching { SentinelApplication.instance.repository }.getOrNull()
        repo?.setVpnRunning(false)
        synchronized(this) {
            val activeWriter = pcapWriter
            pcapWriter = null
            runCatching { activeWriter?.close() }
            repo?.setPcapRecording(false)
        }
        val udpSnapshot = udpSessions.entries.toList()
        for ((k, s) in udpSnapshot) {
            if (udpSessions.remove(k, s)) {
                runCatching { s.socket.close() }
            }
        }
        tcpSessions.entries.toList().forEach { (k, s) -> closeTcpSession(k, s, sendRst = false, generation = prevGen) }

        synchronized(tunWriteLock) {
            if (currentGeneration === prevGen) {
                currentGeneration = null
            }
            runCatching { tunOut?.close() }
            runCatching { tunInterface?.close() }
            tunOut = null
            tunInterface = null
        }

        prevGen?.pool?.shutdownNow()
        if (removeForeground) {
            runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
        }
        }
    }

    private fun buildNotification(mode: VpnInspectionMode): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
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
        runOnLifecycle {
            stopVpnEngineInternal()
            stopSelf()
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        destroyed = true
        lifecycleExecutor.shutdownNow()
        stopVpnEngineInternal()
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
        private const val TUN_MTU = 1500
        const val TCP_MSS = 1360
        const val OUTBOUND_QUEUE_CAPACITY = 32
        private const val MAX_TOTAL_SESSIONS = 64
        private const val IO_POOL_MAX_THREADS = 160
        private const val MAX_UNACKED_SEGMENTS = 64
        private const val TCP_RETRANSMIT_RTO_MS = 500L
        private const val TCP_MAX_RETRANSMITS = 5
        private const val TCP_WINDOW_STALL_TIMEOUT_MS = 15_000L
        private const val TCP_FIN_GRACE_MS = 4_000L
        private const val UDP_IDLE_TIMEOUT_MS = 60_000L
        private const val TCP_IDLE_TIMEOUT_MS = 120_000L

        private val FIN_SENTINEL = ByteArray(0)
        private val CLOSE_SENTINEL = ByteArray(0)

        internal fun isSeqAfter(a: Long, b: Long): Boolean {
            val diff = (a - b) and 0xFFFFFFFFL
            return diff in 1L..0x7FFFFFFFL
        }

        internal fun isSeqAtOrAfter(a: Long, b: Long): Boolean =
            (a and 0xFFFFFFFFL) == (b and 0xFFFFFFFFL) || isSeqAfter(a, b)

        /**
         * RFC 793 §3.4 RST generation for non-SYN, non-RST segments matching no active session.
         */
        fun buildUnknownSessionRstPacket(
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
            return PacketCodec.buildIpv4TcpPacket(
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

        fun advertisedWindowForQueue(queuedCount: Int, capacity: Int = OUTBOUND_QUEUE_CAPACITY): Int {
            val freeSlots = (capacity - queuedCount).coerceAtLeast(0)
            return if (freeSlots <= 4) 0 else minOf(65535, freeSlots * TCP_MSS)
        }

        fun selectUpstreamDnsIp(dnsServers: List<String>): String =
            dnsServers.firstOrNull { raw ->
                val ip = raw.trim()
                PacketCodec.parseIpv4Bytes(ip) != null &&
                    ip != VIRTUAL_DNS_IP &&
                    ip != VPN_LOCAL_IP &&
                    ip != "0.0.0.0" &&
                    !ip.startsWith("127.")
            }?.trim() ?: UPSTREAM_DNS_IP

        fun resolveTargetIp(dstIp: String, dstPort: Int, upstreamDnsIp: String): String =
            if (dstIp == VIRTUAL_DNS_IP && dstPort == 53) upstreamDnsIp else dstIp

        fun isMulticastOrBroadcastIpv4(ipBytes: ByteArray): Boolean {
            if (ipBytes.size < 4) return false
            val b0 = ipBytes[0].toInt() and 0xFF
            if (b0 in 224..239) return true // 224.0.0.0/4 multicast
            return b0 == 255 &&
                (ipBytes[1].toInt() and 0xFF) == 255 &&
                (ipBytes[2].toInt() and 0xFF) == 255 &&
                (ipBytes[3].toInt() and 0xFF) == 255
        }

        /**
         * Creates a plain [Socket] (PlainSocketImpl, NOT SocketChannel/SocketAdaptor) and binds it to an
         * ephemeral port so the native OS file descriptor is allocated BEFORE [VpnService.protect] while
         * preserving full-duplex read/write concurrency without shared `blockingLock()`.
         */
        fun createBoundFullDuplexTcpSocket(): Socket =
            Socket().apply { bind(null) }

        /**
         * Evaluates DPI and firewall rules on subsequent (post-handshake) TCP payloads BEFORE enqueueing
         * to [outboundQueue] or advancing `clientSeq`, preventing blocked mid-session requests (e.g., HTTP
         * keep-alive) from leaking upstream before session RST.
         */
        fun evaluateAndEnqueueSubsequentTcpPayload(
            firewallEngine: FirewallDlpEngine,
            rules: List<FirewallRule>,
            srcIp: String,
            srcPort: Int,
            actualDstIp: String,
            dstPort: Int,
            sessionHostOrSni: String,
            payload: ByteArray,
            expectedSeq: Long,
            stateLock: ReentrantLock,
            isSessionClosed: () -> Boolean,
            control: TcpProxyControl,
            outboundQueue: OutboundHalfCloseQueue
        ): SubsequentPayloadEvaluation {
            val verdict = DpiInspector.inspect(
                ipProto = PacketCodec.PROTO_TCP,
                srcIp = srcIp,
                srcPort = srcPort,
                dstIp = actualDstIp,
                dstPort = dstPort,
                payload = payload
            )
            val hostToCheck = verdict.hostOrSni.ifBlank { sessionHostOrSni }
            val ruleMatch = firewallEngine.evaluateRules(rules, actualDstIp, dstPort, hostToCheck)
            if (ruleMatch.blocked) {
                return SubsequentPayloadEvaluation(
                    outcome = SubsequentPayloadOutcome.BLOCKED_BEFORE_ENQUEUE,
                    verdict = verdict,
                    hostToCheck = hostToCheck,
                    ruleMatch = ruleMatch
                )
            }
            val outcome = stateLock.withLock {
                if (isSessionClosed() || expectedSeq != control.clientSeq) {
                    SubsequentPayloadOutcome.SESSION_CLOSED_OR_SEQ_MISMATCH
                } else if (!outboundQueue.enqueueData(payload)) {
                    SubsequentPayloadOutcome.BACKPRESSURE_ZERO_WINDOW
                } else {
                    control.clientSeq = (control.clientSeq + payload.size.toLong()) and 0xFFFFFFFFL
                    SubsequentPayloadOutcome.ENQUEUED_AND_ADVANCED
                }
            }
            return SubsequentPayloadEvaluation(
                outcome = outcome,
                verdict = verdict,
                hostToCheck = hostToCheck,
                ruleMatch = ruleMatch
            )
        }
    }
}
