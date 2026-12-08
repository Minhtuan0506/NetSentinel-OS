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
import com.lanwan.sentinel.engine.lan.LocalNetworkInfoProvider
import com.lanwan.sentinel.model.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetAddress
import java.net.Socket
import java.text.SimpleDateFormat
import java.util.ArrayDeque
import java.util.Date
import java.util.Locale
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

data class PcapLiveStats(
    val packetCount: Long = 0L,
    val byteCount: Long = 0L,
    val limitReached: Boolean = false,
    val failed: Boolean = false,
    val activePath: String? = null
)

/**
 * Local unrooted Android VpnService providing dual-stack (IPv4 + IPv6) Java NIO Selector UDP/TCP forwarding,
 * Layer-7 Deep Packet Inspection (multi-segment TLS 1.3 SNI, QUIC Initial SNI, JA4, HTTP Host/Auth, DNS A/AAAA/CNAME),
 * O(L) Shield Pack + Compiled Firewall blocking, behavioral IDS/DLP telemetry, ICMPv4/v6 reachability echo,
 * and Wireshark-compatible .pcap recording with live [pcapStats].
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
        val nioEngine: VpnNioEngine,
        val tunReaderPool: ExecutorService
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

    private val firewallEngine = FirewallDlpEngine()
    private val domainAggregator = DomainTrafficAggregator()
    private val shieldPackManager: ShieldPackManager by lazy {
        ShieldPackManager.fromContext(applicationContext)
    }

    @Volatile
    private var activeProfileEpoch: Long = -1L

    @Volatile
    private var activeProfileId: String = ""

    @Volatile
    private var resolvedUpstreamDnsIp: String = UPSTREAM_DNS_IP

    @Volatile
    private var resolvedUpstreamDnsIpv6: String = ""

    @Volatile
    private var lastCompiledRulesRef: List<FirewallRule>? = null

    @Volatile
    private var lastCompiledPacks: Set<ShieldPackId>? = null

    @Volatile
    private var earliestRuleExpiryMs: Long? = null

    @Volatile
    private var pcapWriter: PcapWriter? = null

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
        val snap = runCatching { LocalNetworkInfoProvider.readSnapshot(this) }.getOrNull()
        val servers = snap?.dnsServers.orEmpty()
        resolvedUpstreamDnsIp = selectUpstreamDnsIp(servers)
        resolvedUpstreamDnsIpv6 = selectUpstreamDnsIpv6(servers)
    }

    private fun ensureCompiledIndexFresh(repo: com.lanwan.sentinel.data.SentinelRepository, force: Boolean = false) {
        val nowMs = System.currentTimeMillis()
        val rules = repo.rules.value
        val packs = repo.activeShieldPacks.value
        val nextExpiry = earliestRuleExpiryMs
        if (!force &&
            rules === lastCompiledRulesRef &&
            packs == lastCompiledPacks &&
            (nextExpiry == null || nowMs < nextExpiry)
        ) {
            return
        }
        synchronized(this) {
            val recheckRules = repo.rules.value
            val recheckPacks = repo.activeShieldPacks.value
            val recheckExpiry = earliestRuleExpiryMs
            if (force ||
                recheckRules !== lastCompiledRulesRef ||
                recheckPacks != lastCompiledPacks ||
                (recheckExpiry != null && nowMs >= recheckExpiry)
            ) {
                var minExpiry: Long? = null
                for (r in recheckRules) {
                    val exp = r.expiresAtEpochMs
                    if (r.enabled && exp != null && exp > nowMs) {
                        if (minExpiry == null || exp < minExpiry) minExpiry = exp
                    }
                }
                shieldPackManager.rebuildIndex(recheckRules, recheckPacks, nowMs)
                lastCompiledRulesRef = recheckRules
                lastCompiledPacks = recheckPacks
                earliestRuleExpiryMs = minExpiry
            }
        }
    }

    private fun resetLiveNetworkStateInternal() {
        val repo = runCatching { SentinelApplication.instance.repository }.getOrNull()
        val prevProfile = activeProfileId
        firewallEngine.reset()
        if (prevProfile.isNotBlank()) {
            domainAggregator.clearProfile(prevProfile)
        }
        refreshUpstreamDnsIp()
        if (repo != null) {
            activeProfileId = repo.activeProfileId.value
            activeProfileEpoch = repo.currentProfileEpoch()
            ensureCompiledIndexFresh(repo, force = true)
        }
        currentGeneration?.nioEngine?.requestResetSessions()
    }

    private fun syncEpochWithRepository(repo: com.lanwan.sentinel.data.SentinelRepository): Long {
        val current = repo.currentProfileEpoch()
        if (activeProfileEpoch != current) {
            synchronized(this) {
                val rechecked = repo.currentProfileEpoch()
                if (activeProfileEpoch != rechecked) {
                    val prevProfile = activeProfileId
                    if (prevProfile.isNotBlank()) {
                        domainAggregator.clearProfile(prevProfile)
                    }
                    firewallEngine.reset()
                    refreshUpstreamDnsIp()
                    activeProfileId = repo.activeProfileId.value
                    activeProfileEpoch = rechecked
                    ensureCompiledIndexFresh(repo, force = true)
                    currentGeneration?.nioEngine?.requestResetSessions()
                }
                return rechecked
            }
        }
        return current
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
                    .setSession("NetSentinel OS Dual-Stack DPI Shield")
                    .setMtu(TUN_MTU)
                    .setBlocking(true)
                    .addAddress(VPN_LOCAL_IP, 32)
                    .addDnsServer(VIRTUAL_DNS_IP)
                    .addAddress(VPN_LOCAL_IPV6, 128)
                    .addDnsServer(VIRTUAL_DNS_IPV6)
                    .addDisallowedApplication(packageName)

                when (mode) {
                    VpnInspectionMode.FULL_DPI -> {
                        builder.addRoute("0.0.0.0", 0)
                        builder.addRoute("::", 0)
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                            // Exclude multicast & broadcast so LAN mDNS/SSDP/ONVIF/Chromecast/DHCP stays unaffected
                            runCatching {
                                builder.excludeRoute(IpPrefix(InetAddress.getByName("224.0.0.0"), 4))
                            }
                            runCatching {
                                builder.excludeRoute(IpPrefix(InetAddress.getByName("255.255.255.255"), 32))
                            }
                            runCatching {
                                builder.excludeRoute(IpPrefix(InetAddress.getByName("ff00::"), 8))
                            }
                        }
                    }
                    VpnInspectionMode.DNS_GUARD -> {
                        builder.addRoute(VIRTUAL_DNS_IP, 32)
                        builder.addRoute("8.8.8.8", 32)
                        builder.addRoute("8.8.4.4", 32)
                        builder.addRoute("1.1.1.1", 32)
                        builder.addRoute("1.0.0.1", 32)
                        builder.addRoute(VIRTUAL_DNS_IPV6, 128)
                        builder.addRoute("2001:4860:4860::8888", 128)
                        builder.addRoute("2001:4860:4860::8844", 128)
                        builder.addRoute("2606:4700:4700::1111", 128)
                        builder.addRoute("2606:4700:4700::1001", 128)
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

                firewallEngine.reset()
                activeProfileEpoch = repo.currentProfileEpoch()
                activeProfileId = repo.activeProfileId.value
                ensureCompiledIndexFresh(repo, force = true)

                val genActive = AtomicBoolean(true)
                lateinit var generation: EngineGeneration
                val nioEngine = VpnNioEngine(
                    protectTcpSocket = { sock -> protect(sock) },
                    protectUdpSocket = { sock -> protect(sock) },
                    writeToTun = { pkt -> writeToTun(pkt, generation) },
                    compiledIndexProvider = { shieldPackManager.currentIndex() },
                    firewallEngine = firewallEngine,
                    domainAggregator = domainAggregator,
                    profileIdProvider = { activeProfileId },
                    epochProvider = { activeProfileEpoch },
                    upstreamDnsV4Provider = { resolvedUpstreamDnsIp },
                    upstreamDnsV6Provider = { resolvedUpstreamDnsIpv6 },
                    dlpThresholdMbProvider = { repo.dlpThresholdMb.value },
                    onPacketRecorded = { pkt, epoch -> repo.recordPacketFast(pkt, epoch) },
                    onRuleHit = { ruleId, epoch -> repo.incrementRuleHitFast(ruleId, epoch) },
                    onAlert = { sev, cat, title, detail, srcIp, targetIp, epoch ->
                        repo.addAlert(sev, cat, title, detail, srcIp, targetIp, expectedEpoch = epoch)
                    },
                    onBeforePacketProcessed = {
                        syncEpochWithRepository(repo)
                        ensureCompiledIndexFresh(repo)
                    },
                    onTrafficSample = { sample, dlp, domains, epoch, runCorrelation ->
                        val syncedEpoch = syncEpochWithRepository(repo)
                        ensureCompiledIndexFresh(repo)
                        pcapWriter?.flushSafe()
                        publishPcapStatsFromWriter()
                        if (shouldCommitStatsForEpoch(snapshotEpoch = epoch, syncedEpoch = syncedEpoch)) {
                            repo.appendTrafficSample(sample, expectedEpoch = epoch)
                            repo.updateDlpStats(dlp, expectedEpoch = epoch)
                            repo.updateDomainStats(domains, expectedEpoch = epoch)
                            if (runCorrelation && epoch == repo.currentProfileEpoch()) {
                                repo.recomputeCorrelation()
                            }
                        }
                    }
                )
                val readerPool = Executors.newSingleThreadExecutor { r ->
                    Thread(r, "NetSentinel-TunReader").apply { isDaemon = true }
                }
                generation = EngineGeneration(genActive, nioEngine, readerPool)
                synchronized(tunWriteLock) {
                    tunInterface = established
                    tunOut = FileOutputStream(established.fileDescriptor)
                    currentGeneration = generation
                }

                repo.setVpnRunning(true)
                nioEngine.start()
                runCatching {
                    readerPool.execute { tunReadLoop(established, generation) }
                }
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
                publishPcapStats(activeWriter, path)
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
                    publishPcapStats(created, created.outputFile.absolutePath)
                    repo.setPcapRecording(true, created.outputFile.absolutePath)
                } else {
                    _pcapStats.value = PcapLiveStats(failed = true)
                    repo.setPcapRecording(false)
                }
            }
        }
    }

    private fun publishPcapStatsFromWriter() {
        val writer = pcapWriter
        if (writer != null) {
            publishPcapStats(writer, writer.outputFile.absolutePath)
        }
    }

    private fun publishPcapStats(writer: PcapWriter, path: String?) {
        _pcapStats.value = PcapLiveStats(
            packetCount = writer.packetCount,
            byteCount = writer.byteCount,
            limitReached = writer.limitReached,
            failed = writer.failed,
            activePath = path
        )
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
                    runCatching { pcapWriter?.writePacket(buffer, len) }
                    generation.nioEngine.enqueueTunPacket(buffer, len)
                } catch (_: Throwable) {
                    // Never allow a malformed packet or unexpected runtime error to terminate tunReadLoop
                }
            }
        }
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
                if (activeWriter != null) {
                    publishPcapStats(activeWriter, activeWriter.outputFile.absolutePath)
                }
                repo?.setPcapRecording(false)
            }

            runCatching { prevGen?.nioEngine?.stop() }

            synchronized(tunWriteLock) {
                if (currentGeneration === prevGen) {
                    currentGeneration = null
                }
                runCatching { tunOut?.close() }
                runCatching { tunInterface?.close() }
                tunOut = null
                tunInterface = null
            }

            prevGen?.tunReaderPool?.shutdownNow()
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
            .setContentText("Đang giám sát dual-stack IPv4/IPv6 NIO, Shield Packs & chống rò rỉ DLP")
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

        private val _pcapStats = MutableStateFlow(PcapLiveStats())
        val pcapStats: StateFlow<PcapLiveStats> = _pcapStats.asStateFlow()

        private const val NOTIFICATION_ID = 4101
        private const val VPN_LOCAL_IP = "10.215.0.1"
        private const val VIRTUAL_DNS_IP = "10.215.0.53"
        private const val LEGACY_VIRTUAL_DNS_IP = "10.215.0.2"
        private const val VPN_LOCAL_IPV6 = "fd00:215::1"
        private const val VIRTUAL_DNS_IPV6 = "fd00:215::53"
        private const val UPSTREAM_DNS_IP = "1.1.1.1"
        private const val TUN_MTU = 1500
        const val TCP_MSS = 1360
        const val OUTBOUND_QUEUE_CAPACITY = 32
        private const val MAX_UNACKED_SEGMENTS = 64
        private const val TCP_RETRANSMIT_RTO_MS = 500L
        private const val TCP_MAX_RETRANSMITS = 5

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
                    ip != LEGACY_VIRTUAL_DNS_IP &&
                    ip != VPN_LOCAL_IP &&
                    ip != "0.0.0.0" &&
                    !ip.startsWith("127.")
            }?.trim() ?: UPSTREAM_DNS_IP

        fun selectUpstreamDnsIpv6(dnsServers: List<String>): String =
            dnsServers.firstNotNullOfOrNull { raw ->
                val clean = raw.trim().substringBefore('%').trim()
                val bytes = PacketCodec.parseIpv6Bytes(clean) ?: return@firstNotNullOfOrNull null
                val normalized = PacketCodec.formatIpv6(bytes, 0)
                val isNetSentinelVirtualPrefix =
                    bytes[0] == 0xFD.toByte() &&
                        bytes[1] == 0x00.toByte() &&
                        bytes[2] == 0x02.toByte() &&
                        bytes[3] == 0x15.toByte()
                val isLoopbackOrUnspecified =
                    (0..14).all { bytes[it] == 0.toByte() } &&
                        (bytes[15] == 0.toByte() || bytes[15] == 1.toByte())
                if (isNetSentinelVirtualPrefix || isLoopbackOrUnspecified || normalized == VIRTUAL_DNS_IPV6 || normalized == VPN_LOCAL_IPV6) {
                    null
                } else {
                    normalized
                }
            }.orEmpty()

        fun resolveTargetIp(dstIp: String, dstPort: Int, upstreamDnsIp: String): String =
            if (dstPort == 53 && (dstIp == VIRTUAL_DNS_IP || dstIp == LEGACY_VIRTUAL_DNS_IP || dstIp.equals(VIRTUAL_DNS_IPV6, ignoreCase = true))) {
                upstreamDnsIp
            } else {
                dstIp
            }

        internal fun shouldCommitStatsForEpoch(snapshotEpoch: Long, syncedEpoch: Long): Boolean =
            snapshotEpoch == syncedEpoch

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
