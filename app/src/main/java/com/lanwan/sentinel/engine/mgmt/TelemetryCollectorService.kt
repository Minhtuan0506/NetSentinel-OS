package com.lanwan.sentinel.engine.mgmt

import android.app.Notification
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import com.lanwan.sentinel.MainActivity
import com.lanwan.sentinel.SentinelApplication
import com.lanwan.sentinel.engine.dpi.PacketCodec
import com.lanwan.sentinel.model.*
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Pure-Kotlin parsers, LAN source filter, and token-bucket rate limiter
 * for Enterprise Router/Firewall Syslog (RFC 3164/5424) and NetFlow v5 binary packets.
 */
object TelemetryParsers {

    private val SYSLOG_PRI_REGEX = Regex("^<(\\d{1,5})>(.*)$", RegexOption.DOT_MATCHES_ALL)

    data class NetFlowV5Record(
        val srcIp: String,
        val dstIp: String,
        val srcPort: Int,
        val dstPort: Int,
        val protocol: Int,
        val packets: Long,
        val bytes: Long,
        val tcpFlags: Int
    )

    data class SyslogParsed(
        val priority: Int,
        val severity: Int,
        val message: String,
        val isSecurityAlert: Boolean,
        val alertHint: String,
        val isValidPri: Boolean = true
    )

    /**
     * Strict LAN source check for UDP telemetry ingestion:
     * only RFC1918/RFC3927 non-loopback LAN sources (and optional explicit allowlist) are accepted.
     */
    fun isAllowedTelemetrySource(senderIp: String, allowedSources: Set<String> = emptySet()): Boolean {
        val clean = senderIp.trim()
        if (!PacketCodec.isLanNonLoopbackIp(clean)) return false
        if (allowedSources.isNotEmpty() && clean !in allowedSources) return false
        return true
    }

    /**
     * Per-source token-bucket rate limiter (bounded source table to prevent memory exhaustion under spoofed LAN floods).
     */
    class SourceTokenBucketLimiter(
        private val capacity: Double = 30.0,
        private val refillPerSecond: Double = 15.0,
        private val maxTrackedSources: Int = 128
    ) {
        private data class Bucket(var tokens: Double, var lastRefillNs: Long)
        private val buckets = LinkedHashMap<String, Bucket>(64, 0.75f, true)

        @Synchronized
        fun tryAcquire(sourceKey: String, nowNs: Long = System.nanoTime()): Boolean {
            val bucket = buckets[sourceKey]
            if (bucket == null) {
                if (buckets.size >= maxTrackedSources) {
                    val oldestKey = buckets.keys.firstOrNull()
                    if (oldestKey != null) buckets.remove(oldestKey)
                }
                buckets[sourceKey] = Bucket(tokens = (capacity - 1.0).coerceAtLeast(0.0), lastRefillNs = nowNs)
                return true
            }
            val elapsedSec = ((nowNs - bucket.lastRefillNs).coerceAtLeast(0L)) / 1_000_000_000.0
            bucket.tokens = (bucket.tokens + elapsedSec * refillPerSecond).coerceAtMost(capacity)
            bucket.lastRefillNs = nowNs
            return if (bucket.tokens >= 1.0) {
                bucket.tokens -= 1.0
                true
            } else {
                false
            }
        }
    }

    fun parseNetFlowV5(data: ByteArray, length: Int = data.size): List<NetFlowV5Record> {
        if (length < 24 || data.size < length) return emptyList()
        val version = PacketCodec.readU16(data, 0)
        if (version != 5) return emptyList()
        val rawCount = PacketCodec.readU16(data, 2)
        // RFC / NetFlow v5 strictly allows 1..30 flow records per UDP packet
        if (rawCount !in 1..30) return emptyList()
        val records = mutableListOf<NetFlowV5Record>()
        var offset = 24
        for (i in 0 until rawCount) {
            if (offset + 48 > length) break
            val srcIp = PacketCodec.formatIpv4(data.copyOfRange(offset, offset + 4))
            val dstIp = PacketCodec.formatIpv4(data.copyOfRange(offset + 4, offset + 8))
            val dPkts = PacketCodec.readU32(data, offset + 16)
            val dOctets = PacketCodec.readU32(data, offset + 20)
            val srcPort = PacketCodec.readU16(data, offset + 32)
            val dstPort = PacketCodec.readU16(data, offset + 34)
            val tcpFlags = data[offset + 37].toInt() and 0xFF
            val proto = data[offset + 38].toInt() and 0xFF
            records += NetFlowV5Record(srcIp, dstIp, srcPort, dstPort, proto, dPkts, dOctets, tcpFlags)
            offset += 48
        }
        return records
    }

    fun parseSyslog(rawText: String): SyslogParsed {
        val text = rawText.trim()
        var pri = 14 // user.info default
        var msg = text
        val match = SYSLOG_PRI_REGEX.find(text)
        if (match != null) {
            val parsedPri = match.groupValues[1].toIntOrNull()
            // RFC 3164/5424 valid PRI range is 0..191 (facility 0..23 * 8 + severity 0..7)
            if (parsedPri == null || parsedPri !in 0..191) {
                return SyslogParsed(
                    priority = -1,
                    severity = 6,
                    message = match.groupValues[2].trim(),
                    isSecurityAlert = false,
                    alertHint = "",
                    isValidPri = false
                )
            }
            pri = parsedPri
            msg = match.groupValues[2].trim()
        }
        val severity = pri and 0x07 // 0=Emerg..3=Err, 4=Warn, 5..7=Notice/Info/Debug
        val lower = msg.lowercase()
        val hint = when {
            lower.contains("failed password") || lower.contains("login failure") || lower.contains("authentication failure") ->
                "Phát hiện đăng nhập sai / nghi Brute-Force từ Syslog!"
            lower.contains("syn flood") || lower.contains("ddos") || lower.contains("port scan") ->
                "Phát hiện cảnh báo tấn công mạng (DoS / Port Scan)!"
            lower.contains("drop") || lower.contains("deny") || lower.contains("blocked") || lower.contains("intrusion") ->
                "Tường lửa / Router vừa chặn lưu lượng nghi vấn"
            severity <= 3 -> "Lỗi nghiêm trọng hệ thống (Syslog Severity $severity)"
            else -> ""
        }
        return SyslogParsed(pri, severity, msg, hint.isNotEmpty(), hint, isValidPri = true)
    }
}

/**
 * Foreground UDP Collector Service for Company-wide LAN/WAN Visibility:
 * Receives Syslog (UDP 5140) and NetFlow v5 (UDP 2055) directly from MikroTik/Cisco/pfSense/OpenWrt/Fortinet gateways.
 */
class TelemetryCollectorService : Service() {

    private val running = AtomicBoolean(false)
    private val syslogFailed = AtomicBoolean(false)
    private val netflowFailed = AtomicBoolean(false)
    private var pool: ExecutorService? = null
    @Volatile
    private var syslogSocket: DatagramSocket? = null
    @Volatile
    private var netflowSocket: DatagramSocket? = null
    private val syslogCount = AtomicLong(0)
    private val netflowCount = AtomicLong(0)
    private val lastStatsEmitNs = AtomicLong(0L)
    private val rateLimiter = TelemetryParsers.SourceTokenBucketLimiter(capacity = 30.0, refillPerSecond = 15.0)
    @Volatile
    private var allowedSourceIps: Set<String> = emptySet()
    @Volatile
    private var foregroundPromoted: Boolean = false

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            if (!foregroundPromoted) {
                startForegroundSafe()
            }
            stopCollector()
            runCatching { stopSelfResult(startId) }.onFailure { runCatching { stopSelf() } }
            return START_NOT_STICKY
        }
        val extraAllow = runCatching { intent?.getStringArrayListExtra(EXTRA_ALLOWED_SOURCES) }.getOrNull()
        allowedSourceIps = extraAllow?.map { it.trim() }?.filter { it.isNotBlank() }?.toSet().orEmpty()
        startCollector(startId)
        return START_NOT_STICKY
    }

    private fun startForegroundSafe(): Boolean {
        val fgsType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else 0
        return try {
            ServiceCompat.startForeground(this, NOTIFICATION_ID, buildNotification(), fgsType)
            foregroundPromoted = true
            true
        } catch (_: Throwable) {
            foregroundPromoted = false
            false
        }
    }

    private fun startCollector(startId: Int = -1) {
        val repo = runCatching { SentinelApplication.instance.repository }.getOrNull()
        if (!startForegroundSafe() || repo == null) {
            running.set(false)
            repo?.setCollectorRunning(false, "Không đủ quyền khởi chạy Foreground Collector")
            runCatching {
                if (startId > 0) stopSelfResult(startId) else stopSelf()
            }
            return
        }
        if (running.getAndSet(true)) return
        syslogFailed.set(false)
        netflowFailed.set(false)
        lastStatsEmitNs.set(0L)
        pool = Executors.newFixedThreadPool(2)
        repo.setCollectorRunning(true, "Đang lắng nghe Syslog UDP:$SYSLOG_PORT • NetFlow v5 UDP:$NETFLOW_PORT")

        pool?.execute { syslogLoop() }
        pool?.execute { netflowLoop() }
    }

    private fun maybeEmitCollectorStats(repo: com.lanwan.sentinel.data.SentinelRepository) {
        val nowNs = System.nanoTime()
        val prevNs = lastStatsEmitNs.get()
        if (nowNs - prevNs >= STATS_EMIT_INTERVAL_NS && lastStatsEmitNs.compareAndSet(prevNs, nowNs)) {
            repo.setCollectorRunning(
                true,
                "Syslog:$SYSLOG_PORT (${syslogCount.get()}) • NetFlow:$NETFLOW_PORT (${netflowCount.get()})"
            )
        }
    }

    private fun handleBothFailedIfNeeded(reason: String) {
        if (running.get() && syslogFailed.get() && netflowFailed.get()) {
            stopCollector("Lỗi mở cổng UDP ($SYSLOG_PORT/$NETFLOW_PORT): $reason")
            stopSelf()
        }
    }

    private fun syslogLoop() {
        val repo = SentinelApplication.instance.repository
        var localSock: DatagramSocket? = null
        try {
            val sock = DatagramSocket(SYSLOG_PORT)
            localSock = sock
            if (!running.get()) {
                return
            }
            syslogSocket = sock
            val buf = ByteArray(4096)
            while (running.get() && !sock.isClosed) {
                val dp = DatagramPacket(buf, buf.size)
                sock.receive(dp)
                val senderIp = dp.address?.hostAddress.orEmpty()
                if (!TelemetryParsers.isAllowedTelemetrySource(senderIp, allowedSourceIps)) continue
                if (!rateLimiter.tryAcquire("syslog:$senderIp")) continue

                val epoch = repo.currentProfileEpoch()
                val text = String(dp.data, 0, dp.length, Charsets.UTF_8)
                val parsed = TelemetryParsers.parseSyslog(text)
                if (!parsed.isValidPri) continue
                syslogCount.incrementAndGet()

                repo.recordPacket(
                    PacketRecord(
                        id = repo.nextPacketId(),
                        protocol = PacketProtocol.SYSLOG,
                        direction = TrafficDirection.LAN_INTERNAL,
                        srcIp = senderIp,
                        srcPort = dp.port,
                        dstIp = "COLLECTOR",
                        dstPort = SYSLOG_PORT,
                        sizeBytes = dp.length,
                        l7Summary = parsed.message.take(180),
                        action = if (parsed.isSecurityAlert) PacketAction.FLAGGED else PacketAction.ALLOWED,
                        risk = when {
                            parsed.severity <= 2 -> RiskLevel.CRITICAL
                            parsed.isSecurityAlert -> RiskLevel.HIGH
                            else -> RiskLevel.SAFE
                        },
                        threatReason = parsed.alertHint,
                        sourceEngine = "SYSLOG"
                    ),
                    expectedEpoch = epoch
                )

                if (parsed.isSecurityAlert) {
                    repo.addAlert(
                        severity = if (parsed.severity <= 2) AlertSeverity.CRITICAL else AlertSeverity.HIGH,
                        category = AlertCategory.SYSLOG_SECURITY,
                        title = parsed.alertHint,
                        detail = "Nguồn $senderIp: ${parsed.message.take(220)}",
                        sourceIp = senderIp,
                        expectedEpoch = epoch
                    )
                }
                maybeEmitCollectorStats(repo)
            }
        } catch (e: Exception) {
            if (running.get()) {
                syslogFailed.set(true)
                handleBothFailedIfNeeded(e.message ?: "Port bận")
            }
        } finally {
            runCatching { localSock?.close() }
            if (syslogSocket === localSock) {
                syslogSocket = null
            }
        }
    }

    private fun netflowLoop() {
        val repo = SentinelApplication.instance.repository
        var localSock: DatagramSocket? = null
        try {
            val sock = DatagramSocket(NETFLOW_PORT)
            localSock = sock
            if (!running.get()) {
                return
            }
            netflowSocket = sock
            val buf = ByteArray(8192)
            while (running.get() && !sock.isClosed) {
                val dp = DatagramPacket(buf, buf.size)
                sock.receive(dp)
                val senderIp = dp.address?.hostAddress.orEmpty()
                if (!TelemetryParsers.isAllowedTelemetrySource(senderIp, allowedSourceIps)) continue
                if (!rateLimiter.tryAcquire("netflow:$senderIp")) continue

                val epoch = repo.currentProfileEpoch()
                val records = TelemetryParsers.parseNetFlowV5(dp.data, dp.length)
                for (flow in records) {
                    netflowCount.incrementAndGet()
                    val isLan = PacketCodec.isPrivateOrLanIp(flow.dstIp)
                    val highExfil = !isLan && flow.bytes >= 10L * 1024L * 1024L
                    val protoEnum = when (flow.protocol) {
                        6 -> PacketProtocol.TCP
                        17 -> PacketProtocol.UDP
                        1 -> PacketProtocol.ICMP
                        else -> PacketProtocol.NETFLOW
                    }
                    repo.recordPacket(
                        PacketRecord(
                            id = repo.nextPacketId(),
                            protocol = protoEnum,
                            direction = if (isLan) TrafficDirection.LAN_INTERNAL else TrafficDirection.OUTBOUND,
                            srcIp = flow.srcIp,
                            srcPort = flow.srcPort,
                            dstIp = flow.dstIp,
                            dstPort = flow.dstPort,
                            sizeBytes = flow.bytes.coerceAtMost(Int.MAX_VALUE.toLong()).toInt(),
                            l7Summary = "NetFlow v5: ${flow.packets} pkts / ${flow.bytes} bytes",
                            action = if (highExfil) PacketAction.FLAGGED else PacketAction.ALLOWED,
                            risk = if (highExfil) RiskLevel.HIGH else RiskLevel.SAFE,
                            threatReason = if (highExfil) "Lưu lượng LAN->WAN lớn qua NetFlow (${flow.bytes / 1024 / 1024} MB)" else "",
                            sourceEngine = "NETFLOW-v5"
                        ),
                        expectedEpoch = epoch
                    )
                    if (highExfil) {
                        repo.addAlert(
                            severity = AlertSeverity.HIGH,
                            category = AlertCategory.EXFILTRATION_DLP,
                            title = "NetFlow phát hiện đẩy dữ liệu lớn ra WAN",
                            detail = "${flow.srcIp}:${flow.srcPort} -> ${flow.dstIp}:${flow.dstPort} (${flow.bytes / 1024 / 1024} MB)",
                            sourceIp = flow.srcIp,
                            targetIp = flow.dstIp,
                            expectedEpoch = epoch
                        )
                    }
                }
                if (records.isNotEmpty()) {
                    maybeEmitCollectorStats(repo)
                }
            }
        } catch (e: Exception) {
            if (running.get()) {
                netflowFailed.set(true)
                handleBothFailedIfNeeded(e.message ?: "Port bận")
            }
        } finally {
            runCatching { localSock?.close() }
            if (netflowSocket === localSock) {
                netflowSocket = null
            }
        }
    }

    private fun stopCollector(reason: String? = null) {
        running.set(false)
        val sSock = syslogSocket
        val nSock = netflowSocket
        syslogSocket = null
        netflowSocket = null
        runCatching { sSock?.close() }
        runCatching { nSock?.close() }
        pool?.shutdownNow()
        pool = null
        val statusText = reason?.takeIf { it.isNotBlank() }
            ?: "Syslog UDP:$SYSLOG_PORT • NetFlow UDP:$NETFLOW_PORT (Tắt)"
        runCatching { SentinelApplication.instance.repository.setCollectorRunning(false, statusText) }
        if (foregroundPromoted) {
            runCatching { ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE) }
            foregroundPromoted = false
        }
    }

    private fun buildNotification(): Notification {
        val launchIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openIntent = PendingIntent.getActivity(
            this,
            1,
            launchIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, SentinelApplication.CHANNEL_SHIELD)
            .setContentTitle("NetSentinel Telemetry Collector")
            .setContentText("Đang thu thập Syslog (UDP $SYSLOG_PORT) & NetFlow v5 (UDP $NETFLOW_PORT)")
            .setSmallIcon(android.R.drawable.ic_menu_compass)
            .setOngoing(true)
            .setContentIntent(openIntent)
            .build()
    }

    override fun onDestroy() {
        stopCollector()
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "com.lanwan.sentinel.COLLECTOR_START"
        const val ACTION_STOP = "com.lanwan.sentinel.COLLECTOR_STOP"
        const val EXTRA_ALLOWED_SOURCES = "allowed_sources"
        const val SYSLOG_PORT = 5140
        const val NETFLOW_PORT = 2055
        private const val NOTIFICATION_ID = 4102
        private const val STATS_EMIT_INTERVAL_NS = 1_000_000_000L
    }
}
