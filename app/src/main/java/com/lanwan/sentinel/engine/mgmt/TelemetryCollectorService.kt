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
 * Pure-Kotlin parsers for Enterprise Router/Firewall Syslog (RFC 3164/5424) and NetFlow v5 binary packets.
 */
object TelemetryParsers {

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
        val alertHint: String
    )

    fun parseNetFlowV5(data: ByteArray, length: Int = data.size): List<NetFlowV5Record> {
        if (length < 24 || data.size < length) return emptyList()
        val version = PacketCodec.readU16(data, 0)
        if (version != 5) return emptyList()
        val count = PacketCodec.readU16(data, 2).coerceAtMost(30)
        val records = mutableListOf<NetFlowV5Record>()
        var offset = 24
        for (i in 0 until count) {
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
        val match = Regex("^<(\\d{1,3})>(.*)$", RegexOption.DOT_MATCHES_ALL).find(text)
        if (match != null) {
            pri = match.groupValues[1].toIntOrNull() ?: 14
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
        return SyslogParsed(pri, severity, msg, hint.isNotEmpty(), hint)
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

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopCollector()
            stopSelf()
            return START_NOT_STICKY
        }
        startCollector()
        return START_NOT_STICKY
    }

    private fun startForegroundSafe(): Boolean {
        val fgsType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else 0
        return try {
            ServiceCompat.startForeground(this, NOTIFICATION_ID, buildNotification(), fgsType)
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun startCollector() {
        val repo = SentinelApplication.instance.repository
        if (!startForegroundSafe()) {
            running.set(false)
            repo.setCollectorRunning(false, "Không đủ quyền khởi chạy Foreground Collector")
            stopSelf()
            return
        }
        if (running.getAndSet(true)) return
        syslogFailed.set(false)
        netflowFailed.set(false)
        pool = Executors.newFixedThreadPool(2)
        repo.setCollectorRunning(true, "Đang lắng nghe Syslog UDP:$SYSLOG_PORT • NetFlow v5 UDP:$NETFLOW_PORT")

        pool?.execute { syslogLoop() }
        pool?.execute { netflowLoop() }
    }

    private fun handleBothFailedIfNeeded(reason: String) {
        if (running.get() && syslogFailed.get() && netflowFailed.get()) {
            SentinelApplication.instance.repository.setCollectorRunning(
                false,
                "Lỗi mở cổng UDP ($SYSLOG_PORT/$NETFLOW_PORT): $reason"
            )
            stopCollector()
            stopSelf()
        }
    }

    private fun syslogLoop() {
        val repo = SentinelApplication.instance.repository
        try {
            val sock = DatagramSocket(SYSLOG_PORT)
            if (!running.get()) {
                runCatching { sock.close() }
                return
            }
            syslogSocket = sock
            val buf = ByteArray(4096)
            while (running.get() && !sock.isClosed) {
                val dp = DatagramPacket(buf, buf.size)
                sock.receive(dp)
                val epoch = repo.currentProfileEpoch()
                val senderIp = dp.address.hostAddress.orEmpty()
                val text = String(dp.data, 0, dp.length, Charsets.UTF_8)
                val parsed = TelemetryParsers.parseSyslog(text)
                val count = syslogCount.incrementAndGet()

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
                repo.setCollectorRunning(true, "Syslog:$SYSLOG_PORT ($count) • NetFlow:$NETFLOW_PORT (${netflowCount.get()})")
            }
        } catch (e: Exception) {
            if (running.get()) {
                syslogFailed.set(true)
                handleBothFailedIfNeeded(e.message ?: "Port bận")
            }
        } finally {
            runCatching { syslogSocket?.close() }
            syslogSocket = null
        }
    }

    private fun netflowLoop() {
        val repo = SentinelApplication.instance.repository
        try {
            val sock = DatagramSocket(NETFLOW_PORT)
            if (!running.get()) {
                runCatching { sock.close() }
                return
            }
            netflowSocket = sock
            val buf = ByteArray(8192)
            while (running.get() && !sock.isClosed) {
                val dp = DatagramPacket(buf, buf.size)
                sock.receive(dp)
                val epoch = repo.currentProfileEpoch()
                val records = TelemetryParsers.parseNetFlowV5(dp.data, dp.length)
                for (flow in records) {
                    val count = netflowCount.incrementAndGet()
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
                    if (count % 5L == 0L) {
                        repo.setCollectorRunning(true, "Syslog:$SYSLOG_PORT (${syslogCount.get()}) • NetFlow:$NETFLOW_PORT ($count)")
                    }
                }
            }
        } catch (e: Exception) {
            if (running.get()) {
                netflowFailed.set(true)
                handleBothFailedIfNeeded(e.message ?: "Port bận")
            }
        } finally {
            runCatching { netflowSocket?.close() }
            netflowSocket = null
        }
    }

    private fun stopCollector() {
        running.set(false)
        runCatching { syslogSocket?.close() }
        runCatching { netflowSocket?.close() }
        syslogSocket = null
        netflowSocket = null
        pool?.shutdownNow()
        pool = null
        SentinelApplication.instance.repository.setCollectorRunning(false, "Syslog UDP:$SYSLOG_PORT • NetFlow UDP:$NETFLOW_PORT (Tắt)")
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    private fun buildNotification(): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            1,
            Intent(this, MainActivity::class.java),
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
        const val SYSLOG_PORT = 5140
        const val NETFLOW_PORT = 2055
        private const val NOTIFICATION_ID = 4102
    }
}
