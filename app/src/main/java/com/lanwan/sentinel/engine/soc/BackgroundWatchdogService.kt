package com.lanwan.sentinel.engine.soc

import android.app.Notification
import android.app.NotificationManager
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
import com.lanwan.sentinel.engine.lan.LocalNetworkInfoProvider
import com.lanwan.sentinel.engine.lan.WifiSpectrumAnalyzer
import com.lanwan.sentinel.engine.vps.VpsSyncClient
import com.lanwan.sentinel.engine.wan.WanMonitorEngine
import com.lanwan.sentinel.model.AlertCategory
import com.lanwan.sentinel.model.AlertSeverity
import kotlinx.coroutines.*
import java.util.concurrent.atomic.AtomicInteger

/**
 * Continuous Background SOC Watchdog Service:
 * - Periodically verifies Gateway MAC (ARP Spoof), Wi-Fi Roaming transitions, Evil Twin APs, and WAN reachability.
 * - Fires high-priority Android system notifications on CRITICAL/HIGH incidents.
 * - Optionally syncs redacted telemetry heartbeats to configured VPS (tuannguyenminh.com).
 */
class BackgroundWatchdogService : Service() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var loopJob: Job? = null
    private val alertNotifId = AtomicInteger(5200)

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopWatchdog()
            stopSelf()
            return START_NOT_STICKY
        }
        startWatchdog()
        return START_STICKY
    }

    private fun startWatchdog() {
        if (loopJob?.isActive == true) return
        val repo = SentinelApplication.instance.repository
        val fgsType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else 0
        ServiceCompat.startForeground(
            this,
            NOTIFICATION_ID,
            buildForegroundNotification("Đang giám sát LAN/WAN & chống xâm nhập 24/7"),
            fgsType
        )
        repo.setWatchdogRunning(true)

        loopJob = scope.launch {
            var tick = 0
            while (isActive) {
                runCatching {
                    val snap = LocalNetworkInfoProvider.readSnapshot(applicationContext)
                    repo.updateLocalNetwork(snap)

                    // Check WAN reachability
                    val wanRtt = WanMonitorEngine.pingOnce("1.1.1.1", timeoutSec = 1)
                    if (wanRtt < 0 && snap.isConnected) {
                        repo.addAlert(
                            severity = AlertSeverity.HIGH,
                            category = AlertCategory.WAN_OUTAGE,
                            title = "Watchdog: Mất kết nối WAN (1.1.1.1 không phản hồi)",
                            detail = "LAN ${snap.localIp} vẫn kết nối nhưng không ra được Internet qua Gateway ${snap.gatewayIp}.",
                            targetIp = "1.1.1.1"
                        )
                        postSystemAlertNotification(
                            "Cảnh báo Mất kết nối WAN!",
                            "Gateway ${snap.gatewayIp} không thể truy cập Internet (1.1.1.1 timeout)."
                        )
                    }

                    // Every 2 ticks (~2 minutes) scan Wi-Fi RF for Evil Twin / Roaming changes
                    if (tick % 2 == 0) {
                        val wifi = WifiSpectrumAnalyzer.scanWifiEnvironment(applicationContext, snap.wifiBssid)
                        repo.updateWifiScan(wifi)
                    }

                    // Recompute cross-layer correlation report
                    val corr = repo.recomputeCorrelation()
                    if (corr.evilTwinCount > 0) {
                        postSystemAlertNotification(
                            "KHẨN CẤP: Phát hiện Evil Twin Wi-Fi!",
                            "Có ${corr.evilTwinCount} AP giả mạo SSID '${snap.wifiSsid}' hạ cấp bảo mật trong vùng phủ sóng."
                        )
                    }

                    // Auto-sync redacted telemetry to VPS if enabled
                    val vpsCfg = repo.vpsConfig.value
                    if (vpsCfg.isConfigured && vpsCfg.autoSyncOnWatchdog && tick % 2 == 0) {
                        val res = VpsSyncClient.pushRedactedTelemetry(
                            config = vpsCfg,
                            siteName = repo.activeSite()?.name.orEmpty(),
                            localNet = snap,
                            wan = repo.wanTelemetry.value,
                            correlation = corr,
                            devices = repo.devices.value,
                            alerts = repo.alerts.value,
                            wifiScan = repo.wifiScan.value
                        )
                        repo.updateVpsConfig(
                            vpsCfg.copy(
                                lastSyncMs = System.currentTimeMillis(),
                                lastSyncStatus = res.message
                            )
                        )
                    }
                    tick++
                }
                delay(60_000L)
            }
        }
    }

    private fun postSystemAlertNotification(title: String, body: String) {
        runCatching {
            val nm = getSystemService(NotificationManager::class.java) ?: return
            val openIntent = PendingIntent.getActivity(
                this,
                2,
                Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            val notif = NotificationCompat.Builder(this, SentinelApplication.CHANNEL_ALERTS)
                .setSmallIcon(android.R.drawable.stat_sys_warning)
                .setContentTitle(title)
                .setContentText(body)
                .setStyle(NotificationCompat.BigTextStyle().bigText(body))
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setAutoCancel(true)
                .setContentIntent(openIntent)
                .build()
            nm.notify(alertNotifId.getAndIncrement(), notif)
        }
    }

    private fun buildForegroundNotification(text: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            3,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, SentinelApplication.CHANNEL_SHIELD)
            .setContentTitle("NetSentinel OS • Watchdog 24/7")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_menu_view)
            .setOngoing(true)
            .setContentIntent(openIntent)
            .build()
    }

    private fun stopWatchdog() {
        loopJob?.cancel()
        loopJob = null
        SentinelApplication.instance.repository.setWatchdogRunning(false)
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    override fun onDestroy() {
        stopWatchdog()
        scope.cancel()
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "com.lanwan.sentinel.WATCHDOG_START"
        const val ACTION_STOP = "com.lanwan.sentinel.WATCHDOG_STOP"
        private const val NOTIFICATION_ID = 4103
    }
}
