package com.lanwan.sentinel.engine.soc

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import com.lanwan.sentinel.MainActivity
import com.lanwan.sentinel.SentinelApplication
import com.lanwan.sentinel.engine.ai.AiAutoSentinelEngine
import com.lanwan.sentinel.engine.ai.AiNetworkAnalyzer
import com.lanwan.sentinel.engine.lan.DeepNetworkForensicsEngine
import com.lanwan.sentinel.engine.lan.LocalNetworkInfoProvider
import com.lanwan.sentinel.engine.lan.WifiSpectrumAnalyzer
import com.lanwan.sentinel.engine.vps.VpsSyncClient
import com.lanwan.sentinel.engine.wan.WanMonitorEngine
import com.lanwan.sentinel.model.AiAnalysisMode
import com.lanwan.sentinel.model.AlertCategory
import com.lanwan.sentinel.model.AlertSeverity
import com.lanwan.sentinel.model.PacketAction
import com.lanwan.sentinel.model.PacketProtocol
import com.lanwan.sentinel.model.RiskLevel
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
                    val switched = repo.updateLocalNetwork(snap)
                    val epoch = repo.currentProfileEpoch()

                    // Check WAN reachability
                    val wanRtt = WanMonitorEngine.pingOnce("1.1.1.1", timeoutSec = 1)
                    if (wanRtt < 0 && snap.isConnected && epoch == repo.currentProfileEpoch()) {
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

                    // Immediately refresh Wi-Fi RF on network switch, or every 2 ticks (~2 minutes)
                    if (switched || tick % 2 == 0) {
                        val wifi = WifiSpectrumAnalyzer.scanWifiEnvironment(applicationContext, snap.wifiBssid)
                        repo.updateWifiScan(wifi, expectedEpoch = epoch)
                    }
                    // Silently probe physical router/modem hardware signature on switch or every 5 ticks (~5m)
                    // so silent router swaps (same 192.168.1.1, GPS OFF) switch profiles and alert 24/7!
                    if (snap.isConnected && !snap.transportType.equals("CELLULAR", ignoreCase = true) &&
                        snap.gatewayIp.isNotBlank() && (switched || tick % 5 == 0)
                    ) {
                        val gwSig = DeepNetworkForensicsEngine.probeGatewayHardwareSignature(snap.gatewayIp)
                        if (epoch == repo.currentProfileEpoch()) {
                            repo.reconcileActiveProfileWithHardwareAndWan(
                                gatewaySig = gwSig,
                                wan = repo.wanTelemetry.value,
                                snapshot = snap,
                                expectedEpoch = epoch
                            )
                            if (23 in gwSig.openMgmtPorts) {
                                postSystemAlertNotification(
                                    "Cảnh báo bảo mật Router (${gwSig.friendlyRouterLabel.ifBlank { snap.gatewayIp }})",
                                    "Phát hiện cục phát đang mở cổng Telnet 23 không mã hóa."
                                )
                            }
                        }
                    }
                    if (epoch != repo.currentProfileEpoch()) return@runCatching

                    // Recompute cross-layer correlation report
                    val corr = repo.recomputeCorrelation()
                    if (corr.evilTwinCount > 0) {
                        postSystemAlertNotification(
                            "KHẨN CẤP: Phát hiện Evil Twin Wi-Fi!",
                            "Có ${corr.evilTwinCount} AP giả mạo SSID '${snap.wifiSsid}' hạ cấp bảo mật trong vùng phủ sóng."
                        )
                    }

                    // Autonomous AI Guardian Whole-Network Observer (triggers only on posture changes or CRITICAL incidents)
                    val observerCfg = repo.aiAutoObserver.value
                    val aiCfg = repo.aiConfig.value
                    val latestForensics = repo.lastForensicsReport.value
                    val fp = AiAutoSentinelEngine.computePostureFingerprint(
                        localNet = snap,
                        devices = repo.devices.value,
                        alerts = repo.alerts.value,
                        correlation = corr,
                        dlpStats = repo.dlpStats.value,
                        wan = repo.wanTelemetry.value,
                        forensics = latestForensics
                    )
                    if (AiAutoSentinelEngine.shouldTriggerAutoAnalysis(observerCfg, aiCfg, fp, corr)) {
                        val riskyPkts = repo.packets.value.filter {
                            it.action != PacketAction.ALLOWED ||
                                it.risk.weight >= RiskLevel.MEDIUM.weight ||
                                it.protocol == PacketProtocol.SYSLOG
                        }
                        val redacted = AiNetworkAnalyzer.buildRedactedSnapshot(
                            siteName = repo.activeSite()?.name.orEmpty(),
                            localNet = snap,
                            wan = repo.wanTelemetry.value,
                            wifiScan = repo.wifiScan.value,
                            roamingHistory = repo.roamingHistory.value,
                            correlation = corr,
                            devices = repo.devices.value,
                            alerts = repo.alerts.value,
                            dlpStats = repo.dlpStats.value,
                            recentRiskyPackets = riskyPkts,
                            pingTargets = repo.pingTargets.value,
                            mikrotikRest = null,
                            mikrotikBinary = null,
                            enterpriseConnector = null,
                            savedRouters = repo.routers.value,
                            activeProfileId = repo.activeProfileId.value,
                            activeProfileName = repo.activeProfile()?.name.orEmpty(),
                            forensics = latestForensics
                        )
                        val reason = if (corr.findings.any { it.severity == AlertSeverity.CRITICAL } || corr.evilTwinCount > 0) {
                            "Phát hiện sự cố CRITICAL / Evil Twin trên mạng"
                        } else {
                            "Thay đổi trạng thái an ninh LAN/WAN định kỳ"
                        }
                        val aiRes = AiNetworkAnalyzer.analyzeSnapshot(
                            config = aiCfg,
                            mode = AiAnalysisMode.SOC_DIAGNOSIS,
                            snapshotText = redacted,
                            history = emptyList(),
                            customQuestion = AiAutoSentinelEngine.buildAutonomousObserverPrompt(reason),
                            advanced = repo.aiAdvancedSettings.value
                        )
                        if (aiRes.success) {
                            val fallbackSev = when {
                                corr.findings.any { it.severity == AlertSeverity.CRITICAL } -> AlertSeverity.CRITICAL
                                corr.findings.any { it.severity == AlertSeverity.HIGH } -> AlertSeverity.HIGH
                                corr.findings.isNotEmpty() -> AlertSeverity.WARNING
                                else -> AlertSeverity.INFO
                            }
                            val verdict = AiAutoSentinelEngine.parseExecutiveVerdict(
                                aiText = aiRes.content,
                                modelUsed = aiRes.modelUsed,
                                fallbackSeverity = fallbackSev
                            )
                            if (epoch != repo.currentProfileEpoch()) return@runCatching
                            repo.updateAiExecutiveVerdict(verdict, expectedEpoch = epoch)
                            repo.updateAiAutoObserver(
                                observerCfg.copy(
                                    lastObservedFingerprint = fp,
                                    lastRunEpochMs = System.currentTimeMillis()
                                )
                            )
                            repo.appendAiMessage(
                                role = "assistant",
                                content = "**[AI Guardian Tự động • ${verdict.severity.labelVi}]** ${verdict.headline}\n\n${verdict.summary}\n\n**Ưu tiên #1:** ${verdict.immediateAction}",
                                modeLabel = "AI Auto-Observer • ${aiRes.latencyMs}ms",
                                modelUsed = aiRes.modelUsed,
                                suggestedRules = verdict.suggestedRules,
                                suggestedRouterActions = verdict.suggestedRouterActions,
                                expectedEpoch = epoch
                            )
                            if (observerCfg.notifyOnHighRisk &&
                                (verdict.severity == AlertSeverity.HIGH || verdict.severity == AlertSeverity.CRITICAL)
                            ) {
                                repo.addAlert(
                                    severity = verdict.severity,
                                    category = AlertCategory.VULNERABILITY,
                                    title = "AI Guardian [${verdict.severity.labelVi}]: ${verdict.headline}",
                                    detail = verdict.immediateAction
                                )
                                postSystemAlertNotification(
                                    "AI Guardian [${verdict.severity.labelVi}]: ${verdict.headline}",
                                    verdict.immediateAction
                                )
                            }
                        }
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
        postAlertNotification(this, title, body, alertNotifId.getAndIncrement())
    }

    private fun buildForegroundNotification(text: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            3,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, SentinelApplication.CHANNEL_SHIELD)
            .setContentTitle("NetSentinel OS • Watchdog & AI Guardian")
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
        private val sharedNotifSeq = AtomicInteger(5600)

        fun postAlertNotification(
            context: Context,
            title: String,
            body: String,
            notifId: Int = sharedNotifSeq.getAndIncrement()
        ) {
            runCatching {
                val nm = context.getSystemService(NotificationManager::class.java) ?: return
                val openIntent = PendingIntent.getActivity(
                    context,
                    2,
                    Intent(context, MainActivity::class.java),
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
                )
                val notif = NotificationCompat.Builder(context, SentinelApplication.CHANNEL_ALERTS)
                    .setSmallIcon(android.R.drawable.stat_sys_warning)
                    .setContentTitle(title)
                    .setContentText(body)
                    .setStyle(NotificationCompat.BigTextStyle().bigText(body))
                    .setPriority(NotificationCompat.PRIORITY_HIGH)
                    .setAutoCancel(true)
                    .setContentIntent(openIntent)
                    .build()
                nm.notify(notifId, notif)
            }
        }
    }
}
