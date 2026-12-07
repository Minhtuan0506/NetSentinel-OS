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
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import com.lanwan.sentinel.MainActivity
import com.lanwan.sentinel.SentinelApplication
import com.lanwan.sentinel.engine.ai.AiAutoSentinelEngine
import com.lanwan.sentinel.engine.ai.AiNetworkAnalyzer
import com.lanwan.sentinel.engine.dpi.NetSentinelVpnService
import com.lanwan.sentinel.engine.lan.DeepNetworkForensicsEngine
import com.lanwan.sentinel.engine.lan.LocalNetworkInfoProvider
import com.lanwan.sentinel.engine.lan.WifiSpectrumAnalyzer
import com.lanwan.sentinel.engine.vps.VpsSyncClient
import com.lanwan.sentinel.engine.wan.WanMonitorEngine
import com.lanwan.sentinel.model.AiAnalysisMode
import com.lanwan.sentinel.model.AiCommandSubsystem
import com.lanwan.sentinel.model.AlertCategory
import com.lanwan.sentinel.model.AlertSeverity
import com.lanwan.sentinel.model.PacketAction
import com.lanwan.sentinel.model.PacketProtocol
import com.lanwan.sentinel.model.RiskLevel
import com.lanwan.sentinel.model.WanTelemetry
import kotlinx.coroutines.*
import java.util.concurrent.atomic.AtomicInteger

/**
 * Continuous Background SOC Watchdog Service:
 * - Periodically verifies Gateway MAC (ARP Spoof), Wi-Fi Roaming transitions, Evil Twin APs, and WAN reachability.
 * - Fires cooldown-guarded Android system notifications on CRITICAL/HIGH incidents.
 * - Optionally syncs redacted telemetry heartbeats to configured VPS (tuannguyenminh.com).
 */
class BackgroundWatchdogService : Service() {

    /**
     * Pure-Kotlin dual-resolver consecutive failure tracker preventing transient single-ping WAN_OUTAGE storms.
     */
    class WanOutageTracker(private val requiredConsecutiveFailures: Int = 2) {
        private var consecutiveFailures: Int = 0

        fun recordProbe(primaryRttMs: Long, secondaryRttMs: Long): Boolean {
            return if (primaryRttMs < 0L && secondaryRttMs < 0L) {
                consecutiveFailures++
                consecutiveFailures >= requiredConsecutiveFailures
            } else {
                consecutiveFailures = 0
                false
            }
        }

        fun reset() {
            consecutiveFailures = 0
        }
    }

    /**
     * Per-(profileEpoch, notifKey) notification cooldown gate preventing alert storms.
     */
    class AlertCooldownTracker(private val defaultCooldownMs: Long = ALERT_COOLDOWN_MS) {
        private val lastPostedMs = HashMap<Pair<Long, String>, Long>()

        fun shouldAllowAndRecord(
            profileEpoch: Long,
            notifKey: String,
            nowMs: Long = System.currentTimeMillis(),
            cooldownMs: Long = defaultCooldownMs
        ): Boolean {
            val key = profileEpoch to notifKey
            if (cooldownMs > 0L) {
                val prev = lastPostedMs[key]
                if (prev != null && (nowMs - prev) in 0L until cooldownMs) {
                    return false
                }
            }
            if (lastPostedMs.size >= 64) {
                val oldest = lastPostedMs.entries.minByOrNull { it.value }?.key
                if (oldest != null) lastPostedMs.remove(oldest)
            }
            lastPostedMs[key] = nowMs
            return true
        }

        fun clear() {
            lastPostedMs.clear()
        }
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var loopJob: Job? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopWatchdog()
            stopSelf()
            return START_NOT_STICKY
        }
        startWatchdog()
        return START_NOT_STICKY
    }

    private fun startForegroundSafe(): Boolean {
        val fgsType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else 0
        return try {
            ServiceCompat.startForeground(
                this,
                NOTIFICATION_ID,
                buildForegroundNotification("Đang giám sát LAN/WAN & chống xâm nhập 24/7"),
                fgsType
            )
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun notifyVpnResetIfRunning(repo: com.lanwan.sentinel.data.SentinelRepository) {
        if (!repo.vpnRunning.value) return
        runCatching {
            val resetIntent = Intent(this, NetSentinelVpnService::class.java).apply {
                action = NetSentinelVpnService.ACTION_RESET_NETWORK_STATE
            }
            startService(resetIntent)
        }
    }

    private fun isDeviceInDozeIdleMode(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) return false
        return runCatching {
            getSystemService(PowerManager::class.java)?.isDeviceIdleMode == true
        }.getOrDefault(false)
    }

    private fun startWatchdog() {
        val repo = SentinelApplication.instance.repository
        if (!startForegroundSafe()) {
            repo.setWatchdogRunning(false)
            stopSelf()
            return
        }
        if (loopJob?.isActive == true) return
        repo.setWatchdogRunning(true)

        loopJob = scope.launch {
            var tick = 0
            val wanOutageTracker = WanOutageTracker(requiredConsecutiveFailures = 2)
            while (isActive) {
                try {
                    val snap = LocalNetworkInfoProvider.readSnapshot(applicationContext)
                    val switched = repo.updateLocalNetwork(snap)
                    if (switched) {
                        wanOutageTracker.reset()
                        cancelAllAlertNotifications(this@BackgroundWatchdogService)
                        notifyVpnResetIfRunning(repo)
                    }
                    var epoch = repo.currentProfileEpoch()
                    val inDoze = isDeviceInDozeIdleMode()

                    // Probe physical router/modem hardware signature + WAN IP on switch or every 5 ticks (~5m).
                    // Preserve existing DNS integrity & speed test results when staying on the same profile!
                    var hwSwitched = false
                    if (snap.isConnected && !inDoze && (switched || tick % 5 == 0)) {
                        val baseWan = if (switched) WanTelemetry() else repo.wanTelemetry.value
                        val freshWan = WanMonitorEngine.fetchPublicWanInfo(baseWan)
                        val gwSig = if (!snap.transportType.equals("CELLULAR", ignoreCase = true) && snap.gatewayIp.isNotBlank()) {
                            DeepNetworkForensicsEngine.probeGatewayHardwareSignature(snap.gatewayIp)
                        } else null
                        if (epoch == repo.currentProfileEpoch()) {
                            hwSwitched = repo.reconcileActiveProfileWithHardwareAndWan(
                                gatewaySig = gwSig,
                                wan = freshWan,
                                snapshot = snap,
                                expectedEpoch = epoch
                            )
                            if (hwSwitched) {
                                wanOutageTracker.reset()
                                cancelAllAlertNotifications(this@BackgroundWatchdogService)
                                notifyVpnResetIfRunning(repo)
                                epoch = repo.currentProfileEpoch()
                            }
                            if (gwSig != null && 23 in gwSig.openMgmtPorts && epoch == repo.currentProfileEpoch()) {
                                postAlertNotification(
                                    this@BackgroundWatchdogService,
                                    "Cảnh báo bảo mật Router (${gwSig.friendlyRouterLabel.ifBlank { snap.gatewayIp }})",
                                    "Phát hiện cục phát đang mở cổng Telnet 23 không mã hóa.",
                                    NOTIF_ROUTER_TELNET,
                                    expectedEpoch = epoch,
                                    notifKey = "ROUTER_TELNET"
                                )
                            }
                        }
                    }

                    // Check WAN reachability (skip during Doze; require 2 consecutive failures across 1.1.1.1 & 8.8.8.8)
                    if (!snap.isConnected || inDoze) {
                        wanOutageTracker.reset()
                    } else if (epoch == repo.currentProfileEpoch()) {
                        val rttPrimary = WanMonitorEngine.pingOnce("1.1.1.1", timeoutSec = 1)
                        val rttSecondary = if (rttPrimary < 0L) WanMonitorEngine.pingOnce("8.8.8.8", timeoutSec = 1) else 0L
                        val confirmedOutage = wanOutageTracker.recordProbe(rttPrimary, rttSecondary)
                        if (confirmedOutage && epoch == repo.currentProfileEpoch()) {
                            repo.addAlert(
                                severity = AlertSeverity.HIGH,
                                category = AlertCategory.WAN_OUTAGE,
                                title = "Watchdog: Mất kết nối WAN (1.1.1.1 & 8.8.8.8 không phản hồi)",
                                detail = "LAN ${snap.localIp} vẫn kết nối nhưng không ra được Internet qua Gateway ${snap.gatewayIp} (2 lần đo liên tiếp thất bại).",
                                targetIp = "1.1.1.1",
                                expectedEpoch = epoch
                            )
                            postAlertNotification(
                                this@BackgroundWatchdogService,
                                "Cảnh báo Mất kết nối WAN!",
                                "Gateway ${snap.gatewayIp} không thể truy cập Internet (1.1.1.1 & 8.8.8.8 timeout liên tiếp).",
                                NOTIF_WAN_OUTAGE,
                                expectedEpoch = epoch,
                                notifKey = "WAN_OUTAGE"
                            )
                        }
                    }

                    // Immediately refresh Wi-Fi RF on network/profile switch, or every 2 ticks (~2 minutes).
                    // Never overwrite a non-empty Wi-Fi scan with an empty background scan result on the same profile!
                    if (switched || hwSwitched || tick % 2 == 0) {
                        val wifi = WifiSpectrumAnalyzer.scanWifiEnvironment(applicationContext, snap.wifiBssid)
                        val shouldApplyWifi = switched || hwSwitched ||
                            wifi.accessPoints.isNotEmpty() ||
                            repo.wifiScan.value.accessPoints.isEmpty()
                        if (shouldApplyWifi) {
                            repo.updateWifiScan(wifi, expectedEpoch = epoch)
                        }
                    }

                    if (epoch == repo.currentProfileEpoch()) {
                        val corr = repo.recomputeCorrelation()
                        if (corr.evilTwinCount > 0) {
                            postAlertNotification(
                                this@BackgroundWatchdogService,
                                "KHẨN CẤP: Phát hiện Evil Twin Wi-Fi!",
                                "Có ${corr.evilTwinCount} AP giả mạo SSID '${snap.wifiSsid}' hạ cấp bảo mật trong vùng phủ sóng.",
                                NOTIF_EVIL_TWIN,
                                expectedEpoch = epoch,
                                notifKey = "EVIL_TWIN"
                            )
                        }

                        // Autonomous AI Guardian Whole-Network Observer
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
                        if (!inDoze && AiAutoSentinelEngine.shouldTriggerAutoAnalysis(
                                observerCfg = observerCfg,
                                aiCfg = aiCfg,
                                currentFingerprint = fp,
                                correlation = corr,
                                isConnected = snap.isConnected
                            )
                        ) {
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
                                forensics = latestForensics,
                                meshReport = repo.lastMeshReport.value,
                                deepAudit = repo.lastDeepAuditReport.value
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
                            val attemptNow = System.currentTimeMillis()
                            if (aiRes.success && epoch == repo.currentProfileEpoch()) {
                                val fallbackSev = when {
                                    corr.findings.any { it.severity == AlertSeverity.CRITICAL } -> AlertSeverity.CRITICAL
                                    corr.findings.any { it.severity == AlertSeverity.HIGH } -> AlertSeverity.HIGH
                                    corr.findings.isNotEmpty() -> AlertSeverity.WARNING
                                    else -> AlertSeverity.INFO
                                }
                                val rawVerdict = AiAutoSentinelEngine.parseExecutiveVerdict(
                                    aiText = aiRes.content,
                                    modelUsed = aiRes.modelUsed,
                                    fallbackSeverity = fallbackSev
                                )
                                val activeProfId = repo.activeProfileId.value
                                val matchedRouterId = repo.findMatchingRouterForCurrentNetwork()?.id.orEmpty()
                                val verdict = rawVerdict.copy(
                                    suggestedRouterActions = rawVerdict.suggestedRouterActions.map { act ->
                                        act.copy(
                                            sessionId = repo.sessionId,
                                            profileId = activeProfId,
                                            profileEpoch = epoch
                                        )
                                    },
                                    suggestedAppCommands = rawVerdict.suggestedAppCommands.map { cmd ->
                                        val isRouterCmd = cmd.target.subsystem == AiCommandSubsystem.MODEM_ROUTER
                                        cmd.copy(
                                            sessionId = repo.sessionId,
                                            profileId = activeProfId,
                                            profileEpoch = epoch,
                                            targetRouterId = if (isRouterCmd) matchedRouterId else cmd.targetRouterId
                                        )
                                    }
                                )
                                repo.updateAiExecutiveVerdict(verdict, expectedEpoch = epoch)
                                val latestObserverCfg = repo.aiAutoObserver.value
                                repo.updateAiAutoObserver(
                                    latestObserverCfg.copy(
                                        lastObservedFingerprint = fp,
                                        lastRunEpochMs = attemptNow,
                                        lastAttemptEpochMs = attemptNow,
                                        consecutiveFailures = 0
                                    )
                                )
                                repo.appendAiMessage(
                                    role = "assistant",
                                    content = "**[AI Guardian Tự động • ${verdict.severity.labelVi}]** ${verdict.headline}\n\n${verdict.summary}\n\n**Ưu tiên #1:** ${verdict.immediateAction}",
                                    modeLabel = "AI Auto-Observer • ${aiRes.latencyMs}ms",
                                    modelUsed = aiRes.modelUsed,
                                    suggestedRules = verdict.suggestedRules,
                                    suggestedRouterActions = verdict.suggestedRouterActions,
                                    suggestedAppCommands = verdict.suggestedAppCommands,
                                    expectedEpoch = epoch
                                )
                                if (latestObserverCfg.notifyOnHighRisk &&
                                    (verdict.severity == AlertSeverity.HIGH || verdict.severity == AlertSeverity.CRITICAL)
                                ) {
                                    repo.addAlert(
                                        severity = verdict.severity,
                                        category = AlertCategory.VULNERABILITY,
                                        title = "AI Guardian [${verdict.severity.labelVi}]: ${verdict.headline}",
                                        detail = verdict.immediateAction,
                                        expectedEpoch = epoch
                                    )
                                    postAlertNotification(
                                        this@BackgroundWatchdogService,
                                        "AI Guardian [${verdict.severity.labelVi}]: ${verdict.headline}",
                                        verdict.immediateAction,
                                        NOTIF_AI_GUARDIAN,
                                        expectedEpoch = epoch,
                                        notifKey = "AI_GUARDIAN"
                                    )
                                }
                            } else if (!aiRes.success && epoch == repo.currentProfileEpoch()) {
                                val latestObserverCfg = repo.aiAutoObserver.value
                                repo.updateAiAutoObserver(
                                    latestObserverCfg.copy(
                                        lastAttemptEpochMs = attemptNow,
                                        consecutiveFailures = (latestObserverCfg.consecutiveFailures + 1).coerceAtMost(10)
                                    )
                                )
                            }
                        }

                        // Auto-sync redacted telemetry to VPS if enabled (re-verify epoch right before push!)
                        val vpsCfg = repo.vpsConfig.value
                        if (!inDoze &&
                            vpsCfg.isConfigured &&
                            vpsCfg.autoSyncOnWatchdog &&
                            tick % 2 == 0 &&
                            epoch == repo.currentProfileEpoch()
                        ) {
                            val res = VpsSyncClient.pushRedactedTelemetry(
                                config = vpsCfg,
                                siteName = repo.activeSite()?.name.orEmpty(),
                                localNet = snap,
                                wan = repo.wanTelemetry.value,
                                correlation = corr,
                                devices = repo.devices.value,
                                alerts = repo.alerts.value,
                                wifiScan = repo.wifiScan.value,
                                networkProfileId = repo.activeProfileId.value,
                                networkKey = repo.currentNetworkKey.value
                            )
                            val latestVps = repo.vpsConfig.value
                            if (latestVps.apiToken.isNotBlank() && epoch == repo.currentProfileEpoch()) {
                                repo.updateVpsConfig(
                                    latestVps.copy(
                                        lastSyncMs = System.currentTimeMillis(),
                                        lastSyncStatus = res.message
                                    )
                                )
                            }
                        }
                    }
                    tick++
                } catch (ce: CancellationException) {
                    throw ce
                } catch (_: Exception) {
                }
                delay(60_000L)
            }
        }
    }

    private fun buildForegroundNotification(text: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            3,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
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
        const val NOTIF_TAG_PROFILE_ALERT = "NETSENTINEL_PROFILE_ALERT"
        const val NOTIF_WAN_OUTAGE = 5201
        const val NOTIF_ROUTER_TELNET = 5202
        const val NOTIF_EVIL_TWIN = 5203
        const val NOTIF_AI_GUARDIAN = 5204
        const val NOTIF_AUTOPILOT_ALERT = 5205
        const val ALERT_COOLDOWN_MS = 15L * 60_000L
        private val sharedNotifSeq = AtomicInteger(5600)
        private val alertNotifLock = Any()
        private val alertCooldownTracker = AlertCooldownTracker(ALERT_COOLDOWN_MS)

        /**
         * Clears ALL profile-scoped alert notifications from the Android notification bar
         * whenever the user switches to a new network or creates/resets a Network Profile,
         * synchronized with [postAlertNotification] to eliminate profile-switch notification races.
         */
        fun cancelAllAlertNotifications(context: Context) {
            synchronized(alertNotifLock) {
                alertCooldownTracker.clear()
                runCatching {
                    val nm = context.getSystemService(NotificationManager::class.java) ?: return
                    for (id in listOf(NOTIF_WAN_OUTAGE, NOTIF_ROUTER_TELNET, NOTIF_EVIL_TWIN, NOTIF_AI_GUARDIAN, NOTIF_AUTOPILOT_ALERT)) {
                        nm.cancel(NOTIF_TAG_PROFILE_ALERT, id)
                        nm.cancel(id)
                    }
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                        nm.activeNotifications?.forEach { sbn ->
                            val isAlertChannel = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
                                sbn.notification?.channelId == SentinelApplication.CHANNEL_ALERTS
                            if (sbn.tag == NOTIF_TAG_PROFILE_ALERT || isAlertChannel) {
                                if (sbn.tag != null) nm.cancel(sbn.tag, sbn.id) else nm.cancel(sbn.id)
                            }
                        }
                    }
                }
            }
        }

        fun postAlertNotification(
            context: Context,
            title: String,
            body: String,
            notifId: Int = sharedNotifSeq.getAndIncrement(),
            expectedEpoch: Long? = null,
            notifKey: String = notifId.toString(),
            cooldownMs: Long = ALERT_COOLDOWN_MS
        ) {
            synchronized(alertNotifLock) {
                runCatching {
                    val repo = runCatching { SentinelApplication.instance.repository }.getOrNull()
                    if (expectedEpoch != null && repo != null && expectedEpoch != repo.currentProfileEpoch()) {
                        return
                    }
                    val effectiveEpoch = expectedEpoch ?: repo?.currentProfileEpoch() ?: 0L
                    if (!alertCooldownTracker.shouldAllowAndRecord(effectiveEpoch, notifKey, System.currentTimeMillis(), cooldownMs)) {
                        return
                    }
                    val profName = repo?.activeProfile()?.name.orEmpty().trim()
                    val scopedTitle = if (profName.isNotBlank() && !title.contains(profName, ignoreCase = true)) {
                        "[$profName] $title"
                    } else title
                    val nm = context.getSystemService(NotificationManager::class.java) ?: return
                    val openIntent = PendingIntent.getActivity(
                        context,
                        2,
                        Intent(context, MainActivity::class.java).apply {
                            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
                        },
                        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
                    )
                    val notif = NotificationCompat.Builder(context, SentinelApplication.CHANNEL_ALERTS)
                        .setSmallIcon(android.R.drawable.stat_sys_warning)
                        .setContentTitle(scopedTitle)
                        .setContentText(body)
                        .setStyle(NotificationCompat.BigTextStyle().bigText(body))
                        .setPriority(NotificationCompat.PRIORITY_HIGH)
                        .setOnlyAlertOnce(true)
                        .setAutoCancel(true)
                        .setContentIntent(openIntent)
                        .build()
                    nm.notify(NOTIF_TAG_PROFILE_ALERT, notifId, notif)
                }
            }
        }
    }
}
