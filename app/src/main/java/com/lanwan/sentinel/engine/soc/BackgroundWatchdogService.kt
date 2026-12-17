package com.lanwan.sentinel.engine.soc

import android.Manifest
import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.lanwan.sentinel.BuildConfig
import com.lanwan.sentinel.MainActivity
import com.lanwan.sentinel.SentinelApplication
import com.lanwan.sentinel.data.OuiDatabase
import com.lanwan.sentinel.data.SecurityConfigValidator
import com.lanwan.sentinel.data.SentinelRepository
import com.lanwan.sentinel.engine.ai.OfflineRemediationEngine
import com.lanwan.sentinel.engine.dpi.NetSentinelVpnService
import com.lanwan.sentinel.engine.dpi.PacketCodec
import com.lanwan.sentinel.engine.dpi.ShieldPackManager
import com.lanwan.sentinel.engine.lan.DeepNetworkForensicsEngine
import com.lanwan.sentinel.engine.lan.LocalNetworkInfoProvider
import com.lanwan.sentinel.engine.lan.PrivilegedKernelBridge
import com.lanwan.sentinel.engine.lan.WifiSpectrumAnalyzer
import com.lanwan.sentinel.engine.mgmt.LanTlsPinning
import com.lanwan.sentinel.engine.mgmt.RouterAutomationEngine
import com.lanwan.sentinel.engine.mgmt.SshClientManager
import com.lanwan.sentinel.engine.vps.VpsSyncClient
import com.lanwan.sentinel.engine.wan.WanMonitorEngine
import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.MainViewModel
import com.lanwan.sentinel.ui.coordinators.FleetSyncOtaController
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
    private val shieldPackManager: ShieldPackManager by lazy {
        runCatching { SentinelApplication.instance.shieldPackManager }
            .getOrElse { ShieldPackManager.fromContext(applicationContext) }
    }
    private var loopJob: Job? = null
    @Volatile
    private var foregroundPromoted: Boolean = false

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            if (!foregroundPromoted) {
                startForegroundSafe()
            }
            stopWatchdog()
            runCatching { stopSelfResult(startId) }.onFailure { runCatching { stopSelf() } }
            return START_NOT_STICKY
        }
        startWatchdog(startId)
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
            foregroundPromoted = true
            true
        } catch (_: Throwable) {
            foregroundPromoted = false
            false
        }
    }

    private fun notifyVpnResetIfRunning(repo: com.lanwan.sentinel.data.SentinelRepository) {
        if (!repo.vpnRunning.value) return
        if (NetSentinelVpnService.requestResetNetworkStateInProcess()) return
        runCatching {
            val resetIntent = Intent(this, NetSentinelVpnService::class.java).apply {
                action = NetSentinelVpnService.ACTION_RESET_NETWORK_STATE
            }
            startService(resetIntent)
        }
    }

    private fun isDeviceInDozeIdleMode(): Boolean =
        runCatching {
            getSystemService(PowerManager::class.java)?.isDeviceIdleMode == true
        }.getOrDefault(false)

    private fun startWatchdog(startId: Int = -1) {
        val repo = runCatching { SentinelApplication.instance.repository }.getOrNull()
        if (!startForegroundSafe() || repo == null) {
            repo?.setWatchdogRunning(false)
            runCatching {
                if (startId > 0) stopSelfResult(startId) else stopSelf()
            }
            return
        }
        if (loopJob?.isActive == true) return
        repo.setWatchdogRunning(true)

        loopJob = scope.launch {
            var tick = 0
            var syncBundleEtag = ""
            var syncBundleBaseUrl = ""
            var timedPcapStopJob: Job? = null
            val seenBlockedPacketIds = HashSet<Long>()
            val wanOutageTracker = WanOutageTracker(requiredConsecutiveFailures = 2)
            var lastTrackedEpoch = repo.currentProfileEpoch()
            while (isActive) {
                try {
                    val snap = LocalNetworkInfoProvider.readSnapshot(applicationContext)
                    val switched = repo.updateLocalNetwork(snap)
                    var epoch = repo.currentProfileEpoch()
                    if (switched || epoch != lastTrackedEpoch) {
                        wanOutageTracker.reset()
                        lastTrackedEpoch = epoch
                    }
                    if (switched) {
                        syncBundleEtag = ""
                        seenBlockedPacketIds.clear()
                        timedPcapStopJob?.cancel()
                        cancelAllAlertNotifications(this@BackgroundWatchdogService)
                        notifyVpnResetIfRunning(repo)
                    }
                    val inDoze = isDeviceInDozeIdleMode()
                    val pendingPlaybookEvents = mutableListOf<AutomationPlaybookEngine.PlaybookEvent>()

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
                            val activeProfBefore = repo.activeProfile()
                            val prevPinnedCert = if (activeProfBefore != null && snap.gatewayIp.isNotBlank()) {
                                LanTlsPinning.lastObservedCertSha256(snap.gatewayIp, 443, activeProfBefore.id)
                                    ?: LanTlsPinning.lastObservedCertSha256(snap.gatewayIp, 8443, activeProfBefore.id)
                                    ?: activeProfBefore.gatewayCertThumbprint
                            } else ""

                            hwSwitched = repo.reconcileActiveProfileWithHardwareAndWan(
                                gatewaySig = gwSig,
                                wan = freshWan,
                                snapshot = snap,
                                expectedEpoch = epoch
                            )
                            if (hwSwitched) {
                                wanOutageTracker.reset()
                                syncBundleEtag = ""
                                seenBlockedPacketIds.clear()
                                timedPcapStopJob?.cancel()
                                cancelAllAlertNotifications(this@BackgroundWatchdogService)
                                notifyVpnResetIfRunning(repo)
                                epoch = repo.currentProfileEpoch()
                            } else if (gwSig != null && gwSig.tlsCertThumbprint.isNotBlank() &&
                                isCertThumbprintDrift(prevPinnedCert, gwSig.tlsCertThumbprint) &&
                                epoch == repo.currentProfileEpoch()
                            ) {
                                val title = "KHẨN CẤP: Chứng chỉ TLS Gateway ${snap.gatewayIp} thay đổi bất thường!"
                                val detail = "Chứng chỉ TLS Router không khớp dấu vân tay đã ghim trước đó (nguy cơ MITM / thiết bị giả mạo)."
                                repo.addAlert(
                                    severity = AlertSeverity.CRITICAL,
                                    category = AlertCategory.ATTACK_INTRUSION,
                                    title = title,
                                    detail = detail,
                                    targetIp = snap.gatewayIp,
                                    expectedEpoch = epoch
                                )
                                postAlertNotification(
                                    this@BackgroundWatchdogService,
                                    title,
                                    detail,
                                    NOTIF_TLS_DRIFT,
                                    expectedEpoch = epoch,
                                    notifKey = "TLS_DRIFT"
                                )
                                pendingPlaybookEvents += AutomationPlaybookEngine.PlaybookEvent(
                                    profileId = repo.activeProfileId.value,
                                    triggerType = PlaybookTriggerType.DNS_OR_PROXY_HIJACK,
                                    targetIp = snap.gatewayIp,
                                    summary = detail
                                )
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

                    // Check unexpected OS / JVM HTTP proxy injection
                    if (snap.isConnected && epoch == repo.currentProfileEpoch()) {
                        val cmProxy = runCatching {
                            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                            val p = cm?.defaultProxy
                            formatValidLinkProxy(p?.host, p?.port ?: -1)
                        }.getOrDefault("")
                        val detectedProxy = detectUnexpectedSystemProxy(
                            proxyHost = System.getProperty("http.proxyHost"),
                            proxyPort = System.getProperty("http.proxyPort"),
                            linkProxy = cmProxy
                        )
                        if (detectedProxy != null) {
                            val title = "Cảnh báo: Phát hiện HTTP Proxy hệ thống ($detectedProxy)"
                            val detail = "Lưu lượng web trên thiết bị đang đi qua Proxy $detectedProxy. Nếu bạn không tự cài đặt Proxy, có thể bị chuyển hướng MITM."
                            repo.addAlert(
                                severity = AlertSeverity.HIGH,
                                category = AlertCategory.ATTACK_INTRUSION,
                                title = title,
                                detail = detail,
                                targetIp = detectedProxy.substringBefore(':'),
                                expectedEpoch = epoch
                            )
                            postAlertNotification(
                                this@BackgroundWatchdogService,
                                title,
                                detail,
                                NOTIF_SYSTEM_PROXY,
                                expectedEpoch = epoch,
                                notifKey = "SYS_PROXY"
                            )
                            pendingPlaybookEvents += AutomationPlaybookEngine.PlaybookEvent(
                                profileId = repo.activeProfileId.value,
                                triggerType = PlaybookTriggerType.DNS_OR_PROXY_HIJACK,
                                targetIp = detectedProxy.substringBefore(':'),
                                summary = detail
                            )
                        }
                    }

                    // Passive ARP / neighbor delta check (non-root procfs + ip neigh)
                    if (snap.isConnected && !inDoze && !snap.transportType.equals("CELLULAR", ignoreCase = true) && epoch == repo.currentProfileEpoch()) {
                        val arpNeighbors = PrivilegedKernelBridge.readKernelArpNeighbors(allowRootProbe = false)
                        if (arpNeighbors.isNotEmpty() && epoch == repo.currentProfileEpoch()) {
                            val gwIp = snap.gatewayIp.trim()
                            val knownGwMac = (repo.activeProfile()?.knownGatewayMac.orEmpty().ifBlank { snap.gatewayMac }).trim().uppercase()
                            val observedGwMac = arpNeighbors[gwIp]?.trim()?.uppercase().orEmpty()
                            if (gwIp.isNotBlank() && knownGwMac.isNotBlank() && observedGwMac.isNotBlank() &&
                                observedGwMac != "00:00:00:00:00:00" && knownGwMac != observedGwMac
                            ) {
                                val title = "KHẨN CẤP: Phát hiện giả mạo ARP Gateway ($gwIp)"
                                val detail = "MAC Gateway đổi bất thường từ $knownGwMac -> $observedGwMac trong bảng ARP kernel."
                                repo.addAlert(
                                    severity = AlertSeverity.CRITICAL,
                                    category = AlertCategory.ARP_SPOOF,
                                    title = title,
                                    detail = detail,
                                    sourceIp = gwIp,
                                    targetIp = snap.localIp,
                                    expectedEpoch = epoch
                                )
                                postAlertNotification(
                                    this@BackgroundWatchdogService,
                                    title,
                                    detail,
                                    NOTIF_ARP_SPOOF,
                                    expectedEpoch = epoch,
                                    notifKey = "ARP_SPOOF"
                                )
                                pendingPlaybookEvents += AutomationPlaybookEngine.PlaybookEvent(
                                    profileId = repo.activeProfileId.value,
                                    triggerType = PlaybookTriggerType.DNS_OR_PROXY_HIJACK,
                                    targetIp = gwIp,
                                    summary = detail
                                )
                            }

                            val existingByIp = repo.devices.value.associateBy { it.ip }
                            val newArpDevices = arpNeighbors.entries.mapNotNull { (ip, mac) ->
                                if (!PacketCodec.isLanNonLoopbackIp(ip) || ip == snap.localIp) return@mapNotNull null
                                val prev = existingByIp[ip]
                                if (prev == null || (prev.mac.isBlank() && mac.isNotBlank())) {
                                    val (vendor, cat) = OuiDatabase.lookup(mac)
                                    NetworkDevice(
                                        ip = ip,
                                        mac = mac,
                                        vendor = vendor,
                                        category = cat,
                                        isOnline = true,
                                        isTrusted = ip == gwIp,
                                        isGateway = ip == gwIp,
                                        fingerprintSource = "Kernel ARP"
                                    )
                                } else null
                            }
                            if (newArpDevices.isNotEmpty() && epoch == repo.currentProfileEpoch()) {
                                repo.upsertDevices(newArpDevices, markMissingOffline = false, expectedEpoch = epoch)
                            }
                        }
                    }

                    // Check WAN reachability + feed BehavioralBaselineEngine (skip during Doze; require 2 consecutive failures across 1.1.1.1 & 8.8.8.8)
                    if (!snap.isConnected || inDoze) {
                        wanOutageTracker.reset()
                    } else if (epoch == repo.currentProfileEpoch()) {
                        val gwRtt = if (!snap.transportType.equals("CELLULAR", ignoreCase = true) && snap.gatewayIp.isNotBlank()) {
                            WanMonitorEngine.pingOnce(snap.gatewayIp, timeoutSec = 1).toDouble()
                        } else -1.0
                        val rttPrimary = WanMonitorEngine.pingOnce("1.1.1.1", timeoutSec = 1, allowTcpFallback = true)
                        val rttSecondary = if (rttPrimary < 0L) WanMonitorEngine.pingOnce("8.8.8.8", timeoutSec = 1, allowTcpFallback = true) else 0L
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

                        if (epoch == repo.currentProfileEpoch()) {
                            val lossPct = when {
                                rttPrimary < 0L && rttSecondary < 0L -> 100.0
                                rttPrimary < 0L -> 50.0
                                else -> 0.0
                            }
                            val wifiUtil = repo.wifiScan.value.accessPoints
                                .firstOrNull { it.isCurrentAp }
                                ?.qbssUtilizationPct?.toDouble() ?: -1.0
                            val devicesSnapshot = repo.devices.value
                            val currentBlockedIds = repo.packets.value
                                .asSequence()
                                .filter { it.action == PacketAction.BLOCKED }
                                .map { it.id }
                                .toSet()
                            val blockedDelta = currentBlockedIds.count { it !in seenBlockedPacketIds }.toLong()
                            seenBlockedPacketIds.addAll(currentBlockedIds)
                            if (seenBlockedPacketIds.size > 1000) {
                                seenBlockedPacketIds.clear()
                                seenBlockedPacketIds.addAll(currentBlockedIds)
                            }
                            val activePid = repo.activeProfileId.value
                            val baselineRes = BehavioralBaselineEngine.recordSample(
                                baseline = repo.profileBaseline.value,
                                profileId = activePid,
                                wanGatewayRttMs = gwRtt,
                                internetRttMs = rttPrimary.toDouble(),
                                lossPct = lossPct,
                                onlineCount = devicesSnapshot.count { it.isOnline },
                                wifiUtilPct = wifiUtil,
                                devices = devicesSnapshot,
                                healthScore = repo.correlationReport.value.healthScore,
                                blockedDelta = blockedDelta,
                                nowMs = System.currentTimeMillis()
                            )
                            repo.updateProfileBaseline(baselineRes.updatedBaseline, expectedEpoch = epoch)
                            for (anomaly in baselineRes.anomalies) {
                                val isDeviceCategory = anomaly.triggerType == PlaybookTriggerType.ROGUE_DEVICE_OFF_HOURS ||
                                    anomaly.metricKey == "onlineDeviceCount" ||
                                    anomaly.metricKey.startsWith("rogue_off_hours_")
                                repo.addAlert(
                                    severity = anomaly.severity,
                                    category = if (isDeviceCategory) AlertCategory.ROGUE_DEVICE else AlertCategory.WAN_OUTAGE,
                                    title = anomaly.title,
                                    detail = anomaly.detail,
                                    expectedEpoch = epoch
                                )
                                postAlertNotification(
                                    this@BackgroundWatchdogService,
                                    anomaly.title,
                                    anomaly.detail,
                                    NOTIF_BASELINE_ANOMALY,
                                    expectedEpoch = epoch,
                                    notifKey = "BL_${anomaly.metricKey}"
                                )
                                val trig = anomaly.triggerType ?: continue
                                val rogueKey = anomaly.metricKey.removePrefix("rogue_off_hours_")
                                val targetRogueIp = if (trig == PlaybookTriggerType.ROGUE_DEVICE_OFF_HOURS) {
                                    devicesSnapshot.firstOrNull {
                                        it.uniqueKey == rogueKey && it.isOnline && !it.isTrusted && !it.isGateway && !it.isLocalDevice
                                    }?.ip
                                        ?: devicesSnapshot.firstOrNull { it.isOnline && !it.isTrusted && !it.isGateway && !it.isLocalDevice }?.ip.orEmpty()
                                } else ""
                                if (trig == PlaybookTriggerType.ROGUE_DEVICE_OFF_HOURS && targetRogueIp.isBlank()) {
                                    continue
                                }
                                pendingPlaybookEvents += AutomationPlaybookEngine.PlaybookEvent(
                                    profileId = activePid,
                                    triggerType = trig,
                                    targetIp = targetRogueIp,
                                    summary = anomaly.detail
                                )
                            }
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

                        val meshReport = repo.lastMeshReport.value
                        val deepAudit = repo.lastDeepAuditReport.value
                        val activePid = repo.activeProfileId.value
                        if (!repo.wanTelemetry.value.dnsIntegrityOk) {
                            pendingPlaybookEvents += AutomationPlaybookEngine.PlaybookEvent(
                                profileId = activePid,
                                triggerType = PlaybookTriggerType.DNS_OR_PROXY_HIJACK,
                                summary = repo.wanTelemetry.value.dnsIntegrityNote
                            )
                        }
                        if (corr.evilTwinCount > 0 || (deepAudit != null && deepAudit.criticalCount > 0) || (meshReport != null && meshReport.rogueMeshCount > 0)) {
                            pendingPlaybookEvents += AutomationPlaybookEngine.PlaybookEvent(
                                profileId = activePid,
                                triggerType = PlaybookTriggerType.MESH_OR_AUDIT_CRITICAL,
                                summary = "Phát hiện sự cố nghiêm trọng từ Mesh/Deep Audit (${corr.evilTwinCount} Evil Twin, ${deepAudit?.criticalCount ?: 0} Critical)"
                            )
                        }
                        val recentIntrusion = repo.alerts.value.firstOrNull {
                            !it.acknowledged &&
                                (it.category == AlertCategory.ATTACK_INTRUSION || it.category == AlertCategory.DNS_TUNNEL) &&
                                (System.currentTimeMillis() - it.timestampMs) <= 5L * 60_000L
                        }
                        if (recentIntrusion != null) {
                            pendingPlaybookEvents += AutomationPlaybookEngine.PlaybookEvent(
                                profileId = activePid,
                                triggerType = PlaybookTriggerType.C2_OR_SCAN_BURST,
                                targetIp = recentIntrusion.targetIp.ifBlank { recentIntrusion.sourceIp },
                                summary = recentIntrusion.title
                            )
                        }

                        // Unified v3.1 Autonomous AI OS Cycle (subsumes Playbook evaluation & AI Guardian; NEVER touches lastFinalUserReport)
                        if (epoch == repo.currentProfileEpoch()) {
                            val deps = AiAutonomyOrchestrator.Dependencies(
                                rebuildShieldIndex = { rules, packs ->
                                    shieldPackManager.rebuildIndexAsync(rules, packs)
                                    notifyVpnResetIfRunning(repo)
                                },
                                onStartTimedPcap60s = { captureEpoch ->
                                    if (repo.vpnRunning.value && repo.vpnMode.value == VpnInspectionMode.FULL_DPI && !repo.pcapRecording.value) {
                                        val started = NetSentinelVpnService.requestTogglePcapInProcess() || runCatching {
                                            startService(Intent(this@BackgroundWatchdogService, NetSentinelVpnService::class.java).apply {
                                                action = NetSentinelVpnService.ACTION_TOGGLE_PCAP
                                            })
                                            true
                                        }.getOrDefault(false)
                                        if (started) {
                                            timedPcapStopJob?.cancel()
                                            timedPcapStopJob = scope.launch {
                                                delay(60_000L)
                                                if (repo.vpnRunning.value && repo.pcapRecording.value && captureEpoch == repo.currentProfileEpoch()) {
                                                    if (!NetSentinelVpnService.requestTogglePcapInProcess()) {
                                                        runCatching {
                                                            startService(Intent(this@BackgroundWatchdogService, NetSentinelVpnService::class.java).apply {
                                                                action = NetSentinelVpnService.ACTION_TOGGLE_PCAP
                                                            })
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        started
                                    } else false
                                },
                                onRunTargetedDeepAudit = { auditEpoch ->
                                    AutonomyExecutionSupport.runHeadlessTargetedDeepAudit(repo, auditEpoch)
                                },
                                onExecuteSafeAppCommand = { cmd, cmdEpoch ->
                                    AutonomyExecutionSupport.executeHeadlessSafeAppCommand(
                                        repo = repo,
                                        cmd = cmd,
                                        epoch = cmdEpoch,
                                        shieldPackManager = shieldPackManager,
                                        onNotifyVpnRulesChanged = { notifyVpnResetIfRunning(repo) }
                                    )
                                },
                                onCaptureAutoBackup = { router, note, backupEpoch ->
                                    if (repo.aiAdvancedSettings.value.autoBackupBeforeRouterWrite && backupEpoch == repo.currentProfileEpoch()) {
                                        val hostOnly = RouterAutomationEngine.extractHostFromUrlOrHost(router.urlOrHost)
                                        val profId = router.networkProfileId.ifBlank { repo.activeProfileId.value }.ifBlank { "default" }
                                        val sshPort = if (router.connectorType == RouterConnectorType.SSH_CLI || router.connectorType == RouterConnectorType.OPENWRT_SSH) {
                                            router.port.takeIf { it in 1..65535 } ?: 22
                                        } else 22
                                        val exportCmd = if (router.connectorType == RouterConnectorType.OPENWRT_SSH) "uci export" else "/export terse"
                                        val cfg = try {
                                            SshClientManager.executeCommand(hostOnly, sshPort, router.username, router.password, exportCmd, networkProfileId = profId, timeoutMs = 3_000).getOrNull()
                                        } catch (ce: CancellationException) {
                                            throw ce
                                        } catch (_: Exception) {
                                            null
                                        }
                                        if (!cfg.isNullOrBlank()) {
                                            repo.addConfigBackup(hostOnly, router.name, note, cfg, expectedEpoch = backupEpoch)
                                        }
                                    }
                                },
                                verifyDnsHealthy = { AutonomyExecutionSupport.defaultVerifyDnsHealthy(repo) },
                                pinStore = LanTlsPinning.defaultPinStore
                            )
                            val outcome = AiAutonomyOrchestrator.executeCycle(
                                repo = repo,
                                ctx = AiAutonomyOrchestrator.CycleContext(
                                    trigger = AiAutonomyOrchestrator.TriggerSource.WATCHDOG_TICK,
                                    profileId = repo.activeProfileId.value,
                                    profileEpoch = epoch,
                                    sessionId = repo.sessionId,
                                    allowCloudLlm = !inDoze,
                                    allowAct = !inDoze,
                                    inDoze = inDoze,
                                    nowMs = System.currentTimeMillis(),
                                    playbookEvents = pendingPlaybookEvents.distinctBy { it.triggerType to it.targetIp }
                                ),
                                deps = deps
                            )
                            val hasHighOrCriticalProposals = outcome.proposals.any {
                                it.severity == AlertSeverity.HIGH || it.severity == AlertSeverity.CRITICAL
                            }
                            if (outcome.executed && epoch == repo.currentProfileEpoch() && (outcome.notifiedCritical || hasHighOrCriticalProposals)) {
                                val title = outcome.headlineVi.ifBlank { "NetSentinel AI phát hiện cảnh báo mạng" }
                                val proposalHint = outcome.proposals.firstOrNull()?.titleVi?.let { " • Đề xuất: $it" }.orEmpty()
                                val body = (outcome.summaryVi.ifBlank { "Đã tự kiểm tra mạng và tạo đề xuất xử lý." } + proposalHint).take(240)
                                postAlertNotification(
                                    context = this@BackgroundWatchdogService,
                                    title = title,
                                    body = body,
                                    notifId = NOTIF_AI_GUARDIAN,
                                    expectedEpoch = epoch,
                                    notifKey = "AI_GUARDIAN",
                                    targetTab = "PROPOSALS"
                                )
                            }
                        }

                        // Auto-sync redacted telemetry to VPS + pull /sync-bundle if enabled (re-verify epoch right before push/reconcile!)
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
                            val normVpsBase = SecurityConfigValidator.normalizeBaseUrl(vpsCfg.baseUrl)
                            if (!normVpsBase.equals(syncBundleBaseUrl, ignoreCase = true)) {
                                syncBundleEtag = ""
                                syncBundleBaseUrl = normVpsBase
                            }
                            val nextEtag = pullVpsSyncBundleForWatchdog(
                                repo = repo,
                                vpsCfg = vpsCfg,
                                currentEtag = syncBundleEtag,
                                expectedEpoch = epoch,
                                onOtaUpdate = { info ->
                                    postAlertNotification(
                                        this@BackgroundWatchdogService,
                                        "Có bản cập nhật NetSentinel OS v${info.versionName}",
                                        "Phiên bản build ${info.versionCode} sẵn sàng từ VPS (${normVpsBase}).",
                                        NOTIF_OTA_UPDATE,
                                        expectedEpoch = epoch,
                                        notifKey = "OTA_${info.versionCode}",
                                        targetTab = "SETTINGS"
                                    )
                                }
                            )
                            if (nextEtag != null) {
                                syncBundleEtag = nextEtag
                            }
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
        runCatching { SentinelApplication.instance.repository.setWatchdogRunning(false) }
        if (foregroundPromoted) {
            runCatching { ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE) }
            foregroundPromoted = false
        }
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
        const val NOTIF_TLS_DRIFT = 5206
        const val NOTIF_SYSTEM_PROXY = 5207
        const val NOTIF_ARP_SPOOF = 5208
        const val NOTIF_BASELINE_ANOMALY = 5209
        const val NOTIF_PLAYBOOK_ACTION = 5210
        const val NOTIF_OTA_UPDATE = 5500
        const val NOTIFICATION_TAB_EXTRA_KEY = MainActivity.EXTRA_OPEN_TAB
        const val ALERT_COOLDOWN_MS = 15L * 60_000L
        private val sharedNotifSeq = AtomicInteger(5600)
        private val alertNotifLock = Any()
        private val alertCooldownTracker = AlertCooldownTracker(ALERT_COOLDOWN_MS)
        private val postedProfileAlertIds = HashSet<Int>()

        internal fun playbookNotifIdFor(playbookId: String): Int {
            val offset = when (playbookId) {
                "pb-dns-proxy-hijack" -> 0
                "pb-wan-latency-drift" -> 1
                "pb-rogue-off-hours" -> 2
                "pb-c2-scan-pcap" -> 3
                "pb-audit-critical-shield" -> 4
                else -> 5 + ((playbookId.hashCode() and 0x7FFFFFFF) % 251)
            }
            return NOTIF_PLAYBOOK_ACTION + offset
        }

        internal fun playbookRequestCodeFor(notifId: Int, targetTab: String): Int =
            if (targetTab.isNotBlank()) 1000 + (notifId and 0x3FF) else 2

        internal fun buildTargetedAuditReportStamped(
            userRequest: String,
            localNet: LocalNetworkSnapshot,
            wan: WanTelemetry,
            devices: List<NetworkDevice>,
            alerts: List<SecurityAlert>,
            wifiScan: WifiScanSnapshot,
            correlation: CorrelationReport,
            forensics: DeepForensicsReport?,
            meshReport: MeshTopologyReport?,
            deepAudit: DeepSystemAuditReport?,
            activePacks: Set<ShieldPackId>,
            sessionId: String,
            profileId: String,
            profileEpoch: Long,
            primaryRouterId: String = ""
        ): AiFinalUserReport {
            val raw = OfflineRemediationEngine.buildDetailedReport(
                userRequest = userRequest,
                localNet = localNet,
                wan = wan,
                devices = devices,
                alerts = alerts,
                wifiScan = wifiScan,
                correlation = correlation,
                forensics = forensics,
                meshReport = meshReport,
                deepAudit = deepAudit,
                upnpOverride = deepAudit?.upnpIgdReport,
                activePacks = activePacks,
                aiConfigured = false,
                aiErrorNote = ""
            )
            return MainViewModel.stampOfflineReportIdentity(
                report = raw,
                sessionId = sessionId,
                profileId = profileId,
                profileEpoch = profileEpoch,
                primaryRouterId = primaryRouterId
            )
        }

        internal fun formatValidLinkProxy(host: String?, port: Int): String {
            val cleanHost = host?.trim().orEmpty()
            if (cleanHost.isBlank() || port !in 1..65535) return ""
            return "$cleanHost:$port"
        }

        private fun isPortSuffixInvalid(proxyStr: String): Boolean {
            val bracketEnd = proxyStr.lastIndexOf(']')
            val colonIdx = proxyStr.lastIndexOf(':')
            if (colonIdx <= bracketEnd) return false
            val portNum = proxyStr.substring(colonIdx + 1).trim().toIntOrNull() ?: return true
            return portNum !in 1..65535
        }

        fun detectUnexpectedSystemProxy(
            proxyHost: String? = System.getProperty("http.proxyHost"),
            proxyPort: String? = System.getProperty("http.proxyPort"),
            linkProxy: String = ""
        ): String? {
            val cleanLink = linkProxy.trim()
            if (cleanLink.isNotBlank()) {
                return if (isPortSuffixInvalid(cleanLink)) null else cleanLink
            }
            val cleanHost = proxyHost?.trim().orEmpty()
            if (cleanHost.isBlank()) return null
            val cleanPort = proxyPort?.trim().orEmpty()
            if (cleanPort.isNotBlank()) {
                val parsedPort = cleanPort.toIntOrNull() ?: return null
                if (parsedPort !in 1..65535) return null
                return "$cleanHost:$parsedPort"
            }
            return cleanHost
        }

        fun isCertThumbprintDrift(pinned: String, observed: String): Boolean {
            val cleanPin = LanTlsPinning.normalizeSha256(pinned)
            val cleanObs = LanTlsPinning.normalizeSha256(observed)
            if (cleanPin.isBlank() || cleanObs.isBlank()) return false
            val cmpLen = minOf(cleanPin.length, cleanObs.length)
            if (cmpLen < 16) return false
            return cleanPin.take(cmpLen) != cleanObs.take(cmpLen)
        }

        internal suspend fun pullVpsSyncBundleForWatchdog(
            repo: SentinelRepository,
            vpsCfg: VpsSyncConfig,
            currentEtag: String,
            expectedEpoch: Long,
            onOtaUpdate: (OtaUpdateInfo) -> Unit = {}
        ): String? = withContext(Dispatchers.IO) {
            val sinceRev = repo.currentVpsSyncRevision().toInt().coerceAtLeast(0)
            val res = VpsSyncClient.pullSyncBundle(vpsCfg, sinceRevision = sinceRev, etag = currentEtag)
            if (!res.ok) return@withContext null
            if (res.notModified) return@withContext res.etag.ifBlank { currentEtag }
            if (expectedEpoch != repo.currentProfileEpoch()) return@withContext null
            FleetSyncOtaController.reconcileSyncBundle(
                repo = repo,
                res = res,
                expectedEpoch = expectedEpoch,
                currentVersionCode = BuildConfig.VERSION_CODE,
                onOtaUpdate = onOtaUpdate
            )
            res.etag
        }

        /**
         * Clears ALL profile-scoped alert notifications from the Android notification bar
         * whenever the user switches to a new network or creates/resets a Network Profile,
         * synchronized with [postAlertNotification] to eliminate profile-switch notification races.
         */
        fun cancelAllAlertNotifications(context: Context) {
            synchronized(alertNotifLock) {
                alertCooldownTracker.clear()
                val postedIds = postedProfileAlertIds.toList()
                postedProfileAlertIds.clear()
                runCatching {
                    val nm = context.getSystemService(NotificationManager::class.java) ?: return
                    val cancelled = HashSet<Pair<String?, Int>>()
                    for (id in postedIds) {
                        if (cancelled.add(NOTIF_TAG_PROFILE_ALERT to id)) {
                            nm.cancel(NOTIF_TAG_PROFILE_ALERT, id)
                        }
                    }
                    nm.activeNotifications?.forEach { sbn ->
                        val isAlertChannel = sbn.notification?.channelId == SentinelApplication.CHANNEL_ALERTS
                        if (sbn.tag == NOTIF_TAG_PROFILE_ALERT || isAlertChannel) {
                            if (cancelled.add(sbn.tag to sbn.id)) {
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
            cooldownMs: Long = ALERT_COOLDOWN_MS,
            targetTab: String = ""
        ) {
            synchronized(alertNotifLock) {
                runCatching {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                        ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
                    ) {
                        return
                    }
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
                        playbookRequestCodeFor(notifId, targetTab),
                        Intent(context, MainActivity::class.java).apply {
                            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
                            if (targetTab.isNotBlank()) {
                                putExtra(MainActivity.EXTRA_OPEN_TAB, targetTab)
                            }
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
                    postedProfileAlertIds.add(notifId)
                    nm.notify(NOTIF_TAG_PROFILE_ALERT, notifId, notif)
                }
            }
        }
    }
}
