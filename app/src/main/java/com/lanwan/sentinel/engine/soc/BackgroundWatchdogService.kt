package com.lanwan.sentinel.engine.soc

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import com.lanwan.sentinel.MainActivity
import com.lanwan.sentinel.SentinelApplication
import com.lanwan.sentinel.data.OuiDatabase
import com.lanwan.sentinel.data.SecurityConfigValidator
import com.lanwan.sentinel.data.SentinelRepository
import com.lanwan.sentinel.engine.ai.AiAutoSentinelEngine
import com.lanwan.sentinel.engine.ai.AiNetworkAnalyzer
import com.lanwan.sentinel.engine.ai.OfflineRemediationEngine
import com.lanwan.sentinel.engine.dpi.NetSentinelVpnService
import com.lanwan.sentinel.engine.dpi.PacketCodec
import com.lanwan.sentinel.engine.lan.DeepNetworkForensicsEngine
import com.lanwan.sentinel.engine.lan.LocalNetworkInfoProvider
import com.lanwan.sentinel.engine.lan.PrivilegedKernelBridge
import com.lanwan.sentinel.engine.lan.UpnpIgdAuditor
import com.lanwan.sentinel.engine.lan.WifiSpectrumAnalyzer
import com.lanwan.sentinel.engine.mgmt.LanTlsPinning
import com.lanwan.sentinel.engine.vps.VpsSyncClient
import com.lanwan.sentinel.engine.wan.WanMonitorEngine
import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.MainViewModel
import kotlinx.coroutines.*
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URL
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
            var syncBundleEtag = ""
            var timedPcapStopJob: Job? = null
            val seenBlockedPacketIds = HashSet<Long>()
            val wanOutageTracker = WanOutageTracker(requiredConsecutiveFailures = 2)
            while (isActive) {
                try {
                    val snap = LocalNetworkInfoProvider.readSnapshot(applicationContext)
                    val switched = repo.updateLocalNetwork(snap)
                    if (switched) {
                        wanOutageTracker.reset()
                        syncBundleEtag = ""
                        seenBlockedPacketIds.clear()
                        timedPcapStopJob?.cancel()
                        cancelAllAlertNotifications(this@BackgroundWatchdogService)
                        notifyVpnResetIfRunning(repo)
                    }
                    var epoch = repo.currentProfileEpoch()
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
                            if (p != null && !p.host.isNullOrBlank()) "${p.host}:${p.port}" else ""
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

                        // Evaluate proactive Playbooks (NEVER silently start/restart VPN when OFF!)
                        if (!inDoze && pendingPlaybookEvents.isNotEmpty() && epoch == repo.currentProfileEpoch()) {
                            val vpnActive = repo.vpnRunning.value
                            val vpnMode = repo.vpnMode.value
                            val nowMs = System.currentTimeMillis()
                            var targetedAuditRanThisTick = false
                            var lastTargetedAuditSummary = ""
                            for (ev in pendingPlaybookEvents.distinctBy { it.triggerType to it.targetIp }) {
                                val decisions = AutomationPlaybookEngine.evaluate(
                                    playbooks = repo.playbooks.value,
                                    event = ev,
                                    vpnActive = vpnActive,
                                    vpnMode = vpnMode,
                                    nowMs = nowMs
                                )
                                for (dec in decisions) {
                                    if (epoch != repo.currentProfileEpoch()) break
                                    var persistedRuleId: String? = null
                                    if (dec.suggestedRule != null) {
                                        val r = dec.suggestedRule
                                        val added = repo.addFirewallRule(
                                            type = r.type,
                                            value = r.value,
                                            description = r.description,
                                            expectedEpoch = epoch,
                                            origin = "PLAYBOOK",
                                            expiresAtEpochMs = r.expiresAtEpochMs
                                        )
                                        if (added) {
                                            persistedRuleId = repo.rules.value.firstOrNull {
                                                it.type == r.type && it.value.equals(r.value, ignoreCase = true)
                                            }?.id
                                        }
                                    }
                                    var packWasOn = false
                                    if (dec.enablePack != null) {
                                        packWasOn = dec.enablePack in repo.activeShieldPacks.value
                                        if (!packWasOn) {
                                            repo.setShieldPackEnabled(dec.enablePack, true, expectedEpoch = epoch)
                                        }
                                    }
                                    var pcapStarted = false
                                    if (dec.actionType == PlaybookActionType.TIMED_PCAP_60S &&
                                        vpnActive &&
                                        vpnMode == VpnInspectionMode.FULL_DPI &&
                                        !repo.pcapRecording.value
                                    ) {
                                        pcapStarted = runCatching {
                                            val pcapIntent = Intent(this@BackgroundWatchdogService, NetSentinelVpnService::class.java).apply {
                                                action = NetSentinelVpnService.ACTION_TOGGLE_PCAP
                                            }
                                            startService(pcapIntent)
                                            true
                                        }.getOrDefault(false)
                                        if (pcapStarted) {
                                            val captureEpoch = epoch
                                            timedPcapStopJob?.cancel()
                                            timedPcapStopJob = scope.launch {
                                                delay(60_000L)
                                                if (repo.vpnRunning.value && repo.pcapRecording.value && captureEpoch == repo.currentProfileEpoch()) {
                                                    runCatching {
                                                        startService(
                                                            Intent(this@BackgroundWatchdogService, NetSentinelVpnService::class.java).apply {
                                                                action = NetSentinelVpnService.ACTION_TOGGLE_PCAP
                                                            }
                                                        )
                                                    }
                                                }
                                            }
                                        }
                                    }

                                    var effectiveDecision = dec
                                    if (dec.actionType == PlaybookActionType.TARGETED_DEEP_AUDIT && epoch == repo.currentProfileEpoch()) {
                                        if (!targetedAuditRanThisTick) {
                                            targetedAuditRanThisTick = true
                                            val isCellular = snap.transportType.equals("CELLULAR", ignoreCase = true)
                                            val forensicsPair = withTimeoutOrNull(12_000L) {
                                                DeepNetworkForensicsEngine.runDeepForensics(
                                                    localNet = snap,
                                                    wan = repo.wanTelemetry.value,
                                                    wifiScan = repo.wifiScan.value,
                                                    devices = repo.devices.value,
                                                    vpnRunning = vpnActive
                                                )
                                            }
                                            val upnpProbe = if (!isCellular && snap.gatewayIp.isNotBlank()) {
                                                withTimeoutOrNull(3_000L) {
                                                    UpnpIgdAuditor.auditGatewayUpnpIgd(snap.gatewayIp)
                                                }
                                            } else null
                                            if (epoch != repo.currentProfileEpoch()) break
                                            if (forensicsPair != null) {
                                                val (forensicsRes, auditedDevs) = forensicsPair
                                                if (auditedDevs.isNotEmpty()) {
                                                    repo.upsertDevices(auditedDevs, markMissingOffline = false, expectedEpoch = epoch)
                                                }
                                                repo.updateForensicsReport(forensicsRes, expectedEpoch = epoch)
                                            }
                                            val existingDeepAudit = repo.lastDeepAuditReport.value
                                            val updatedDeepAudit = if (upnpProbe != null) {
                                                existingDeepAudit?.copy(
                                                    auditedAtMs = maxOf(existingDeepAudit.auditedAtMs, upnpProbe.auditedAtMs),
                                                    upnpIgdReport = upnpProbe
                                                ) ?: DeepSystemAuditReport(
                                                    auditedAtMs = upnpProbe.auditedAtMs,
                                                    upnpIgdReport = upnpProbe
                                                )
                                            } else existingDeepAudit
                                            if (upnpProbe != null && epoch == repo.currentProfileEpoch()) {
                                                repo.updateDeepAuditReport(updatedDeepAudit, expectedEpoch = epoch)
                                            }
                                            val auditCorr = repo.recomputeCorrelation(expectedEpoch = epoch)
                                            if (epoch == repo.currentProfileEpoch()) {
                                                val matchedRouterId = repo.findMatchingRouterForCurrentNetwork()?.id.orEmpty()
                                                val auditReport = buildTargetedAuditReportStamped(
                                                    userRequest = "Playbook Audit: ${dec.playbook.name}",
                                                    localNet = snap,
                                                    wan = repo.wanTelemetry.value,
                                                    devices = repo.devices.value,
                                                    alerts = repo.alerts.value,
                                                    wifiScan = repo.wifiScan.value,
                                                    correlation = auditCorr,
                                                    forensics = repo.lastForensicsReport.value,
                                                    meshReport = repo.lastMeshReport.value,
                                                    deepAudit = updatedDeepAudit,
                                                    activePacks = repo.activeShieldPacks.value,
                                                    sessionId = repo.sessionId,
                                                    profileId = ev.profileId.ifBlank { activePid },
                                                    profileEpoch = epoch,
                                                    primaryRouterId = matchedRouterId
                                                )
                                                repo.updateFinalUserReport(auditReport, expectedEpoch = epoch)
                                                lastTargetedAuditSummary = "Kiểm toán mục tiêu hoàn tất: ${auditReport.headline} (${auditReport.foundIssues.size} vấn đề, ${auditReport.pendingRules.size} luật, ${auditReport.pendingActions.size} đề xuất)."
                                            }
                                        }
                                        if (lastTargetedAuditSummary.isNotBlank()) {
                                            effectiveDecision = dec.copy(
                                                notificationBody = "${dec.notificationBody} $lastTargetedAuditSummary".trim()
                                            )
                                        }
                                    }

                                    repo.updatePlaybook(dec.playbook.copy(lastTriggeredMs = nowMs), expectedEpoch = epoch)
                                    val runRec = AutomationPlaybookEngine.buildRunRecord(
                                        decision = effectiveDecision,
                                        event = ev,
                                        persistedRuleId = persistedRuleId,
                                        packWasAlreadyEnabled = packWasOn,
                                        pcapStarted = pcapStarted,
                                        nowMs = nowMs
                                    )
                                    repo.recordPlaybookRun(runRec, expectedEpoch = epoch)
                                    postAlertNotification(
                                        this@BackgroundWatchdogService,
                                        effectiveDecision.notificationTitle,
                                        effectiveDecision.notificationBody,
                                        playbookNotifIdFor(dec.playbook.id),
                                        expectedEpoch = epoch,
                                        notifKey = "PB_${dec.playbook.id}",
                                        targetTab = if (effectiveDecision.needsVpnPrompt) {
                                            "PROTECTION"
                                        } else if (effectiveDecision.actionType == PlaybookActionType.TARGETED_DEEP_AUDIT) {
                                            "AI_SOC"
                                        } else ""
                                    )
                                }
                            }
                        }

                        // Autonomous AI Guardian Whole-Network Observer (Important #9: includes meshReport & deepAudit)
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
                            forensics = latestForensics,
                            meshReport = meshReport,
                            deepAudit = deepAudit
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
                            val nextEtag = pullVpsSyncBundleForWatchdog(
                                repo = repo,
                                vpsCfg = vpsCfg,
                                currentEtag = syncBundleEtag,
                                expectedEpoch = epoch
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
        const val NOTIF_TLS_DRIFT = 5206
        const val NOTIF_SYSTEM_PROXY = 5207
        const val NOTIF_ARP_SPOOF = 5208
        const val NOTIF_BASELINE_ANOMALY = 5209
        const val NOTIF_PLAYBOOK_ACTION = 5210
        const val NOTIFICATION_TAB_EXTRA_KEY = MainActivity.EXTRA_OPEN_TAB
        const val ALERT_COOLDOWN_MS = 15L * 60_000L
        private val sharedNotifSeq = AtomicInteger(5600)
        private val alertNotifLock = Any()
        private val alertCooldownTracker = AlertCooldownTracker(ALERT_COOLDOWN_MS)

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

        fun detectUnexpectedSystemProxy(
            proxyHost: String? = System.getProperty("http.proxyHost"),
            proxyPort: String? = System.getProperty("http.proxyPort"),
            linkProxy: String = ""
        ): String? {
            val cleanLink = linkProxy.trim()
            if (cleanLink.isNotBlank()) return cleanLink
            val cleanHost = proxyHost?.trim().orEmpty()
            if (cleanHost.isBlank()) return null
            val cleanPort = proxyPort?.trim().orEmpty()
            return if (cleanPort.isNotBlank()) "$cleanHost:$cleanPort" else cleanHost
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
            expectedEpoch: Long
        ): String? = withContext(Dispatchers.IO) {
            if (!SecurityConfigValidator.validateHttpsUrl(vpsCfg.baseUrl, "URL VPS Sync").ok) return@withContext null
            if (!SecurityConfigValidator.validateVpsToken(vpsCfg.apiToken).ok || vpsCfg.apiToken.isBlank()) {
                return@withContext null
            }
            val base = SecurityConfigValidator.normalizeBaseUrl(vpsCfg.baseUrl)
            val sinceRev = repo.currentVpsSyncRevision()
            val urlStr = "$base/api/v1/sentinel/sync-bundle?since_revision=$sinceRev"
            runCatching {
                val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                    requestMethod = "GET"
                    instanceFollowRedirects = false
                    connectTimeout = 8_000
                    readTimeout = 15_000
                    setRequestProperty("Accept", "application/json")
                    setRequestProperty("Authorization", "Bearer ${vpsCfg.apiToken.trim()}")
                    setRequestProperty("User-Agent", "NetSentinelOS/3.0")
                    if (currentEtag.isNotBlank()) {
                        setRequestProperty("If-None-Match", currentEtag)
                    }
                }
                try {
                    val code = conn.responseCode
                    if (code == 304) return@withContext currentEtag
                    if (code == 404) {
                        val legacy = VpsSyncClient.pullFirewallPolicy(vpsCfg)
                        if (legacy.ok && expectedEpoch == repo.currentProfileEpoch()) {
                            legacy.pulledRules.forEach { r ->
                                repo.addFirewallRule(r.type, r.value, r.reason, expectedEpoch = expectedEpoch, origin = "VPS")
                            }
                        }
                        return@withContext null
                    }
                    if (code !in 200..299) return@withContext null

                    val newEtag = conn.getHeaderField("ETag").orEmpty().trim()
                    val body = conn.inputStream.use { inp ->
                        val out = ByteArrayOutputStream()
                        val buf = ByteArray(4096)
                        var total = 0
                        while (true) {
                            val r = inp.read(buf)
                            if (r <= 0) break
                            total += r
                            if (total > 256 * 1024) throw IllegalStateException("Sync bundle > 256KB")
                            out.write(buf, 0, r)
                        }
                        out.toString("UTF-8")
                    }
                    if (expectedEpoch != repo.currentProfileEpoch()) return@withContext null

                    val root = Json.parseToJsonElement(body) as? JsonObject ?: return@withContext null
                    val nextRev = root["revision"]?.jsonPrimitive?.longOrNull ?: sinceRev

                    val remoteRules = mutableListOf<FirewallRule>()
                    val policiesArr = root["policies"] as? JsonArray ?: root["rules"] as? JsonArray
                    policiesArr?.forEach { el ->
                        val obj = el as? JsonObject ?: return@forEach
                        val typeStr = obj["type"]?.jsonPrimitive?.contentOrNull?.uppercase() ?: return@forEach
                        val rType = when (typeStr) {
                            "BLOCK_DOMAIN", "DOMAIN" -> RuleType.BLOCK_DOMAIN
                            "BLOCK_IP", "IP", "CIDR" -> RuleType.BLOCK_IP
                            "BLOCK_PORT", "PORT" -> RuleType.BLOCK_PORT
                            "ALLOW_DOMAIN" -> RuleType.ALLOW_DOMAIN
                            "ALLOW_IP" -> RuleType.ALLOW_IP
                            else -> return@forEach
                        }
                        val value = obj["value"]?.jsonPrimitive?.contentOrNull?.trim().orEmpty()
                        if (value.isBlank()) return@forEach
                        val remoteId = obj["id"]?.jsonPrimitive?.contentOrNull?.trim().orEmpty()
                        val enabled = obj["enabled"]?.jsonPrimitive?.booleanOrNull ?: true
                        val reason = obj["reason"]?.jsonPrimitive?.contentOrNull?.trim().orEmpty()
                        remoteRules += FirewallRule(
                            id = remoteId.ifBlank { "vps-${rType.name}-${value.hashCode()}" },
                            type = rType,
                            value = value,
                            enabled = enabled,
                            description = reason.ifBlank { "Chính sách VPS SOC" },
                            origin = "VPS",
                            remotePolicyId = remoteId.ifBlank { "$typeStr:$value" }
                        )
                    }
                    if (policiesArr != null) {
                        repo.reconcileVpsRules(remoteRules, expectedEpoch = expectedEpoch)
                    }

                    val iocsArr = (root["fleetIocs"] as? JsonArray) ?: (root["fleet_iocs"] as? JsonArray)
                    if (iocsArr != null) {
                        val prevIds = repo.fleetIocs.value.map { it.id }.toSet()
                        val parsedIocs = iocsArr.mapNotNull { el ->
                            val obj = el as? JsonObject ?: return@mapNotNull null
                            val iocVal = obj["value"]?.jsonPrimitive?.contentOrNull?.trim().orEmpty()
                            if (iocVal.isBlank()) return@mapNotNull null
                            val iocTypeStr = obj["type"]?.jsonPrimitive?.contentOrNull?.uppercase().orEmpty()
                            val iocType = when (iocTypeStr) {
                                "BLOCK_IP", "IP", "CIDR" -> RuleType.BLOCK_IP
                                else -> RuleType.BLOCK_DOMAIN
                            }
                            if (!SentinelRepository.isValidFirewallRuleValue(iocType, iocVal)) return@mapNotNull null
                            val id = obj["id"]?.jsonPrimitive?.contentOrNull?.trim().orEmpty()
                                .ifBlank { "ioc-${iocType.name}-${iocVal.lowercase()}" }
                            val sites = (obj["sites"] as? JsonArray)
                                ?.mapNotNull { it.jsonPrimitive.contentOrNull?.trim()?.takeIf { s -> s.isNotEmpty() } }
                                ?.take(20)
                                .orEmpty()
                            val siteCount = obj["siteCount"]?.jsonPrimitive?.intOrNull
                                ?: obj["site_count"]?.jsonPrimitive?.intOrNull
                                ?: sites.size.coerceAtLeast(2)
                            val sev = obj["severity"]?.jsonPrimitive?.contentOrNull?.let { s ->
                                runCatching { AlertSeverity.valueOf(s.uppercase()) }.getOrNull()
                            } ?: AlertSeverity.HIGH
                            FleetIocNotice(
                                id = id,
                                type = iocType,
                                value = iocVal,
                                siteCount = siteCount,
                                sites = sites,
                                severity = sev,
                                lastSeenMs = (obj["lastSeenMs"] ?: obj["last_seen_ms"])?.jsonPrimitive?.longOrNull
                                    ?: System.currentTimeMillis(),
                                blockedLocally = repo.autoBlockFleetIocs.value
                            )
                        }
                        repo.updateFleetIocs(parsedIocs, syncRevision = nextRev)
                        for (ioc in parsedIocs) {
                            if (repo.autoBlockFleetIocs.value) {
                                repo.addFirewallRule(
                                    type = ioc.type,
                                    value = ioc.value,
                                    description = "[Fleet IOC] Chặn chéo chi nhánh (${ioc.siteCount} site)",
                                    expectedEpoch = expectedEpoch,
                                    origin = "VPS_IOC"
                                )
                            } else if (ioc.id !in prevIds) {
                                repo.addAlert(
                                    severity = ioc.severity,
                                    category = AlertCategory.ATTACK_INTRUSION,
                                    title = "Fleet IOC chéo chi nhánh (${ioc.siteCount} site): ${ioc.value}",
                                    detail = "VPS phát hiện mối nguy ${ioc.value} trên nhiều site — bấm Chặn ngay nếu muốn áp dụng cục bộ.",
                                    targetIp = if (ioc.type == RuleType.BLOCK_IP) ioc.value else "",
                                    expectedEpoch = expectedEpoch
                                )
                            }
                        }
                    } else if (nextRev > sinceRev) {
                        repo.updateFleetIocs(repo.fleetIocs.value, syncRevision = nextRev)
                    }
                    newEtag.ifBlank { currentEtag }
                } finally {
                    conn.disconnect()
                }
            }.getOrNull()
        }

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
                    for (id in listOf(
                        NOTIF_WAN_OUTAGE, NOTIF_ROUTER_TELNET, NOTIF_EVIL_TWIN, NOTIF_AI_GUARDIAN,
                        NOTIF_AUTOPILOT_ALERT, NOTIF_TLS_DRIFT, NOTIF_SYSTEM_PROXY,
                        NOTIF_ARP_SPOOF, NOTIF_BASELINE_ANOMALY, NOTIF_PLAYBOOK_ACTION
                    ) + (NOTIF_PLAYBOOK_ACTION..(NOTIF_PLAYBOOK_ACTION + 255))) {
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
            cooldownMs: Long = ALERT_COOLDOWN_MS,
            targetTab: String = ""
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
                    nm.notify(NOTIF_TAG_PROFILE_ALERT, notifId, notif)
                }
            }
        }
    }
}
