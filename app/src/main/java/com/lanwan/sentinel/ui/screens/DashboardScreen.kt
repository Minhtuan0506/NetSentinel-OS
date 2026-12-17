package com.lanwan.sentinel.ui.screens

import android.content.ClipData
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Undo
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.ClipEntry
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.lanwan.sentinel.engine.lan.NetworkContextManager
import com.lanwan.sentinel.engine.soc.AutonomyExecutionSupport
import com.lanwan.sentinel.model.AiAutoActionRecord
import com.lanwan.sentinel.model.AiAutonomyRuntimeStatus
import com.lanwan.sentinel.model.AiProposalStatus
import com.lanwan.sentinel.model.AiRepairProposal
import com.lanwan.sentinel.model.AiRouterAction
import com.lanwan.sentinel.model.BottleneckOrigin
import com.lanwan.sentinel.model.CommandRiskLevel
import com.lanwan.sentinel.model.DeviceCategory
import com.lanwan.sentinel.model.RiskLevel
import com.lanwan.sentinel.model.RouterCommandTarget
import com.lanwan.sentinel.model.SecurityAlert
import com.lanwan.sentinel.model.SensorCoverageItem
import com.lanwan.sentinel.model.VpnInspectionMode
import com.lanwan.sentinel.ui.MainViewModel
import com.lanwan.sentinel.ui.components.*
import com.lanwan.sentinel.ui.theme.HyperColors
import com.lanwan.sentinel.ui.theme.HyperType
import com.lanwan.sentinel.ui.theme.LocalHyperPalette
import kotlinx.coroutines.launch
import java.io.File
import java.util.Locale

object ItProAutonomyStatusFormatter {
    fun engineModeLabel(
        runtime: AiAutonomyRuntimeStatus,
        aiConfigured: Boolean,
        observerEnabled: Boolean
    ): String = when {
        !observerEnabled -> "AI Tự trị: Đang tắt"
        !aiConfigured -> "Tự trị Offline (không cần API Key)"
        runtime.engineMode == "CLOUD_HUB" -> "AI Tự trị 24/7 (Cloud Hub + Offline)"
        else -> "AI Tự trị 24/7 (Sẵn sàng Cloud + Offline)"
    }

    fun proposalSummaryBadge(pendingCount: Int, autoFixed24h: Int): String {
        val pending = pendingCount.coerceAtLeast(0)
        val fixed = autoFixed24h.coerceAtLeast(0)
        return if (pending == 0) {
            "Ổn định • $fixed tự xử lý/24h"
        } else {
            "$pending đề xuất • $fixed tự xử lý/24h"
        }
    }

    fun requiresBiometricConfirmation(proposal: AiRepairProposal, bioLock: Boolean): Boolean =
        bioLock && (proposal.isHighImpact || proposal.requiresBiometric)

    fun isUndoableAction(action: AiAutoActionRecord): Boolean =
        !action.undone && AutonomyExecutionSupport.isUndoableToken(action.undoToken)
}

@Composable
fun DashboardScreen(
    vm: MainViewModel,
    onToggleVpnRequest: () -> Unit,
    onShareFile: (String) -> Unit,
    onNavigateTab: (MainNavTab) -> Unit,
    onSelectDevice: (String) -> Unit,
    onInstallApk: (File) -> Unit,
    onAnalyzeAlertWithAi: (SecurityAlert) -> Unit,
    onOpenPacketsSubTab: () -> Unit = {},
    onOpenWanSubTab: () -> Unit = { onNavigateTab(MainNavTab.WAN_TOOLS) },
    onOpenAiHubSettings: () -> Unit = { onNavigateTab(MainNavTab.AI_SOC) },
    onRequestBiometricGate: (reason: String, onAuthenticated: () -> Unit) -> Unit = { _, run -> run() },
    onToggleVpnModeRequest: (VpnInspectionMode) -> Unit = { _ -> onToggleVpnRequest() },
    onOpenModemBrowser: (String) -> Unit = { _ -> onNavigateTab(MainNavTab.BROWSER) }
) {
    val activeProfileId by vm.repo.activeProfileId.collectAsStateWithLifecycle()
    val alerts by vm.repo.alerts.collectAsStateWithLifecycle()
    val fleetIocs by vm.fleetIocs.collectAsStateWithLifecycle()
    val aiBusy by vm.aiBusy.collectAsStateWithLifecycle()
    val recentAlerts = remember(alerts) { alerts.take(5) }
    var pendingHighRiskRouterAction by remember(activeProfileId) { mutableStateOf<AiRouterAction?>(null) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 108.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item(key = "crash_and_ota") {
            DashboardCrashAndOtaSection(vm = vm, onInstallApk = onInstallApk)
        }

        item(key = "hero_card") {
            DashboardHeroCard(vm = vm)
        }

        item(key = "autonomy_status") {
            ItProAutonomyStatusCard(
                vm = vm,
                onToggleVpnRequest = onToggleVpnModeRequest,
                onOpenModemBrowser = onOpenModemBrowser,
                onRequestBiometricGate = onRequestBiometricGate
            )
        }

        item(key = "ai_guardian") {
            DashboardAiGuardianSection(
                vm = vm,
                onNavigateTab = onNavigateTab,
                onOpenAiHubSettings = onOpenAiHubSettings,
                onPromptHighImpactAction = { pendingHighRiskRouterAction = it },
                onRequestBiometricGate = onRequestBiometricGate
            )
        }

        item(key = "deep_audit") {
            DashboardDeepAuditSection(vm = vm)
        }

        item(key = "deep_forensics") {
            DashboardForensicsSection(vm = vm)
        }

        item(key = "mesh_inventory") {
            DashboardMeshInventorySection(vm = vm)
        }

        item(key = "control_center") {
            DashboardControlCenterSection(
                vm = vm,
                onToggleVpnRequest = onToggleVpnRequest,
                onOpenAiHubSettings = onOpenAiHubSettings
            )
        }

        item(key = "topology_and_correlation") {
            DashboardTopologyAndCorrelationSection(
                vm = vm,
                onSelectDevice = onSelectDevice,
                onShareFile = onShareFile
            )
        }

        item(key = "traffic_telemetry") {
            DashboardTrafficSection(vm = vm)
        }

        item(key = "infra_wan_bento") {
            DashboardBentoSummaryRow(
                vm = vm,
                onNavigateTab = onNavigateTab,
                onOpenWanSubTab = onOpenWanSubTab
            )
        }

        if (fleetIocs.isNotEmpty()) {
            item(key = "fleet_iocs_strip") {
                DashboardFleetIocCard(vm = vm)
            }
        }

        item(key = "alerts_header") {
            HyperSectionTitle(
                title = "Cảnh báo An ninh mới nhất (${alerts.size})",
                actionText = "Xem tất cả",
                onAction = onOpenPacketsSubTab
            )
        }

        if (recentAlerts.isEmpty()) {
            item(key = "alerts_empty") {
                DashboardEmptyAlertsCard()
            }
        } else {
            items(recentAlerts, key = { it.id }, contentType = { "dashboard_alert" }) { alert ->
                DashboardAlertItemCard(
                    alert = alert,
                    aiBusy = aiBusy,
                    onAnalyze = { onAnalyzeAlertWithAi(alert) }
                )
            }
        }
    }

    pendingHighRiskRouterAction?.let { act ->
        val routers by vm.repo.routers.collectAsStateWithLifecycle()
        val localNet by vm.repo.localNetwork.collectAsStateWithLifecycle()
        val bioLock by vm.repo.biometricLockEnabled.collectAsStateWithLifecycle()
        val matchedRouter = remember(routers, localNet, activeProfileId) {
            vm.repo.findMatchingRouterForCurrentNetwork()
        }
        val targetLabel = matchedRouter?.let { "${it.name} (${it.urlOrHost})" }
            ?: localNet.gatewayIp.ifBlank { act.target.labelVi }
        AiRouterActionHighImpactDialog(
            action = act,
            targetRouterLabel = targetLabel,
            onConfirm = {
                pendingHighRiskRouterAction = null
                val run = { vm.executeAiRouterAction(act) }
                if (bioLock && act.target != RouterCommandTarget.LOCAL_DPI_RULE) {
                    onRequestBiometricGate("Xác thực chạy lệnh Router: ${act.description}", run)
                } else {
                    run()
                }
            },
            onDismiss = {
                pendingHighRiskRouterAction = null
                vm.postToast("Đã hủy lệnh Router tác động cao: ${act.description}")
            }
        )
    }
}

@Composable
private fun DashboardCrashAndOtaSection(
    vm: MainViewModel,
    onInstallApk: (File) -> Unit
) {
    val p = LocalHyperPalette.current
    val clipboard = LocalClipboard.current
    val clipScope = rememberCoroutineScope()
    val lastCrashLog by vm.lastCrashReport.collectAsStateWithLifecycle()
    val otaUpdate by vm.otaUpdateInfo.collectAsStateWithLifecycle()
    val otaBusy by vm.otaBusy.collectAsStateWithLifecycle()
    val otaDownloading by vm.otaDownloading.collectAsStateWithLifecycle()
    val otaProgress by vm.otaDownloadProgress.collectAsStateWithLifecycle()
    val vpsConfig by vm.repo.vpsConfig.collectAsStateWithLifecycle()

    if (lastCrashLog == null && otaUpdate == null) return

    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        lastCrashLog?.let { crashText ->
            HyperCard(padding = 14.dp) {
                Text(
                    "CrashGuard: Ghi nhận sự cố phiên trước",
                    color = p.crimsonInk,
                    fontWeight = FontWeight.Bold,
                    fontSize = 14.sp
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    crashText.take(320),
                    color = p.textSecondary,
                    style = HyperType.codeMono,
                    fontSize = 10.sp,
                    maxLines = 5
                )
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    HyperTonalButton(
                        text = "Copy Crash Log",
                        icon = Icons.Rounded.ContentCopy,
                        compact = true,
                        accentColor = HyperColors.HyperCrimson,
                        modifier = Modifier.weight(1f),
                        onClick = {
                            clipScope.launch {
                                clipboard.setClipEntry(ClipEntry(ClipData.newPlainText("NetSentinel CrashLog", crashText)))
                            }
                            vm.postToast("Đã copy Crash Log vào Clipboard")
                        }
                    )
                    HyperOutlineButton(
                        text = "Ẩn báo cáo",
                        compact = true,
                        modifier = Modifier.weight(1f),
                        onClick = { vm.dismissLastCrashReport() }
                    )
                }
            }
        }

        otaUpdate?.let { upd ->
            HyperCard(padding = 14.dp) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        HyperBadge("Cập nhật Online v${upd.versionName}", HyperColors.HyperBlue)
                        Spacer(Modifier.height(4.dp))
                        Text(
                            upd.releaseNotes.ifBlank {
                                val host = NetworkContextManager.extractHost(vpsConfig.baseUrl).ifBlank { "soc.tuannguyenminh.com" }
                                "Có phiên bản mới từ $host"
                            },
                            color = p.textSecondary,
                            fontSize = 12.sp,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Spacer(Modifier.width(10.dp))
                    HyperPrimaryButton(
                        text = when {
                            !otaDownloading -> "Cập nhật"
                            otaProgress < 0f -> "Đang tải..."
                            else -> "${(otaProgress * 100).toInt()}%"
                        },
                        icon = Icons.Rounded.SystemUpdateAlt,
                        compact = true,
                        enabled = !otaBusy && !otaDownloading,
                        onClick = { vm.downloadAndInstallOta(onInstallApk) }
                    )
                }
                if (otaDownloading) {
                    Spacer(Modifier.height(8.dp))
                    if (otaProgress < 0f) {
                        LinearProgressIndicator(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(6.dp)
                                .clip(RoundedCornerShape(50))
                        )
                    } else {
                        LinearProgressIndicator(
                            progress = { otaProgress.coerceIn(0f, 1f) },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(6.dp)
                                .clip(RoundedCornerShape(50))
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ScoreArcGauge(
    score: Int,
    modifier: Modifier = Modifier
) {
    val sweepState = animateFloatAsState(
        targetValue = 270f * (score.coerceIn(0, 100) / 100f),
        animationSpec = tween(700),
        label = "dashboardHeroScoreSweep"
    )
    Box(
        modifier = modifier.size(86.dp),
        contentAlignment = Alignment.Center
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            drawArc(
                color = Color.White.copy(alpha = 0.22f),
                startAngle = 135f,
                sweepAngle = 270f,
                useCenter = false,
                style = Stroke(width = 16f, cap = StrokeCap.Round)
            )
            drawArc(
                color = Color.White,
                startAngle = 135f,
                sweepAngle = sweepState.value,
                useCenter = false,
                style = Stroke(width = 16f, cap = StrokeCap.Round)
            )
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(
                text = "$score",
                style = HyperType.metricHero,
                color = Color.White,
                fontWeight = FontWeight.ExtraBold
            )
            Text(
                text = "SOC",
                color = Color.White.copy(alpha = 0.85f),
                fontWeight = FontWeight.Bold,
                fontSize = 10.sp
            )
        }
    }
}

@Composable
private fun DashboardHeroCard(
    vm: MainViewModel
) {
    val devices by vm.repo.devices.collectAsStateWithLifecycle()
    val alerts by vm.repo.alerts.collectAsStateWithLifecycle()
    val vpnRunning by vm.repo.vpnRunning.collectAsStateWithLifecycle()
    val wifiScan by vm.repo.wifiScan.collectAsStateWithLifecycle()
    val correlation by vm.repo.correlationReport.collectAsStateWithLifecycle()
    val sites by vm.repo.sites.collectAsStateWithLifecycle()
    val activeSiteId by vm.repo.activeSiteId.collectAsStateWithLifecycle()
    val localNet by vm.repo.localNetwork.collectAsStateWithLifecycle()
    val fullSweepBusy by vm.fullSweepBusy.collectAsStateWithLifecycle()
    val fullSweepStatus by vm.fullSweepStatus.collectAsStateWithLifecycle()
    val aiAutoObserver by vm.repo.aiAutoObserver.collectAsStateWithLifecycle()
    val p = LocalHyperPalette.current

    val securityScore = remember(devices, alerts, vpnRunning, wifiScan, correlation) {
        minOf(vm.repo.computeSecurityScore(), correlation.healthScore)
    }
    val activeSite = remember(sites, activeSiteId) { sites.firstOrNull { it.id == activeSiteId } }
    val onlineCount = remember(devices) { devices.count { it.isOnline } }
    val rogueCount = remember(devices) { devices.count { it.isOnline && !it.isTrusted } }
    val riskyCount = remember(devices) { devices.count { it.riskLevel == RiskLevel.HIGH || it.riskLevel == RiskLevel.CRITICAL } }

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(28.dp)),
        shape = RoundedCornerShape(28.dp),
        shadowElevation = if (p.isDark) 4.dp else 10.dp
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(HyperColors.heroGradient(securityScore))
                .padding(18.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(16.dp)
            ) {
                ScoreArcGauge(score = securityScore)

                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        text = when {
                            securityScore >= 85 -> "Hệ thống LAN/WAN An toàn"
                            securityScore >= 60 -> "Cần kiểm tra Cảnh báo"
                            else -> "Phát hiện Rủi ro Cao!"
                        },
                        color = Color.White,
                        fontWeight = FontWeight.ExtraBold,
                        fontSize = 17.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = if (localNet.isConnected) {
                            "${localNet.transportType} • ${localNet.subnetCidr.ifBlank { localNet.localIp }} • GW ${localNet.gatewayIp}"
                        } else "Chưa phát hiện kết nối LAN",
                        color = Color.White.copy(alpha = 0.88f),
                        style = HyperType.codeMono,
                        fontSize = 11.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState())
                            .padding(top = 4.dp)
                    ) {
                        HyperBadge("$onlineCount Online", Color.White, onDarkSurface = true)
                        HyperBadge("${wifiScan.accessPoints.size} AP", Color.White, onDarkSurface = true)
                        if (activeSite != null) {
                            HyperBadge(activeSite.name, Color.White, onDarkSurface = true)
                        } else if (rogueCount > 0) {
                            HyperBadge("$rogueCount Lạ!", Color.White, onDarkSurface = true)
                        } else if (riskyCount > 0) {
                            HyperBadge("$riskyCount Lỗ hổng", Color.White, onDarkSurface = true)
                        }
                    }
                }
            }

            Spacer(Modifier.height(14.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Button(
                    onClick = { vm.runFull360SweepAndAiObserve(triggerAi = true) },
                    enabled = !fullSweepBusy,
                    modifier = Modifier
                        .weight(1.25f)
                        .heightIn(min = 48.dp),
                    shape = RoundedCornerShape(15.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = Color.White,
                        contentColor = Color(0xFF0A47C4),
                        disabledContainerColor = Color.White.copy(alpha = 0.7f),
                        disabledContentColor = Color(0xFF0A47C4)
                    ),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                    elevation = ButtonDefaults.buttonElevation(0.dp, 0.dp)
                ) {
                    HyperAnimatedScanIcon(
                        scanning = fullSweepBusy,
                        icon = Icons.Rounded.AutoAwesome,
                        tint = Color(0xFF0A47C4),
                        size = 18.dp
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = if (fullSweepBusy) "Đang quét 360°..." else "Quét 360° + AI",
                        fontWeight = FontWeight.Bold,
                        fontSize = 13.sp,
                        maxLines = 1,
                        softWrap = false,
                        overflow = TextOverflow.Ellipsis
                    )
                }

                OutlinedButton(
                    onClick = { vm.toggleAiAutoObserver(!aiAutoObserver.enabled) },
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = 48.dp),
                    shape = RoundedCornerShape(15.dp),
                    border = BorderStroke(1.2.dp, Color.White.copy(alpha = 0.65f)),
                    colors = ButtonDefaults.outlinedButtonColors(
                        containerColor = if (aiAutoObserver.enabled) Color.White.copy(alpha = 0.22f) else Color.Transparent,
                        contentColor = Color.White
                    ),
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                ) {
                    Icon(
                        if (aiAutoObserver.enabled) Icons.Rounded.Visibility else Icons.Rounded.VisibilityOff,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(Modifier.width(5.dp))
                    Text(
                        text = if (aiAutoObserver.enabled) "AI Tự động: BẬT" else "AI Tự động",
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 12.sp,
                        maxLines = 1,
                        softWrap = false,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            if (fullSweepBusy) {
                Spacer(Modifier.height(10.dp))
                Text(
                    text = fullSweepStatus,
                    color = Color.White.copy(alpha = 0.92f),
                    fontSize = 11.5.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(Modifier.height(5.dp))
                LinearProgressIndicator(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(5.dp)
                        .clip(RoundedCornerShape(50)),
                    color = Color.White,
                    trackColor = Color.White.copy(alpha = 0.25f)
                )
            }
        }
    }
}

@Composable
private fun DashboardAiGuardianSection(
    vm: MainViewModel,
    onNavigateTab: (MainNavTab) -> Unit,
    onOpenAiHubSettings: () -> Unit,
    onPromptHighImpactAction: (AiRouterAction) -> Unit,
    onRequestBiometricGate: (reason: String, onAuthenticated: () -> Unit) -> Unit
) {
    val p = LocalHyperPalette.current
    val aiConfig by vm.repo.aiConfig.collectAsStateWithLifecycle()
    val aiHubConfig by vm.aiHubConfig.collectAsStateWithLifecycle()
    val aiReady = aiHubConfig.isConfigured || aiConfig.isConfigured
    val aiAutoObserver by vm.repo.aiAutoObserver.collectAsStateWithLifecycle()
    val aiVerdict by vm.repo.aiExecutiveVerdict.collectAsStateWithLifecycle()
    val sensorCoverage by vm.repo.sensorCoverage.collectAsStateWithLifecycle()
    val routers by vm.repo.routers.collectAsStateWithLifecycle()
    val localNet by vm.repo.localNetwork.collectAsStateWithLifecycle()
    val activeProfileId by vm.repo.activeProfileId.collectAsStateWithLifecycle()
    val routerActionBusy by vm.routerActionBusy.collectAsStateWithLifecycle()
    val fullSweepBusy by vm.fullSweepBusy.collectAsStateWithLifecycle()
    val bioLock by vm.repo.biometricLockEnabled.collectAsStateWithLifecycle()
    val vpnRunning by vm.repo.vpnRunning.collectAsStateWithLifecycle()
    val vpnMode by vm.repo.vpnMode.collectAsStateWithLifecycle()
    val streamingAiText by vm.streamingAiText.collectAsStateWithLifecycle()

    val activeSensors = remember(sensorCoverage) { sensorCoverage.count { it.active } }

    HyperCard(padding = 15.dp) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.weight(1f)
            ) {
                Box(
                    modifier = Modifier
                        .size(34.dp)
                        .clip(CircleShape)
                        .background(HyperColors.HyperIndigo.copy(alpha = 0.14f)),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        Icons.Rounded.Psychology,
                        contentDescription = null,
                        tint = HyperColors.HyperIndigo,
                        modifier = Modifier.size(19.dp)
                    )
                }
                Column {
                    Text(
                        "AI Guardian 24/7",
                        color = p.textPrimary,
                        fontWeight = FontWeight.Bold,
                        fontSize = 14.5.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = "Phủ cảm biến: $activeSensors/${sensorCoverage.size.coerceAtLeast(10)} tầng" +
                            if (aiAutoObserver.enabled) " • Tự động ${aiAutoObserver.cooldownMinutes}p" else " • Thủ công",
                        color = p.textSecondary,
                        fontSize = 11.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
            HyperBadge(
                text = when {
                    aiAutoObserver.enabled && !aiReady -> "Tự trị Offline"
                    aiAutoObserver.enabled -> "AUTO LIVE"
                    !aiReady -> "Offline sẵn sàng"
                    else -> "Sẵn sàng"
                },
                color = when {
                    aiAutoObserver.enabled -> HyperColors.HyperEmerald
                    !aiReady -> HyperColors.HyperBlue
                    else -> HyperColors.HyperIndigo
                }
            )
        }

        if (sensorCoverage.isNotEmpty()) {
            Spacer(Modifier.height(10.dp))
            SensorCoverageRow(items = sensorCoverage)
        }

        if (streamingAiText.isNotBlank() && fullSweepBusy) {
            Spacer(Modifier.height(8.dp))
            Text(
                text = streamingAiText.takeLast(240),
                style = HyperType.codeMono,
                color = p.blueInk,
                fontSize = 10.5.sp,
                maxLines = 3,
                overflow = TextOverflow.Ellipsis
            )
        }

        Spacer(Modifier.height(10.dp))

        val verdict = aiVerdict
        if (verdict != null && verdict.headline.isNotBlank()) {
            val vc = severityColor(verdict.severity)
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(16.dp))
                    .background(vc.copy(alpha = if (p.isDark) 0.16f else 0.08f))
                    .border(1.dp, vc.copy(alpha = 0.28f), RoundedCornerShape(16.dp))
                    .padding(12.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    HyperBadge("AI: ${verdict.severity.labelVi}", vc)
                    Text(
                        text = "${formatTimestamp(verdict.generatedAtMs)} • ${verdict.modelUsed.take(18)}",
                        color = p.textMuted,
                        style = HyperType.codeMono,
                        fontSize = 10.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Spacer(Modifier.height(6.dp))
                Text(
                    text = verdict.headline,
                    color = p.textPrimary,
                    fontWeight = FontWeight.Bold,
                    fontSize = 13.5.sp
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "Ưu tiên #1: ${verdict.immediateAction}",
                    color = p.blueInk,
                    fontWeight = FontWeight.SemiBold,
                    fontSize = 12.sp
                )
                if (verdict.suggestedRouterActions.isNotEmpty()) {
                    Spacer(Modifier.height(8.dp))
                    val hasMatchingRouter = remember(routers, localNet, activeProfileId) {
                        vm.repo.findMatchingRouterForCurrentNetwork() != null
                    }
                    val executableVerdictActions = remember(verdict.suggestedRouterActions) {
                        verdict.suggestedRouterActions
                            .filter { it.riskLevel != CommandRiskLevel.BLOCKED }
                            .take(2)
                    }
                    executableVerdictActions.forEach { act ->
                        val canRun = act.target == RouterCommandTarget.LOCAL_DPI_RULE || hasMatchingRouter
                        val identityValid = vm.isValidCurrentExecutionIdentity(act)
                        HyperPrimaryButton(
                            text = if (!identityValid) "Phiên cũ — quét lại để chạy" else "Chạy Router: ${act.description}",
                            icon = Icons.Rounded.PlayArrow,
                            accentColor = if (act.riskLevel == CommandRiskLevel.HIGH_IMPACT) Color(0xFFFF6B00) else HyperColors.HyperIndigo,
                            compact = true,
                            maxLines = 2,
                            enabled = !routerActionBusy && identityValid,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = 4.dp),
                            onClick = {
                                if (!canRun) {
                                    vm.postToast("Chưa có tài khoản Router cho mạng hiện tại — thêm trong Thiết bị -> Router & Site.")
                                    return@HyperPrimaryButton
                                }
                                if (act.riskLevel == CommandRiskLevel.HIGH_IMPACT) {
                                    onPromptHighImpactAction(act)
                                } else {
                                    val run = { vm.executeAiRouterAction(act) }
                                    if (bioLock && act.target != RouterCommandTarget.LOCAL_DPI_RULE) {
                                        onRequestBiometricGate("Xác thực chạy lệnh Router: ${act.description}", run)
                                    } else {
                                        run()
                                    }
                                }
                            }
                        )
                    }
                    if (!hasMatchingRouter && executableVerdictActions.any { it.target != RouterCommandTarget.LOCAL_DPI_RULE }) {
                        Text(
                            text = "Chưa có tài khoản Router cho mạng hiện tại — thêm trong Thiết bị -> Router & Site để chạy trực tiếp.",
                            color = p.amberInk,
                            fontSize = 11.sp,
                            modifier = Modifier.padding(top = 4.dp)
                        )
                    }
                }
                if (verdict.suggestedRules.isNotEmpty()) {
                    Spacer(Modifier.height(8.dp))
                    verdict.suggestedRules.take(2).forEach { rule ->
                        HyperTonalButton(
                            text = "Áp dụng chặn ${rule.value}",
                            icon = Icons.Rounded.GppGood,
                            accentColor = HyperColors.HyperCrimson,
                            compact = true,
                            maxLines = 2,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = 4.dp),
                            onClick = {
                                val ok = vm.repo.addFirewallRule(rule.type, rule.value, "[AI Guardian] ${rule.reason}")
                                val fb = ConsumerTextFormatter.evaluateFirewallRuleFeedback(
                                    ruleType = rule.type,
                                    ruleValue = rule.value,
                                    added = ok,
                                    vpnRunning = vpnRunning,
                                    vpnMode = vpnMode
                                )
                                vm.postToast(fb.message)
                            }
                        )
                    }
                }
            }
            Spacer(Modifier.height(10.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                HyperTonalButton(
                    text = "Xem chi tiết AI SOC",
                    icon = Icons.Rounded.Forum,
                    compact = true,
                    accentColor = HyperColors.HyperIndigo,
                    modifier = Modifier.weight(1f),
                    onClick = { onNavigateTab(MainNavTab.AI_SOC) }
                )
                HyperOutlineButton(
                    text = "Quan sát lại",
                    icon = Icons.Rounded.Refresh,
                    compact = true,
                    enabled = !fullSweepBusy,
                    modifier = Modifier.weight(0.85f),
                    onClick = { vm.runFull360SweepAndAiObserve(triggerAi = true) }
                )
            }
        } else {
            Text(
                text = if (aiReady) {
                    "Bấm 'Quét 360° + AI' để gom toàn bộ dữ liệu LAN, Wi-Fi RF, DPI, Router & WAN cho AI kết luận tức thì và bật cảnh báo tự động."
                } else {
                    "Tự trị Offline 24/7 hoạt động không cần API Key. Có thể thêm API Key (${aiConfig.baseUrl.ifBlank { "https://9r.nobihome.vn/v1" }}) để kết hợp thêm AI Cloud Hub."
                },
                color = p.textSecondary,
                fontSize = 12.sp,
                lineHeight = 17.sp
            )
            Spacer(Modifier.height(10.dp))
            if (aiReady) {
                HyperPrimaryButton(
                    text = "Chạy AI Quan sát Toàn mạng ngay",
                    icon = Icons.Rounded.AutoAwesome,
                    accentColor = HyperColors.HyperIndigo,
                    compact = true,
                    enabled = !fullSweepBusy,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = { vm.runFull360SweepAndAiObserve(triggerAi = true) }
                )
            } else {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    HyperPrimaryButton(
                        text = "Chạy Tự trị Offline",
                        icon = Icons.Rounded.AutoAwesome,
                        accentColor = HyperColors.HyperEmerald,
                        compact = true,
                        maxLines = 2,
                        enabled = !fullSweepBusy,
                        modifier = Modifier.weight(1f),
                        onClick = { vm.runAutonomousCycleNow() }
                    )
                    HyperOutlineButton(
                        text = "Cài API Key",
                        icon = Icons.Rounded.Key,
                        accentColor = HyperColors.HyperIndigo,
                        compact = true,
                        onClick = onOpenAiHubSettings
                    )
                }
            }
        }
    }
}

@Composable
internal fun ItProAutonomyStatusCard(
    vm: MainViewModel,
    onToggleVpnRequest: (VpnInspectionMode) -> Unit,
    onOpenModemBrowser: (String) -> Unit,
    onRequestBiometricGate: (reason: String, onAuthenticated: () -> Unit) -> Unit,
    maxAutoActions: Int = 2,
    showObserverSwitch: Boolean = true
) {
    val p = LocalHyperPalette.current
    val runtime by vm.autonomyRuntimeStatus.collectAsStateWithLifecycle()
    val aiProposals by vm.aiProposals.collectAsStateWithLifecycle()
    val aiAutoActions by vm.aiAutoActions.collectAsStateWithLifecycle()
    val aiAutoObserver by vm.repo.aiAutoObserver.collectAsStateWithLifecycle()
    val bioLock by vm.repo.biometricLockEnabled.collectAsStateWithLifecycle()
    val aiConfig by vm.repo.aiConfig.collectAsStateWithLifecycle()
    val aiHubConfig by vm.aiHubConfig.collectAsStateWithLifecycle()

    val aiConfigured = aiHubConfig.isConfigured || aiConfig.isConfigured
    val pendingProposals = remember(aiProposals) {
        aiProposals.filter { it.status == AiProposalStatus.PENDING }
    }
    val recentActions = remember(aiAutoActions, maxAutoActions) {
        aiAutoActions.take(maxAutoActions.coerceAtLeast(0))
    }
    val modeLabel = ItProAutonomyStatusFormatter.engineModeLabel(
        runtime = runtime,
        aiConfigured = aiConfigured,
        observerEnabled = aiAutoObserver.enabled
    )
    val summaryBadge = ItProAutonomyStatusFormatter.proposalSummaryBadge(
        pendingCount = pendingProposals.size,
        autoFixed24h = runtime.autoFixedCount24h
    )

    HyperCard(padding = 15.dp) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.weight(1f)
            ) {
                Box(
                    modifier = Modifier
                        .size(34.dp)
                        .clip(CircleShape)
                        .background(
                            if (aiAutoObserver.enabled) HyperColors.HyperEmerald.copy(alpha = 0.14f)
                            else p.surfaceSubtle
                        ),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = Icons.Rounded.AutoAwesome,
                        contentDescription = null,
                        tint = if (aiAutoObserver.enabled) p.emeraldInk else p.textMuted,
                        modifier = Modifier.size(18.dp)
                    )
                }
                Column {
                    Text(
                        text = "AI Tự trị 24/7 • NOC",
                        color = p.textPrimary,
                        fontWeight = FontWeight.Bold,
                        fontSize = 14.5.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = modeLabel,
                        color = if (aiAutoObserver.enabled) p.emeraldInk else p.textSecondary,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 11.5.sp,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
            if (showObserverSwitch) {
                Spacer(Modifier.width(8.dp))
                Switch(
                    checked = aiAutoObserver.enabled,
                    onCheckedChange = { vm.toggleAiAutoObserver(it) }
                )
            }
        }

        Spacer(Modifier.height(8.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            HyperBadge(
                text = summaryBadge,
                color = if (pendingProposals.isNotEmpty()) HyperColors.HyperAmber else HyperColors.HyperEmerald,
                modifier = Modifier.weight(1f, fill = false)
            )
            Spacer(Modifier.width(8.dp))
            HyperTonalButton(
                text = if (runtime.runningCycle) "Đang chạy AI..." else "Chạy chu kỳ AI",
                icon = Icons.Rounded.PlayArrow,
                accentColor = HyperColors.HyperIndigo,
                compact = true,
                enabled = !runtime.runningCycle,
                onClick = { vm.runAutonomousCycleNow() }
            )
        }

        if (runtime.runningCycle) {
            Spacer(Modifier.height(6.dp))
            Text(
                text = runtime.stageLabelVi,
                color = p.blueInk,
                fontSize = 11.5.sp,
                fontWeight = FontWeight.Medium
            )
            Spacer(Modifier.height(4.dp))
            LinearProgressIndicator(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(4.dp)
                    .clip(RoundedCornerShape(50))
            )
        } else if (runtime.lastSummaryVi.isNotBlank()) {
            Spacer(Modifier.height(6.dp))
            Text(
                text = runtime.lastSummaryVi,
                color = p.textSecondary,
                fontSize = 11.5.sp,
                lineHeight = 16.sp,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }

        if (pendingProposals.isNotEmpty()) {
            Spacer(Modifier.height(10.dp))
            HorizontalDivider(color = p.border)
            Spacer(Modifier.height(8.dp))
            Text(
                text = "Đề xuất AI chờ duyệt (${pendingProposals.size})",
                color = p.textPrimary,
                fontWeight = FontWeight.Bold,
                fontSize = 13.sp
            )
            Spacer(Modifier.height(6.dp))
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                pendingProposals.forEach { proposal ->
                    key(proposal.id) {
                        ItProProposalRow(
                            proposal = proposal,
                            onApprove = {
                                val runApprove = {
                                    vm.approveRepairProposal(proposal, onToggleVpnRequest, onOpenModemBrowser)
                                }
                                if (ItProAutonomyStatusFormatter.requiresBiometricConfirmation(proposal, bioLock)) {
                                    onRequestBiometricGate(
                                        "Xác nhận thao tác quan trọng: ${proposal.titleVi}",
                                        runApprove
                                    )
                                } else {
                                    runApprove()
                                }
                            },
                            onSecondary = { vm.secondaryActionRepairProposal(proposal) },
                            onDismiss = { vm.dismissRepairProposal(proposal.id) }
                        )
                    }
                }
            }
        }

        if (recentActions.isNotEmpty()) {
            Spacer(Modifier.height(10.dp))
            HorizontalDivider(color = p.border)
            Spacer(Modifier.height(8.dp))
            Text(
                text = "AI đã tự xử lý gần đây (${aiAutoActions.size})",
                color = p.textPrimary,
                fontWeight = FontWeight.Bold,
                fontSize = 13.sp
            )
            Spacer(Modifier.height(6.dp))
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                recentActions.forEach { action ->
                    key(action.id) {
                        ItProAutoActionRow(
                            action = action,
                            onUndo = { vm.undoAutoAction(action.id) }
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ItProProposalRow(
    proposal: AiRepairProposal,
    onApprove: () -> Unit,
    onSecondary: () -> Unit,
    onDismiss: () -> Unit
) {
    val p = LocalHyperPalette.current
    val sevColor = severityColor(proposal.severity)
    val hasSecondary = proposal.secondaryLabelVi.isNotBlank()
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(p.surfaceSubtle)
            .border(1.dp, sevColor.copy(alpha = 0.35f), RoundedCornerShape(14.dp))
            .padding(11.dp),
        verticalArrangement = Arrangement.spacedBy(5.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Box(Modifier.size(8.dp).clip(CircleShape).background(sevColor))
            Text(
                text = proposal.titleVi,
                color = p.textPrimary,
                fontWeight = FontWeight.Bold,
                fontSize = 13.sp,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
            if (proposal.isHighImpact || proposal.requiresBiometric) {
                HyperBadge("HIGH_IMPACT", HyperColors.HyperAmber)
            }
        }
        if (proposal.reasonVi.isNotBlank()) {
            Text(
                text = proposal.reasonVi,
                color = p.textSecondary,
                fontSize = 11.5.sp,
                lineHeight = 16.sp,
                maxLines = 3,
                overflow = TextOverflow.Ellipsis
            )
        }
        if (proposal.impactVi.isNotBlank()) {
            Text(
                text = "⚠ ${proposal.impactVi}",
                color = if (proposal.isHighImpact) p.crimsonInk else p.amberInk,
                fontSize = 11.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            HyperPrimaryButton(
                text = proposal.actionLabelVi.ifBlank { "Duyệt" },
                accentColor = if (proposal.isHighImpact) HyperColors.HyperAmber else HyperColors.HyperBlue,
                compact = true,
                maxLines = 2,
                modifier = Modifier.weight(1f),
                onClick = onApprove
            )
            if (hasSecondary) {
                HyperTonalButton(
                    text = proposal.secondaryLabelVi,
                    accentColor = HyperColors.HyperEmerald,
                    compact = true,
                    maxLines = 2,
                    modifier = Modifier.weight(1f),
                    onClick = onSecondary
                )
            } else {
                HyperOutlineButton(
                    text = proposal.dismissLabelVi.ifBlank { "Bỏ qua" },
                    compact = true,
                    onClick = onDismiss
                )
            }
        }
        if (hasSecondary) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                TextButton(
                    onClick = onDismiss,
                    modifier = Modifier.defaultMinSize(minWidth = 48.dp, minHeight = 48.dp)
                ) {
                    Text(proposal.dismissLabelVi.ifBlank { "Bỏ qua" }, color = p.textSecondary, fontSize = 12.sp)
                }
            }
        }
    }
}

@Composable
private fun ItProAutoActionRow(
    action: AiAutoActionRecord,
    onUndo: () -> Unit
) {
    val p = LocalHyperPalette.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(p.surfaceSubtle)
            .padding(10.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = action.titleVi,
                color = p.textPrimary,
                fontWeight = FontWeight.SemiBold,
                fontSize = 12.5.sp,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
            val detail = buildString {
                if (action.detailVi.isNotBlank()) {
                    append(action.detailVi)
                    append(" • ")
                }
                append(formatTimestamp(action.timestampMs))
            }
            Text(
                text = detail,
                color = p.textSecondary,
                fontSize = 11.sp,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }
        Spacer(Modifier.width(8.dp))
        when {
            ItProAutonomyStatusFormatter.isUndoableAction(action) -> {
                HyperTonalButton(
                    text = "Hoàn tác",
                    icon = Icons.AutoMirrored.Rounded.Undo,
                    accentColor = HyperColors.HyperAmber,
                    compact = true,
                    onClick = onUndo
                )
            }
            action.undone -> HyperBadge("Đã hoàn tác", p.textMuted)
            else -> HyperBadge(
                if (action.verifiedOk) "Đã xác minh" else "Hoàn tất",
                if (action.verifiedOk) HyperColors.HyperEmerald else p.textMuted
            )
        }
    }
}

@Composable
private fun DashboardDeepAuditSection(vm: MainViewModel) {
    val p = LocalHyperPalette.current
    val deepAudit by vm.repo.lastDeepAuditReport.collectAsStateWithLifecycle()
    val deepAuditBusy by vm.deepAuditBusy.collectAsStateWithLifecycle()
    val deepAuditStatus by vm.deepAuditStatus.collectAsStateWithLifecycle()
    val fullSweepBusy by vm.fullSweepBusy.collectAsStateWithLifecycle()
    val latestConfigDiff by vm.latestConfigDiff.collectAsStateWithLifecycle()

    HyperCard(padding = 15.dp) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.weight(1f)
            ) {
                Box(
                    modifier = Modifier
                        .size(34.dp)
                        .clip(CircleShape)
                        .background(HyperColors.HyperCrimson.copy(alpha = 0.14f)),
                    contentAlignment = Alignment.Center
                ) {
                    HyperAnimatedScanIcon(
                        scanning = deepAuditBusy,
                        icon = Icons.Rounded.GppBad,
                        tint = p.crimsonInk,
                        size = 19.dp
                    )
                }
                Column {
                    Text("Kiểm toán Thực chiến & Kernel", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
                    Text(
                        text = deepAudit?.takeIf { it.auditedAtMs > 0L }?.summaryLine
                            ?: "ADB • SMB • RTSP • Redis • MQTT • UPnP NAT • SNMP ARP • ONT Ẩn",
                        color = p.textSecondary,
                        fontSize = 11.sp,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
            Spacer(Modifier.width(8.dp))
            HyperTonalButton(
                text = if (deepAuditBusy) "Đang quét..." else "Tổng Kiểm Toán",
                icon = Icons.Rounded.Security,
                accentColor = HyperColors.HyperCrimson,
                compact = true,
                enabled = !deepAuditBusy && !fullSweepBusy,
                onClick = { vm.runFullSystemDeepAudit() }
            )
        }

        if (deepAuditBusy) {
            Spacer(Modifier.height(8.dp))
            Text(deepAuditStatus, color = p.crimsonInk, fontSize = 11.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
            Spacer(Modifier.height(4.dp))
            LinearProgressIndicator(modifier = Modifier.fillMaxWidth().height(5.dp).clip(RoundedCornerShape(50)))
        }

        val da = deepAudit
        if ((da != null && da.auditedAtMs > 0L) || latestConfigDiff != null) {
            Spacer(Modifier.height(10.dp))
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                if (da != null && da.auditedAtMs > 0L) {
                    HyperBadge(
                        if (da.criticalCount > 0) "${da.criticalCount} CRITICAL" else "0 CRITICAL",
                        if (da.criticalCount > 0) HyperColors.HyperCrimson else HyperColors.HyperEmerald
                    )
                    if (da.highCount > 0) HyperBadge("${da.highCount} HIGH", HyperColors.HyperAmber)
                    da.upnpIgdReport?.let { u ->
                        HyperBadge(
                            "UPnP NAT: ${u.portMappings.size}",
                            if (u.riskyMappingsCount > 0) HyperColors.HyperCrimson else HyperColors.HyperBlue
                        )
                    }
                    if (da.snmpHarvestedMacs.isNotEmpty()) {
                        HyperBadge("SNMP ARP: ${da.snmpHarvestedMacs.size} MAC", HyperColors.HyperIndigo)
                    }
                    if (da.upstreamModems.isNotEmpty()) {
                        HyperBadge("ONT Ẩn: ${da.upstreamModems.size}", HyperColors.HyperAmber)
                    }
                    da.kernelReport?.let { kr ->
                        HyperBadge(
                            if (kr.rootAvailable) "ROOT Kernel" else "Sockets: ${kr.listeningSockets.size}",
                            if (kr.rootAvailable) HyperColors.HyperEmerald else HyperColors.HyperCyan
                        )
                    }
                }
                latestConfigDiff?.let { diff ->
                    HyperBadge(
                        "Config Drift: +${diff.addedCount}/-${diff.removedCount}",
                        if (diff.addedCount > 0 || diff.removedCount > 0) HyperColors.HyperAmber else HyperColors.HyperEmerald
                    )
                }
            }

            if (da != null && da.exploitFindings.isNotEmpty()) {
                Spacer(Modifier.height(8.dp))
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .background(p.surfaceSubtle)
                        .padding(10.dp),
                    verticalArrangement = Arrangement.spacedBy(5.dp)
                ) {
                    da.exploitFindings.take(4).forEach { f ->
                        val col = riskColor(f.severity)
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalAlignment = Alignment.Top
                        ) {
                            Text(
                                String.format(Locale.US, "%.1f", f.cvssScore),
                                color = col,
                                style = HyperType.codeMono,
                                fontWeight = FontWeight.ExtraBold,
                                fontSize = 11.sp
                            )
                            Column(Modifier.weight(1f)) {
                                Text(
                                    "${f.targetIp}:${f.port} • ${f.title}",
                                    color = p.textPrimary,
                                    fontWeight = FontWeight.SemiBold,
                                    fontSize = 11.5.sp,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis
                                )
                                if (f.wireProof.isNotBlank()) {
                                    Text(
                                        f.wireProof,
                                        color = p.textSecondary,
                                        style = HyperType.codeMono,
                                        fontSize = 10.sp,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun DashboardForensicsSection(vm: MainViewModel) {
    val p = LocalHyperPalette.current
    val forensics by vm.repo.lastForensicsReport.collectAsStateWithLifecycle()
    val forensicsBusy by vm.forensicsBusy.collectAsStateWithLifecycle()
    val fullSweepBusy by vm.fullSweepBusy.collectAsStateWithLifecycle()

    HyperCard(padding = 15.dp) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(Modifier.weight(1f)) {
                Text("Deep Forensics NOC (10 Cảm biến)", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
                Text(
                    text = forensics?.bottleneckOrigin?.labelVi ?: "Bufferbloat • Path-MTU • NAT/CGNAT • DNS • IPv6 • Gateway TLS",
                    color = p.textSecondary,
                    fontSize = 11.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Spacer(Modifier.width(8.dp))
            HyperTonalButton(
                text = if (forensicsBusy) "Đang đo..." else "Đo sâu",
                icon = Icons.Rounded.Science,
                accentColor = HyperColors.HyperCyan,
                compact = true,
                enabled = !forensicsBusy && !fullSweepBusy,
                onClick = { vm.runStandaloneDeepForensics() }
            )
        }

        val rep = forensics
        if (rep != null && rep.capturedAtMs > 0L) {
            Spacer(Modifier.height(10.dp))
            val bnColor = when (rep.bottleneckOrigin) {
                BottleneckOrigin.HEALTHY -> HyperColors.HyperEmerald
                BottleneckOrigin.WAN_OFFLINE -> HyperColors.HyperCrimson
                else -> HyperColors.HyperAmber
            }
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                HyperBadge(rep.bottleneckOrigin.labelVi, bnColor)
                if (rep.bufferbloatGrade.isNotBlank()) {
                    val bbCol = when (rep.bufferbloatGrade) {
                        "A+", "A" -> HyperColors.HyperEmerald
                        "B" -> HyperColors.HyperBlue
                        else -> HyperColors.HyperCrimson
                    }
                    HyperBadge("Bufferbloat ${rep.bufferbloatGrade} (+${rep.bufferbloatDeltaMs.toInt()}ms)", bbCol)
                }
                HyperBadge(
                    if (rep.mtuProbeOk) "MTU 1500 OK" else "MTU Phân mảnh!",
                    if (rep.mtuProbeOk) HyperColors.HyperEmerald else HyperColors.HyperAmber
                )
                if (rep.doubleNatDetected) HyperBadge("Double NAT", HyperColors.HyperAmber)
                if (rep.cgnatDetected) HyperBadge("CGNAT 100.64", HyperColors.HyperAmber)
                if (rep.dnsHijackSuspected) HyperBadge("DNS HIJACK!", HyperColors.HyperCrimson)
                if (rep.ipv6LeakWarning.isNotBlank()) HyperBadge("IPv6 Leak!", HyperColors.HyperAmber)
                else if (rep.ipv6Active) HyperBadge("IPv6 Active", HyperColors.HyperBlue)
            }

            val layers = remember(rep) {
                listOf(rep.gatewayLatency, rep.ispDnsLatency, rep.cloudflareLatency, rep.googleLatency)
                    .filter { it.sent > 0 }
            }
            if (layers.isNotEmpty()) {
                Spacer(Modifier.height(8.dp))
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .background(p.surfaceSubtle)
                        .padding(10.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    layers.forEach { m ->
                        val avgText = if (m.avgMs < 0) "timeout" else String.format(Locale.US, "%.0fms", m.avgMs)
                        val jitText = String.format(Locale.US, "±%.0fms", m.jitterMs)
                        val lossText = String.format(Locale.US, "%.0f%%", m.lossPercent)
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                "${m.label} (${m.host})",
                                color = p.textPrimary,
                                style = HyperType.codeMono,
                                fontSize = 11.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f)
                            )
                            Text(
                                "$avgText  $jitText  loss $lossText",
                                color = if (m.lossPercent >= 10.0 || m.avgMs >= 95.0) p.crimsonInk else p.blueInk,
                                style = HyperType.codeMono,
                                fontWeight = FontWeight.Bold,
                                fontSize = 11.sp
                            )
                        }
                    }
                }
            }

            val gw = rep.gatewaySig
            if (gw.gatewayIp.isNotBlank() && (gw.friendlyRouterLabel.isNotBlank() || gw.tlsCertThumbprint.isNotBlank() || gw.openMgmtPorts.isNotEmpty())) {
                Spacer(Modifier.height(8.dp))
                Text(
                    text = "GW ${gw.gatewayIp}: ${gw.friendlyRouterLabel.ifBlank { "Router/Modem" }}" +
                        if (gw.tlsCertThumbprint.isNotBlank()) " • TLS ${gw.tlsCertThumbprint.take(12)}" else "",
                    color = p.textPrimary,
                    style = HyperType.codeMono,
                    fontWeight = FontWeight.SemiBold,
                    fontSize = 11.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                if (gw.openMgmtPorts.isNotEmpty()) {
                    Text(
                        text = "Cổng quản trị mở: ${gw.openMgmtPorts.joinToString(", ")}" +
                            (if (gw.tr069Exposed) " • TR-069!" else "") +
                            (if (gw.upnpExposed) " • UPnP" else "") +
                            (if (gw.httpCleartextBasicAuth) " • HTTP BasicAuth!" else ""),
                        color = if (23 in gw.openMgmtPorts || gw.httpCleartextBasicAuth || gw.snmpSysDescr.isNotBlank()) p.crimsonInk else p.textSecondary,
                        fontSize = 11.sp,
                        modifier = Modifier.padding(top = 2.dp)
                    )
                }
            }

            if (rep.hiddenFaults.isNotEmpty()) {
                Spacer(Modifier.height(8.dp))
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(HyperColors.HyperCrimson.copy(alpha = if (p.isDark) 0.16f else 0.08f))
                        .padding(10.dp),
                    verticalArrangement = Arrangement.spacedBy(3.dp)
                ) {
                    Text("Lỗi ẩn phát hiện (${rep.hiddenFaults.size}):", color = p.crimsonInk, fontWeight = FontWeight.Bold, fontSize = 11.5.sp)
                    rep.hiddenFaults.take(4).forEach { hf ->
                        Text("• $hf", color = p.textPrimary, fontSize = 11.sp, lineHeight = 15.sp)
                    }
                }
            }
        }
    }
}

@Composable
private fun DashboardMeshInventorySection(vm: MainViewModel) {
    val p = LocalHyperPalette.current
    val meshReport by vm.repo.lastMeshReport.collectAsStateWithLifecycle()
    val meshBusy by vm.meshBusy.collectAsStateWithLifecycle()
    val fullSweepBusy by vm.fullSweepBusy.collectAsStateWithLifecycle()
    val devices by vm.repo.devices.collectAsStateWithLifecycle()

    val counts = remember(devices) {
        DashboardDeviceCounts(
            rogueCount = devices.count { it.isOnline && !it.isTrusted },
            tvCount = devices.count { it.category == DeviceCategory.SMART_TV_MEDIA },
            meshDeviceCount = devices.count { it.category == DeviceCategory.MESH_NODE },
            cameraCount = devices.count { it.category == DeviceCategory.CAMERA_NVR },
            infraCount = devices.count { it.category in setOf(DeviceCategory.ROUTER, DeviceCategory.MODEM, DeviceCategory.SWITCH_AP, DeviceCategory.MESH_NODE) }
        )
    }

    HyperCard(padding = 15.dp) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(Modifier.weight(1f)) {
                Text(
                    "Kiểm toán Mesh & Phủ Tài sản Toàn mạng",
                    color = p.textPrimary,
                    fontWeight = FontWeight.Bold,
                    fontSize = 14.5.sp
                )
                Text(
                    text = meshReport?.fastRoamingSummary?.ifBlank { null }
                        ?: "Theo dõi Node Wi-Fi Mesh, Smart TV, Camera, NAS & mọi thiết bị vào mạng",
                    color = p.textSecondary,
                    fontSize = 11.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Spacer(Modifier.width(8.dp))
            HyperTonalButton(
                text = if (meshBusy) "Đang dò..." else "Quét Mesh",
                icon = Icons.Rounded.WifiTethering,
                accentColor = HyperColors.HyperIndigo,
                compact = true,
                enabled = !meshBusy && !fullSweepBusy,
                onClick = { vm.runStandaloneMeshAudit() }
            )
        }

        Spacer(Modifier.height(9.dp))
        Row(
            modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            val m = meshReport
            if (m != null && m.analyzedAtMs > 0L) {
                HyperBadge(
                    if (m.isMeshDetected) "Mesh ${m.nodeCount} Node (${m.meshHealthScore}đ)" else "${m.nodeCount} AP (${m.radioCount} Radio)",
                    if (m.meshHealthScore >= 80) HyperColors.HyperEmerald else HyperColors.HyperAmber
                )
                if (m.stickyClientDetected) HyperBadge("Sticky Client +${m.stickyClientDeltaDbm}dB!", HyperColors.HyperAmber)
                if (m.backhaulOverlapCount > 0) HyperBadge("Trùng kênh Mesh (${m.backhaulOverlapCount})", HyperColors.HyperAmber)
                if (m.rogueMeshCount > 0) HyperBadge("Rogue Mesh!", HyperColors.HyperCrimson)
            }
            HyperBadge("Smart TV: ${counts.tvCount}", if (counts.tvCount > 0) HyperColors.HyperBlue else p.textMuted)
            HyperBadge("Node Mesh LAN: ${counts.meshDeviceCount}", if (counts.meshDeviceCount > 0) HyperColors.HyperIndigo else p.textMuted)
            HyperBadge("Camera: ${counts.cameraCount}", if (counts.cameraCount > 0) HyperColors.HyperCyan else p.textMuted)
            HyperBadge("Hạ tầng: ${counts.infraCount}", HyperColors.HyperEmerald)
            if (counts.rogueCount > 0) HyperBadge("Máy lạ: ${counts.rogueCount}!", HyperColors.HyperCrimson)
        }

        val m = meshReport
        if (m != null && m.issues.isNotEmpty()) {
            Spacer(Modifier.height(8.dp))
            m.issues.take(2).forEach { iss ->
                Text("⚠ $iss", color = p.crimsonInk, fontSize = 11.sp, lineHeight = 15.sp, modifier = Modifier.padding(vertical = 1.dp))
            }
        }
    }
}

private data class DashboardDeviceCounts(
    val rogueCount: Int,
    val tvCount: Int,
    val meshDeviceCount: Int,
    val cameraCount: Int,
    val infraCount: Int
)

@Composable
private fun DashboardControlCenterSection(
    vm: MainViewModel,
    onToggleVpnRequest: () -> Unit,
    onOpenAiHubSettings: () -> Unit
) {
    val p = LocalHyperPalette.current
    val vpnRunning by vm.repo.vpnRunning.collectAsStateWithLifecycle()
    val vpnMode by vm.repo.vpnMode.collectAsStateWithLifecycle()
    val collectorRunning by vm.repo.collectorRunning.collectAsStateWithLifecycle()
    val isScanning by vm.isScanningLan.collectAsStateWithLifecycle()
    val scanProgress by vm.scanProgress.collectAsStateWithLifecycle()
    val scanStatus by vm.scanStatus.collectAsStateWithLifecycle()
    val fullSweepBusy by vm.fullSweepBusy.collectAsStateWithLifecycle()
    val devices by vm.repo.devices.collectAsStateWithLifecycle()
    val pcapRecording by vm.repo.pcapRecording.collectAsStateWithLifecycle()
    val watchdogRunning by vm.repo.watchdogRunning.collectAsStateWithLifecycle()
    val vpsConfig by vm.repo.vpsConfig.collectAsStateWithLifecycle()
    val vpsBusy by vm.vpsBusy.collectAsStateWithLifecycle()

    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            HyperControlTile(
                title = "DPI Firewall",
                subtitle = if (vpnRunning) vpnMode.labelVi else "Chạm để kiểm tra gói tin",
                icon = Icons.Rounded.VerifiedUser,
                active = vpnRunning,
                accentColor = HyperColors.HyperBlue,
                modifier = Modifier.weight(1f),
                onClick = onToggleVpnRequest
            )
            HyperControlTile(
                title = "Syslog / NetFlow",
                subtitle = if (collectorRunning) "UDP 5140 & 2055 LIVE" else "Thu log Router công ty",
                icon = Icons.Rounded.Hub,
                active = collectorRunning,
                accentColor = HyperColors.HyperIndigo,
                modifier = Modifier.weight(1f),
                onClick = { vm.toggleCollectorService() }
            )
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            HyperActionTile(
                title = "Quét Toàn LAN",
                subtitle = if (isScanning) "${(scanProgress * 100).toInt()}% Đang rà soát..." else "${devices.size} thiết bị đã lưu",
                icon = Icons.Rounded.Radar,
                accentColor = HyperColors.HyperEmerald,
                busy = isScanning,
                badgeText = if (isScanning) "${(scanProgress * 100).toInt()}%" else "CHẠY",
                enabled = !isScanning,
                modifier = Modifier.weight(1f),
                onClick = { vm.startLanDiscovery() }
            )
            HyperControlTile(
                title = "Ghi file PCAP",
                subtitle = if (pcapRecording) "Đang ghi Wireshark .pcap" else "Chụp gói tin phân tích sâu",
                icon = Icons.Rounded.FiberManualRecord,
                active = pcapRecording,
                accentColor = HyperColors.HyperCrimson,
                modifier = Modifier.weight(1f),
                onClick = { vm.togglePcapRecording() }
            )
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            HyperControlTile(
                title = "Watchdog 24/7",
                subtitle = if (watchdogRunning) "Canh ARP • WAN • AI Guard" else "Bật cảnh báo chạy nền",
                icon = Icons.Rounded.NotificationsActive,
                active = watchdogRunning,
                accentColor = HyperColors.HyperAmber,
                modifier = Modifier.weight(1f),
                onClick = { vm.toggleWatchdogService() }
            )
            HyperActionTile(
                title = "VPS Sync",
                subtitle = if (vpsConfig.isConfigured) {
                    NetworkContextManager.extractHost(vpsConfig.baseUrl).ifBlank { vpsConfig.baseUrl }
                } else "Cấu hình đồng bộ VPS",
                icon = Icons.Rounded.CloudSync,
                accentColor = HyperColors.HyperCyan,
                busy = vpsBusy,
                badgeText = if (vpsConfig.isConfigured) "ĐỒNG BỘ" else "CÀI ĐẶT",
                enabled = !vpsBusy,
                modifier = Modifier.weight(1f),
                onClick = {
                    if (vpsConfig.isConfigured) vm.syncTelemetryToVpsNow()
                    else onOpenAiHubSettings()
                }
            )
        }

        if (isScanning && !fullSweepBusy) {
            HyperCard(padding = 14.dp) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(scanStatus, color = p.textPrimary, fontSize = 12.5.sp, fontWeight = FontWeight.Medium, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
                    Spacer(Modifier.width(8.dp))
                    Text("${(scanProgress * 100).toInt()}%", color = p.emeraldInk, style = HyperType.codeMono, fontWeight = FontWeight.Bold)
                }
                Spacer(Modifier.height(8.dp))
                LinearProgressIndicator(
                    progress = { scanProgress.coerceIn(0f, 1f) },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(6.dp)
                        .clip(RoundedCornerShape(50)),
                    color = HyperColors.HyperEmerald,
                    trackColor = p.surfaceSubtle
                )
            }
        }
    }
}

@Composable
private fun DashboardTopologyAndCorrelationSection(
    vm: MainViewModel,
    onSelectDevice: (String) -> Unit,
    onShareFile: (String) -> Unit
) {
    val p = LocalHyperPalette.current
    val localNet by vm.repo.localNetwork.collectAsStateWithLifecycle()
    val wan by vm.repo.wanTelemetry.collectAsStateWithLifecycle()
    val devices by vm.repo.devices.collectAsStateWithLifecycle()
    val meshReport by vm.repo.lastMeshReport.collectAsStateWithLifecycle()
    val correlation by vm.repo.correlationReport.collectAsStateWithLifecycle()
    val lastPcapPath by vm.repo.lastPcapPath.collectAsStateWithLifecycle()
    val pcapRecording by vm.repo.pcapRecording.collectAsStateWithLifecycle()

    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        HyperTopologyMapCard(
            localNet = localNet,
            wan = wan,
            devices = devices,
            onSelectDevice = onSelectDevice,
            meshReport = meshReport
        )

        if (correlation.findings.isNotEmpty()) {
            HyperCard(padding = 14.dp) {
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        "Tương quan An ninh Đa tầng (${correlation.findings.size})",
                        color = p.textPrimary,
                        fontWeight = FontWeight.Bold,
                        fontSize = 14.5.sp,
                        modifier = Modifier.weight(1f),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Spacer(Modifier.width(8.dp))
                    HyperBadge(
                        correlation.threatLevelLabel,
                        if (correlation.healthScore >= 70) HyperColors.HyperEmerald else HyperColors.HyperCrimson
                    )
                }
                Spacer(Modifier.height(8.dp))
                correlation.findings.take(4).forEach { f ->
                    val fc = severityColor(f.severity)
                    Column(modifier = Modifier.padding(vertical = 4.dp)) {
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                            HyperBadge(f.severity.labelVi, fc)
                            Text(
                                f.title,
                                color = p.textPrimary,
                                fontWeight = FontWeight.SemiBold,
                                fontSize = 12.5.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        Text(f.detail, color = p.textSecondary, fontSize = 11.5.sp, modifier = Modifier.padding(top = 2.dp))
                        if (f.recommendedAction.isNotBlank()) {
                            Text("→ ${f.recommendedAction}", color = p.blueInk, fontSize = 11.sp)
                        }
                    }
                }
            }
        }

        val readyPcap = lastPcapPath
        if (readyPcap != null && !pcapRecording) {
            HyperCard(
                padding = 12.dp,
                onClick = { onShareFile(readyPcap) }
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Rounded.FileDownload, null, tint = p.blueInk)
                        Column {
                            Text("Bản ghi PCAP sẵn sàng (Wireshark)", color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                            Text(readyPcap.substringAfterLast("/"), color = p.textSecondary, style = HyperType.codeMono, fontSize = 11.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                    }
                    Spacer(Modifier.width(8.dp))
                    HyperBadge("Xuất / Share", HyperColors.HyperBlue)
                }
            }
        }
    }
}

@Composable
private fun DashboardTrafficSection(vm: MainViewModel) {
    val p = LocalHyperPalette.current
    val trafficHistory by vm.repo.trafficHistory.collectAsStateWithLifecycle()
    val collectorRunning by vm.repo.collectorRunning.collectAsStateWithLifecycle()
    val collectorStats by vm.repo.collectorStats.collectAsStateWithLifecycle()
    val vpnMode by vm.repo.vpnMode.collectAsStateWithLifecycle()
    val totalPackets by vm.repo.totalPacketsInspected.collectAsStateWithLifecycle()
    val blockedPackets by vm.repo.totalPacketsBlocked.collectAsStateWithLifecycle()
    val bytesOut by vm.repo.totalBytesOut.collectAsStateWithLifecycle()
    val bytesIn by vm.repo.totalBytesIn.collectAsStateWithLifecycle()

    HyperCard {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text("Lưu lượng & Kiểm tra Gói tin", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                Text(
                    text = if (collectorRunning) collectorStats else "Chế độ VPN: ${vpnMode.labelVi}",
                    color = p.textSecondary,
                    fontSize = 11.5.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Spacer(Modifier.width(8.dp))
            HyperTonalButton(
                text = if (vpnMode == VpnInspectionMode.FULL_DPI) "Full DPI" else "DNS Guard",
                compact = true,
                onClick = {
                    val next = if (vpnMode == VpnInspectionMode.FULL_DPI) VpnInspectionMode.DNS_GUARD else VpnInspectionMode.FULL_DPI
                    vm.setVpnModeAndNotify(next)
                }
            )
        }

        Spacer(Modifier.height(10.dp))
        HyperTrafficSparkline(
            samples = trafficHistory,
            modifier = Modifier
                .fillMaxWidth()
                .height(92.dp)
        )
        Spacer(Modifier.height(10.dp))

        val metrics = listOf(
            Triple("Gói kiểm tra", totalPackets.toString(), p.blueInk),
            Triple("Đã chặn", blockedPackets.toString(), p.crimsonInk),
            Triple("Đẩy ra (OUT)", formatBytes(bytesOut), HyperColors.HyperIndigo),
            Triple("Nhận về (IN)", formatBytes(bytesIn), p.emeraldInk)
        )
        val fontScale = LocalDensity.current.fontScale
        BoxWithConstraints(modifier = Modifier.fillMaxWidth()) {
            if (maxWidth < 400.dp || fontScale >= 1.25f) {
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    metrics.chunked(2).forEach { pair ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            pair.forEach { (label, value, color) ->
                                MetricMini(label, value, color, modifier = Modifier.weight(1f))
                            }
                        }
                    }
                }
            } else {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    metrics.forEach { (label, value, color) ->
                        MetricMini(label, value, color)
                    }
                }
            }
        }
    }
}

@Composable
private fun DashboardBentoSummaryRow(
    vm: MainViewModel,
    onNavigateTab: (MainNavTab) -> Unit,
    onOpenWanSubTab: () -> Unit
) {
    val p = LocalHyperPalette.current
    val devices by vm.repo.devices.collectAsStateWithLifecycle()
    val wan by vm.repo.wanTelemetry.collectAsStateWithLifecycle()
    val infraCount = remember(devices) {
        devices.count { it.category in setOf(DeviceCategory.ROUTER, DeviceCategory.MODEM, DeviceCategory.SWITCH_AP, DeviceCategory.MESH_NODE) }
    }
    val cameraCount = remember(devices) { devices.count { it.category == DeviceCategory.CAMERA_NVR } }

    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        HyperCard(
            modifier = Modifier.weight(1f),
            padding = 14.dp,
            onClick = { onNavigateTab(MainNavTab.DEVICES) }
        ) {
            Icon(Icons.Rounded.Router, null, tint = p.blueInk, modifier = Modifier.size(22.dp))
            Spacer(Modifier.height(6.dp))
            Text("Hạ tầng & Camera", color = p.textSecondary, fontSize = 11.5.sp)
            Text(
                "$infraCount Router • $cameraCount Cam",
                style = HyperType.metricCompact,
                color = p.textPrimary,
                fontWeight = FontWeight.Bold,
                fontSize = 13.5.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text("${devices.size} tổng tài sản LAN", color = p.textMuted, fontSize = 11.sp)
        }
        HyperCard(
            modifier = Modifier.weight(1f),
            padding = 14.dp,
            onClick = onOpenWanSubTab
        ) {
            Icon(Icons.Rounded.Public, null, tint = p.cyanInk, modifier = Modifier.size(22.dp))
            Spacer(Modifier.height(6.dp))
            Text("Đường truyền WAN", color = p.textSecondary, fontSize = 11.5.sp)
            Text(
                text = wan.publicIp,
                color = p.textPrimary,
                style = HyperType.codeMono,
                fontWeight = FontWeight.Bold,
                fontSize = 13.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = wan.isp,
                color = p.textMuted,
                fontSize = 11.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun DashboardFleetIocCard(vm: MainViewModel) {
    val p = LocalHyperPalette.current
    val fleetIocs by vm.fleetIocs.collectAsStateWithLifecycle()
    HyperCard(padding = 14.dp) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Text("Fleet Threat Advisories (${fleetIocs.size})", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 14.sp)
            HyperBadge("VPS INTEL", HyperColors.HyperAmber)
        }
        Spacer(Modifier.height(8.dp))
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            fleetIocs.take(3).forEach { ioc ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(p.surfaceSubtle)
                        .padding(10.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(ioc.value, style = HyperType.codeMono, color = p.textPrimary, fontWeight = FontWeight.Bold)
                        Text("${ioc.siteCount} chi nhánh • ${ioc.severity.labelVi}", color = p.textSecondary, fontSize = 11.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    Spacer(Modifier.width(8.dp))
                    if (ioc.blockedLocally) {
                        HyperBadge("ĐÃ CHẶN", HyperColors.HyperEmerald)
                    } else {
                        HyperTonalButton(
                            text = "Duyệt chặn",
                            compact = true,
                            accentColor = HyperColors.HyperCrimson,
                            onClick = { vm.approveFleetIocBlock(ioc.id) }
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun DashboardEmptyAlertsCard() {
    val p = LocalHyperPalette.current
    HyperCard(padding = 16.dp) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Icon(Icons.Rounded.CheckCircle, null, tint = p.emeraldInk, modifier = Modifier.size(28.dp))
            Column {
                Text("Chưa ghi nhận cảnh báo xâm nhập nào", color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                Text("Bấm 'Quét 360° + AI' hoặc bật DPI Firewall để chủ động giám sát LAN/WAN.", color = p.textSecondary, fontSize = 12.sp)
            }
        }
    }
}

@Composable
private fun DashboardAlertItemCard(
    alert: SecurityAlert,
    aiBusy: Boolean,
    onAnalyze: () -> Unit
) {
    val p = LocalHyperPalette.current
    val c = severityColor(alert.severity)
    HyperCard(padding = 13.dp, cornerRadius = 20.dp) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                modifier = Modifier.weight(1f).horizontalScroll(rememberScrollState()),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Box(Modifier.size(8.dp).clip(CircleShape).background(c))
                HyperBadge(alert.category.labelVi, c)
            }
            Spacer(Modifier.width(6.dp))
            Text(formatTimestamp(alert.timestampMs), color = p.textMuted, style = HyperType.codeMono, fontSize = 11.sp)
        }
        Spacer(Modifier.height(6.dp))
        Text(alert.title, color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 13.5.sp)
        Text(alert.detail, color = p.textSecondary, fontSize = 12.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
        Spacer(Modifier.height(8.dp))
        HyperTonalButton(
            text = if (aiBusy) "AI đang phân tích..." else "AI phân tích cảnh báo này",
            icon = Icons.Rounded.AutoAwesome,
            accentColor = HyperColors.HyperIndigo,
            compact = true,
            enabled = !aiBusy,
            modifier = Modifier.fillMaxWidth(),
            onClick = onAnalyze
        )
    }
}

@Composable
fun SensorCoverageRow(items: List<SensorCoverageItem>) {
    val p = LocalHyperPalette.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        items.forEach { item ->
            val dotColor = if (item.active) p.emeraldInk else p.textMuted.copy(alpha = 0.45f)
            val bgColor = if (item.active) p.emeraldContainer else p.surfaceSubtle
            Row(
                modifier = Modifier
                    .clip(RoundedCornerShape(12.dp))
                    .background(bgColor)
                    .border(
                        1.dp,
                        if (item.active) p.emeraldInk.copy(alpha = 0.30f) else p.border,
                        RoundedCornerShape(12.dp)
                    )
                    .padding(horizontal = 9.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(5.dp)
            ) {
                Box(Modifier.size(7.dp).clip(CircleShape).background(dotColor))
                Column {
                    Text(
                        text = item.label,
                        color = p.textPrimary,
                        fontWeight = FontWeight.Bold,
                        fontSize = 10.5.sp,
                        maxLines = 1,
                        softWrap = false
                    )
                    Text(
                        text = item.detail,
                        color = if (item.active) p.emeraldInk else p.textMuted,
                        fontSize = 9.5.sp,
                        maxLines = 1,
                        softWrap = false
                    )
                }
            }
        }
    }
}

@Composable
private fun MetricMini(label: String, value: String, color: Color, modifier: Modifier = Modifier) {
    val p = LocalHyperPalette.current
    Column(modifier = modifier) {
        Text(label, color = p.textMuted, fontSize = 10.5.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
        Text(
            text = value,
            color = color,
            style = HyperType.metricCompact,
            fontSize = 13.5.sp,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}
