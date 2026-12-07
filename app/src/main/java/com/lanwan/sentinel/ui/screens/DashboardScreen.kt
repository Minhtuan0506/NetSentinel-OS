package com.lanwan.sentinel.ui.screens

import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.lanwan.sentinel.SentinelApplication
import com.lanwan.sentinel.engine.lan.NetworkContextManager
import com.lanwan.sentinel.model.AiRouterAction
import com.lanwan.sentinel.model.AlertSeverity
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
import com.lanwan.sentinel.ui.theme.LocalHyperPalette
import java.util.Locale

@Composable
fun DashboardScreen(
    vm: MainViewModel,
    onToggleVpnRequest: () -> Unit,
    onShareFile: (String) -> Unit,
    onNavigateTab: (MainNavTab) -> Unit,
    onSelectDevice: (String) -> Unit,
    onInstallApk: (java.io.File) -> Unit,
    onAnalyzeAlertWithAi: (SecurityAlert) -> Unit,
    onOpenPacketsSubTab: () -> Unit = {},
    onOpenWanSubTab: () -> Unit = { onNavigateTab(MainNavTab.WAN_TOOLS) },
    onRequestBiometricGate: (reason: String, onAuthenticated: () -> Unit) -> Unit = { _, run -> run() }
) {
    val p = LocalHyperPalette.current
    val clipboard = LocalClipboardManager.current
    var lastCrashLog by remember { mutableStateOf(SentinelApplication.instance.readLastCrashReport()) }
    val otaUpdate by vm.otaUpdateInfo.collectAsState()
    val otaBusy by vm.otaBusy.collectAsState()
    val otaDownloading by vm.otaDownloading.collectAsState()
    val otaProgress by vm.otaDownloadProgress.collectAsState()
    val aiBusy by vm.aiBusy.collectAsState()
    val routers by vm.repo.routers.collectAsState()
    val activeProfileId by vm.repo.activeProfileId.collectAsState()
    val localNet by vm.repo.localNetwork.collectAsState()
    val wan by vm.repo.wanTelemetry.collectAsState()
    val devices by vm.repo.devices.collectAsState()
    val wifiScan by vm.repo.wifiScan.collectAsState()
    val sites by vm.repo.sites.collectAsState()
    val activeSiteId by vm.repo.activeSiteId.collectAsState()
    val aiConfig by vm.repo.aiConfig.collectAsState()
    val aiAutoObserver by vm.repo.aiAutoObserver.collectAsState()
    val aiVerdict by vm.repo.aiExecutiveVerdict.collectAsState()
    val forensics by vm.repo.lastForensicsReport.collectAsState()
    val forensicsBusy by vm.forensicsBusy.collectAsState()
    val meshReport by vm.repo.lastMeshReport.collectAsState()
    val meshBusy by vm.meshBusy.collectAsState()
    val deepAudit by vm.repo.lastDeepAuditReport.collectAsState()
    val deepAuditBusy by vm.deepAuditBusy.collectAsState()
    val deepAuditStatus by vm.deepAuditStatus.collectAsState()
    val sensorCoverage by vm.repo.sensorCoverage.collectAsState()
    val alerts by vm.repo.alerts.collectAsState()
    val correlation by vm.repo.correlationReport.collectAsState()
    val watchdogRunning by vm.repo.watchdogRunning.collectAsState()
    val vpsConfig by vm.repo.vpsConfig.collectAsState()
    val vpnRunning by vm.repo.vpnRunning.collectAsState()
    val vpnMode by vm.repo.vpnMode.collectAsState()
    val collectorRunning by vm.repo.collectorRunning.collectAsState()
    val collectorStats by vm.repo.collectorStats.collectAsState()
    val pcapRecording by vm.repo.pcapRecording.collectAsState()
    val lastPcapPath by vm.repo.lastPcapPath.collectAsState()
    val trafficHistory by vm.repo.trafficHistory.collectAsState()
    val totalPackets by vm.repo.totalPacketsInspected.collectAsState()
    val blockedPackets by vm.repo.totalPacketsBlocked.collectAsState()
    val bytesOut by vm.repo.totalBytesOut.collectAsState()
    val bytesIn by vm.repo.totalBytesIn.collectAsState()
    val isScanning by vm.isScanningLan.collectAsState()
    val scanProgress by vm.scanProgress.collectAsState()
    val scanStatus by vm.scanStatus.collectAsState()
    val fullSweepBusy by vm.fullSweepBusy.collectAsState()
    val fullSweepStatus by vm.fullSweepStatus.collectAsState()
    val routerActionBusy by vm.routerActionBusy.collectAsState()
    val bioLock by vm.repo.biometricLockEnabled.collectAsState()
    var pendingHighRiskRouterAction by remember(activeProfileId) { mutableStateOf<AiRouterAction?>(null) }

    val securityScore = remember(devices, alerts, vpnRunning, wifiScan, correlation) {
        minOf(vm.repo.computeSecurityScore(), correlation.healthScore)
    }
    val animatedSweep by animateFloatAsState(
        targetValue = 270f * (securityScore / 100f),
        animationSpec = tween(700),
        label = "heroScoreSweep"
    )
    val activeSite = remember(sites, activeSiteId) { sites.firstOrNull { it.id == activeSiteId } }
    val onlineCount = devices.count { it.isOnline }
    val rogueCount = devices.count { it.isOnline && !it.isTrusted }
    val cameraCount = devices.count { it.category == DeviceCategory.CAMERA_NVR }
    val tvCount = devices.count { it.category == DeviceCategory.SMART_TV_MEDIA }
    val meshDeviceCount = devices.count { it.category == DeviceCategory.MESH_NODE }
    val infraCount = devices.count { it.category in setOf(DeviceCategory.ROUTER, DeviceCategory.MODEM, DeviceCategory.SWITCH_AP, DeviceCategory.MESH_NODE) }
    val riskyCount = devices.count { it.riskLevel == RiskLevel.HIGH || it.riskLevel == RiskLevel.CRITICAL }
    val activeSensors = sensorCoverage.count { it.active }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 108.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // -1. CrashGuard Recovery Banner
        lastCrashLog?.let { crashText ->
            item {
                HyperCard(padding = 14.dp) {
                    Text(
                        "CrashGuard: Ghi nhận sự cố phiên trước",
                        color = HyperColors.HyperCrimson,
                        fontWeight = FontWeight.Bold,
                        fontSize = 14.sp
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        crashText.take(320),
                        color = p.textSecondary,
                        fontFamily = FontFamily.Monospace,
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
                                clipboard.setText(AnnotatedString(crashText))
                                vm.postToast("Đã copy Crash Log vào Clipboard")
                            }
                        )
                        HyperOutlineButton(
                            text = "Ẩn báo cáo",
                            compact = true,
                            modifier = Modifier.weight(1f),
                            onClick = {
                                SentinelApplication.instance.clearLastCrashReport()
                                lastCrashLog = null
                            }
                        )
                    }
                }
            }
        }

        // 0. OTA Online Update Available Banner
        otaUpdate?.let { upd ->
            item {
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

        // 1. Flagship HyperOS 4 Gradient Security Score Hero Card
        item {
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
                        Box(
                            modifier = Modifier.size(86.dp),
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
                                    sweepAngle = animatedSweep,
                                    useCenter = false,
                                    style = Stroke(width = 16f, cap = StrokeCap.Round)
                                )
                            }
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                Text(
                                    text = "$securityScore",
                                    color = Color.White,
                                    fontWeight = FontWeight.ExtraBold,
                                    fontSize = 26.sp
                                )
                                Text(
                                    text = "SOC",
                                    color = Color.White.copy(alpha = 0.85f),
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 10.sp
                                )
                            }
                        }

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
                                fontFamily = FontFamily.Monospace,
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

                    // Hero Primary Action Row — 1-Tap 360° Sweep + AI Guardian Toggle
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Button(
                            onClick = { vm.runFull360SweepAndAiObserve(triggerAi = true) },
                            enabled = !fullSweepBusy,
                            modifier = Modifier
                                .weight(1.25f)
                                .height(44.dp),
                            shape = RoundedCornerShape(15.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = Color.White,
                                contentColor = Color(0xFF0A47C4),
                                disabledContainerColor = Color.White.copy(alpha = 0.7f),
                                disabledContentColor = Color(0xFF0A47C4)
                            ),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                            elevation = ButtonDefaults.buttonElevation(0.dp, 0.dp)
                        ) {
                            Icon(
                                if (fullSweepBusy) Icons.Rounded.Sync else Icons.Rounded.AutoAwesome,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp)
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
                            onClick = {
                                if (!aiConfig.isConfigured) {
                                    onNavigateTab(MainNavTab.WAN_TOOLS)
                                } else {
                                    vm.toggleAiAutoObserver(!aiAutoObserver.enabled)
                                }
                            },
                            modifier = Modifier
                                .weight(1f)
                                .height(44.dp),
                            shape = RoundedCornerShape(15.dp),
                            border = BorderStroke(1.2.dp, Color.White.copy(alpha = 0.65f)),
                            colors = ButtonDefaults.outlinedButtonColors(
                                containerColor = if (aiAutoObserver.enabled) Color.White.copy(alpha = 0.22f) else Color.Transparent,
                                contentColor = Color.White
                            ),
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 0.dp)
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

        // 2. AI Guardian Whole-Network Executive Brief & 6-Sensor Coverage Matrix
        item {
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
                            !aiConfig.isConfigured -> "Chưa có Key"
                            aiAutoObserver.enabled -> "AUTO LIVE"
                            else -> "Sẵn sàng"
                        },
                        color = when {
                            !aiConfig.isConfigured -> HyperColors.HyperAmber
                            aiAutoObserver.enabled -> HyperColors.HyperEmerald
                            else -> HyperColors.HyperIndigo
                        }
                    )
                }

                // 6-Sensor Live Coverage Strip
                if (sensorCoverage.isNotEmpty()) {
                    Spacer(Modifier.height(10.dp))
                    SensorCoverageRow(items = sensorCoverage)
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
                                fontFamily = FontFamily.Monospace,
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
                            color = HyperColors.HyperBlue,
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 12.sp
                        )
                        if (verdict.suggestedRouterActions.isNotEmpty()) {
                            Spacer(Modifier.height(8.dp))
                            val hasMatchingRouter = remember(routers, localNet, activeProfileId) {
                                vm.repo.findMatchingRouterForCurrentNetwork() != null
                            }
                            val executableVerdictActions = verdict.suggestedRouterActions
                                .filter { it.riskLevel != CommandRiskLevel.BLOCKED }
                                .take(2)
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
                                            pendingHighRiskRouterAction = act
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
                                    color = HyperColors.HyperAmber,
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
                                        vm.postToast(if (ok) "Đã chặn ${rule.value} trên DPI Firewall!" else "Luật chặn ${rule.value} không hợp lệ hoặc đã tồn tại")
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
                        text = if (aiConfig.isConfigured) {
                            "Bấm 'Quét 360° + AI' để gom toàn bộ dữ liệu LAN, Wi-Fi RF, DPI, Router & WAN cho AI kết luận tức thì và bật cảnh báo tự động."
                        } else {
                            "Điền API Key cho URL sẵn có (${aiConfig.baseUrl.ifBlank { "https://9r.nobihome.vn/v1" }}) để kích hoạt AI Guardian tự động quan sát toàn mạng và bắn thông báo khi có bất thường."
                        },
                        color = p.textSecondary,
                        fontSize = 12.sp,
                        lineHeight = 17.sp
                    )
                    Spacer(Modifier.height(10.dp))
                    HyperPrimaryButton(
                        text = if (aiConfig.isConfigured) "Chạy AI Quan sát Toàn mạng ngay" else "Cài API Key & Bật AI Guardian",
                        icon = if (aiConfig.isConfigured) Icons.Rounded.AutoAwesome else Icons.Rounded.Key,
                        accentColor = HyperColors.HyperIndigo,
                        compact = true,
                        enabled = !fullSweepBusy,
                        modifier = Modifier.fillMaxWidth(),
                        onClick = {
                            if (aiConfig.isConfigured) vm.runFull360SweepAndAiObserve(triggerAi = true)
                            else onNavigateTab(MainNavTab.WAN_TOOLS)
                        }
                    )
                }
            }
        }

        // 2.4 Active Offensive Security Audit & Kernel/UPnP/ONT Dossier Card (v2.5)
        item {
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
                            Icon(Icons.Rounded.GppBad, null, tint = HyperColors.HyperCrimson, modifier = Modifier.size(19.dp))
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
                    Text(deepAuditStatus, color = HyperColors.HyperCrimson, fontSize = 11.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
                    Spacer(Modifier.height(4.dp))
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth().height(5.dp).clip(RoundedCornerShape(50)))
                }

                val da = deepAudit
                if (da != null && da.auditedAtMs > 0L) {
                    Spacer(Modifier.height(10.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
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

                    if (da.exploitFindings.isNotEmpty()) {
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
                                        fontWeight = FontWeight.ExtraBold,
                                        fontFamily = FontFamily.Monospace,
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
                                                fontFamily = FontFamily.Monospace,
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

        // 2.5 Deep Forensics & 10-Sensor IT NOC Telemetry Card
        item {
            HyperCard(padding = 15.dp) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            "Deep Forensics NOC (10 Cảm biến)",
                            color = p.textPrimary,
                            fontWeight = FontWeight.Bold,
                            fontSize = 14.5.sp
                        )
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

                    // 5-Burst Multi-Layer Latency Matrix
                    val layers = listOf(rep.gatewayLatency, rep.ispDnsLatency, rep.cloudflareLatency, rep.googleLatency)
                        .filter { it.sent > 0 }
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
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 11.sp,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        modifier = Modifier.weight(1f)
                                    )
                                    Text(
                                        "$avgText  $jitText  loss $lossText",
                                        color = if (m.lossPercent >= 10.0 || m.avgMs >= 95.0) HyperColors.HyperCrimson else HyperColors.HyperBlue,
                                        fontFamily = FontFamily.Monospace,
                                        fontWeight = FontWeight.Bold,
                                        fontSize = 11.sp
                                    )
                                }
                            }
                        }
                    }

                    // Gateway Hardware & Security Badges
                    val gw = rep.gatewaySig
                    if (gw.gatewayIp.isNotBlank() && (gw.friendlyRouterLabel.isNotBlank() || gw.tlsCertThumbprint.isNotBlank() || gw.openMgmtPorts.isNotEmpty())) {
                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = "GW ${gw.gatewayIp}: ${gw.friendlyRouterLabel.ifBlank { "Router/Modem" }}" +
                                if (gw.tlsCertThumbprint.isNotBlank()) " • TLS ${gw.tlsCertThumbprint.take(12)}" else "",
                            color = p.textPrimary,
                            fontFamily = FontFamily.Monospace,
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
                                color = if (23 in gw.openMgmtPorts || gw.httpCleartextBasicAuth || gw.snmpSysDescr.isNotBlank()) HyperColors.HyperCrimson else p.textSecondary,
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
                            Text("Lỗi ẩn phát hiện (${rep.hiddenFaults.size}):", color = HyperColors.HyperCrimson, fontWeight = FontWeight.Bold, fontSize = 11.5.sp)
                            rep.hiddenFaults.take(4).forEach { hf ->
                                Text("• $hf", color = p.textPrimary, fontSize = 11.sp, lineHeight = 15.sp)
                            }
                        }
                    }
                }
            }
        }

        // 2.7 Wi-Fi Mesh Topology & Zero-Blindspot Asset Inventory Card (Mesh • Smart TV • Camera • IoT)
        item {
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
                    HyperBadge("Smart TV: $tvCount", if (tvCount > 0) HyperColors.HyperBlue else p.textMuted)
                    HyperBadge("Node Mesh LAN: $meshDeviceCount", if (meshDeviceCount > 0) HyperColors.HyperIndigo else p.textMuted)
                    HyperBadge("Camera: $cameraCount", if (cameraCount > 0) HyperColors.HyperCyan else p.textMuted)
                    HyperBadge("Hạ tầng: $infraCount", HyperColors.HyperEmerald)
                    if (rogueCount > 0) HyperBadge("Máy lạ: $rogueCount!", HyperColors.HyperCrimson)
                }

                val m = meshReport
                if (m != null && m.issues.isNotEmpty()) {
                    Spacer(Modifier.height(8.dp))
                    m.issues.take(2).forEach { iss ->
                        Text("⚠ $iss", color = HyperColors.HyperCrimson, fontSize = 11.sp, lineHeight = 15.sp, modifier = Modifier.padding(vertical = 1.dp))
                    }
                }
            }
        }

        // 3. HyperOS 4 Control Center 2x3 Tactile Squircle Tiles
        item {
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
                    HyperControlTile(
                        title = "Quét Toàn LAN",
                        subtitle = if (isScanning) "${(scanProgress * 100).toInt()}% Đang rà soát..." else "${devices.size} thiết bị đã lưu",
                        icon = Icons.Rounded.Radar,
                        active = isScanning,
                        accentColor = HyperColors.HyperEmerald,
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
                    HyperControlTile(
                        title = "VPS Sync",
                        subtitle = if (vpsConfig.isConfigured) {
                            NetworkContextManager.extractHost(vpsConfig.baseUrl).ifBlank { vpsConfig.baseUrl }
                        } else "Cấu hình đồng bộ VPS",
                        icon = Icons.Rounded.CloudSync,
                        active = vpsConfig.isConfigured && vpsConfig.lastSyncMs > 0L,
                        accentColor = HyperColors.HyperCyan,
                        modifier = Modifier.weight(1f),
                        onClick = {
                            if (vpsConfig.isConfigured) vm.syncTelemetryToVpsNow()
                            else onNavigateTab(MainNavTab.WAN_TOOLS)
                        }
                    )
                }
            }
        }

        // Live scan progress pill when scanning LAN standalone
        if (isScanning && !fullSweepBusy) {
            item {
                HyperCard(padding = 14.dp) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(scanStatus, color = p.textPrimary, fontSize = 12.5.sp, fontWeight = FontWeight.Medium, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Spacer(Modifier.width(8.dp))
                        Text("${(scanProgress * 100).toInt()}%", color = HyperColors.HyperEmerald, fontFamily = FontFamily.Monospace, fontSize = 12.sp, fontWeight = FontWeight.Bold)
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

        // Interactive LAN/WAN Topology Map Card
        item {
            HyperTopologyMapCard(
                localNet = localNet,
                wan = wan,
                devices = devices,
                onSelectDevice = onSelectDevice
            )
        }

        // Cross-Layer Threat Correlation Findings
        if (correlation.findings.isNotEmpty()) {
            item {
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
                                Text("→ ${f.recommendedAction}", color = HyperColors.HyperBlue, fontSize = 11.sp)
                            }
                        }
                    }
                }
            }
        }

        // Quick PCAP Export Banner if file recorded
        val readyPcap = lastPcapPath
        if (readyPcap != null && !pcapRecording) {
            item {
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
                            Icon(Icons.Rounded.FileDownload, null, tint = HyperColors.HyperBlue)
                            Column {
                                Text("Bản ghi PCAP sẵn sàng (Wireshark)", color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                                Text(readyPcap.substringAfterLast("/"), color = p.textSecondary, fontFamily = FontFamily.Monospace, fontSize = 11.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            }
                        }
                        Spacer(Modifier.width(8.dp))
                        HyperBadge("Xuất / Share", HyperColors.HyperBlue)
                    }
                }
            }
        }

        // Real-Time DPI Traffic Telemetry Card
        item {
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

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    MetricMini("Gói kiểm tra", totalPackets.toString(), HyperColors.HyperBlue)
                    MetricMini("Đã chặn", blockedPackets.toString(), HyperColors.HyperCrimson)
                    MetricMini("Đẩy ra (OUT)", formatBytes(bytesOut), HyperColors.HyperIndigo)
                    MetricMini("Nhận về (IN)", formatBytes(bytesIn), HyperColors.HyperEmerald)
                }
            }
        }

        // Enterprise Infrastructure Bento Summary (Devices & WAN)
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                HyperCard(
                    modifier = Modifier.weight(1f),
                    padding = 14.dp,
                    onClick = { onNavigateTab(MainNavTab.DEVICES) }
                ) {
                    Icon(Icons.Rounded.Router, null, tint = HyperColors.HyperBlue, modifier = Modifier.size(22.dp))
                    Spacer(Modifier.height(6.dp))
                    Text("Hạ tầng & Camera", color = p.textSecondary, fontSize = 11.5.sp)
                    Text("$infraCount Router • $cameraCount Cam", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 13.5.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    Text("${devices.size} tổng tài sản LAN", color = p.textMuted, fontSize = 11.sp)
                }
                HyperCard(
                    modifier = Modifier.weight(1f),
                    padding = 14.dp,
                    onClick = onOpenWanSubTab
                ) {
                    Icon(Icons.Rounded.Public, null, tint = HyperColors.HyperCyan, modifier = Modifier.size(22.dp))
                    Spacer(Modifier.height(6.dp))
                    Text("Đường truyền WAN", color = p.textSecondary, fontSize = 11.5.sp)
                    Text(
                        text = wan.publicIp,
                        color = p.textPrimary,
                        fontWeight = FontWeight.Bold,
                        fontFamily = FontFamily.Monospace,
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

        // Recent Critical / High Security Alerts with 1-Tap AI Diagnosis
        item {
            HyperSectionTitle(
                title = "Cảnh báo An ninh mới nhất (${alerts.size})",
                actionText = "Xem tất cả",
                onAction = onOpenPacketsSubTab
            )
        }

        if (alerts.isEmpty()) {
            item {
                HyperCard(padding = 16.dp) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        Icon(Icons.Rounded.CheckCircle, null, tint = HyperColors.HyperEmerald, modifier = Modifier.size(28.dp))
                        Column {
                            Text("Chưa ghi nhận cảnh báo xâm nhập nào", color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                            Text("Bấm 'Quét 360° + AI' hoặc bật DPI Firewall để chủ động giám sát LAN/WAN.", color = p.textSecondary, fontSize = 12.sp)
                        }
                    }
                }
            }
        } else {
            items(alerts.take(5), key = { it.id }) { alert ->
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
                        Text(formatTimestamp(alert.timestampMs), color = p.textMuted, fontFamily = FontFamily.Monospace, fontSize = 11.sp)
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
                        onClick = { onAnalyzeAlertWithAi(alert) }
                    )
                }
            }
        }
    }

    pendingHighRiskRouterAction?.let { act ->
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
fun SensorCoverageRow(items: List<SensorCoverageItem>) {
    val p = LocalHyperPalette.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        items.forEach { item ->
            val dotColor = if (item.active) HyperColors.HyperEmerald else p.textMuted.copy(alpha = 0.45f)
            val bgColor = if (item.active) HyperColors.HyperEmerald.copy(alpha = if (p.isDark) 0.16f else 0.10f) else p.surfaceSubtle
            Row(
                modifier = Modifier
                    .clip(RoundedCornerShape(12.dp))
                    .background(bgColor)
                    .border(
                        1.dp,
                        if (item.active) HyperColors.HyperEmerald.copy(alpha = 0.30f) else p.border,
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
                        color = if (item.active) HyperColors.HyperEmerald else p.textMuted,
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
private fun MetricMini(label: String, value: String, color: Color) {
    val p = LocalHyperPalette.current
    Column {
        Text(label, color = p.textMuted, fontSize = 10.5.sp)
        Text(
            text = value,
            color = color,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.Bold,
            fontSize = 13.sp
        )
    }
}
