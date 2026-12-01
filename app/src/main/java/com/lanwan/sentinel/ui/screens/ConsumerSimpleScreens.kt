package com.lanwan.sentinel.ui.screens

import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Send
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.lanwan.sentinel.BuildConfig
import com.lanwan.sentinel.engine.ai.AiUserReportParser
import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.MainViewModel
import com.lanwan.sentinel.ui.components.*
import com.lanwan.sentinel.ui.theme.HyperColors
import com.lanwan.sentinel.ui.theme.LocalHyperPalette
import java.io.File
import java.util.Locale

enum class ConsumerNavTab(val label: String, val icon: ImageVector) {
    HOME("Trang chủ", Icons.Rounded.Home),
    DEVICES("Thiết bị", Icons.Rounded.Devices),
    SETTINGS("Cài đặt", Icons.Rounded.Tune)
}

/**
 * Calm, zero-jargon top header for everyday non-technical users.
 * Offers an instant 1-tap switch to IT Pro Mode whenever an IT engineer wants full 5-tab NOC tools.
 */
@Composable
fun ConsumerTopHeader(
    darkTheme: Boolean,
    onToggleTheme: () -> Unit,
    onSwitchToItPro: () -> Unit
) {
    val p = LocalHyperPalette.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 8.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(Modifier.weight(1f)) {
            Text(
                text = "NetSentinel",
                color = p.textPrimary,
                fontWeight = FontWeight.ExtraBold,
                fontSize = 21.sp,
                maxLines = 1
            )
            Text(
                text = "Trợ lý kiểm tra & bảo vệ Wi-Fi đơn giản",
                color = p.textSecondary,
                fontSize = 11.5.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        Spacer(Modifier.width(8.dp))
        Row(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Surface(
                shape = RoundedCornerShape(50),
                color = HyperColors.HyperIndigo.copy(alpha = if (p.isDark) 0.24f else 0.12f),
                border = BorderStroke(1.dp, HyperColors.HyperIndigo.copy(alpha = 0.30f)),
                modifier = Modifier
                    .clip(RoundedCornerShape(50))
                    .clickable(onClick = onSwitchToItPro)
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Icon(Icons.Rounded.Terminal, contentDescription = null, tint = HyperColors.HyperIndigo, modifier = Modifier.size(14.dp))
                    Text("Kỹ sư IT", color = HyperColors.HyperIndigo, fontSize = 11.5.sp, fontWeight = FontWeight.Bold)
                }
            }
            Box(
                modifier = Modifier
                    .size(34.dp)
                    .clip(CircleShape)
                    .background(p.surface)
                    .border(1.dp, p.border, CircleShape)
                    .clickable(onClick = onToggleTheme),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = if (darkTheme) Icons.Rounded.LightMode else Icons.Rounded.DarkMode,
                    contentDescription = "Đổi giao diện",
                    tint = p.textPrimary,
                    modifier = Modifier.size(17.dp)
                )
            }
        }
    }
}

@Composable
fun ConsumerBottomBar(
    selectedTab: ConsumerNavTab,
    unknownDevicesCount: Int,
    onSelect: (ConsumerNavTab) -> Unit
) {
    val p = LocalHyperPalette.current
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .background(
                Brush.verticalGradient(
                    colors = listOf(
                        Color.Transparent,
                        p.background.copy(alpha = 0.90f),
                        p.background.copy(alpha = 0.98f)
                    )
                )
            )
            .navigationBarsPadding()
            .padding(horizontal = 24.dp, vertical = 10.dp),
        contentAlignment = Alignment.Center
    ) {
        Surface(
            shape = RoundedCornerShape(30.dp),
            color = p.surface.copy(alpha = 0.98f),
            border = BorderStroke(1.dp, p.border),
            shadowElevation = if (p.isDark) 8.dp else 12.dp
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 8.dp, vertical = 6.dp),
                horizontalArrangement = Arrangement.SpaceEvenly,
                verticalAlignment = Alignment.CenterVertically
            ) {
                ConsumerNavTab.entries.forEach { tab ->
                    val selected = tab == selectedTab
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .clip(RoundedCornerShape(22.dp))
                            .background(if (selected) HyperColors.HyperBlue.copy(alpha = 0.14f) else Color.Transparent)
                            .clickable { onSelect(tab) }
                            .padding(vertical = 7.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            Box {
                                Icon(
                                    imageVector = tab.icon,
                                    contentDescription = tab.label,
                                    tint = if (selected) HyperColors.HyperBlue else p.textMuted,
                                    modifier = Modifier.size(22.dp)
                                )
                                if (tab == ConsumerNavTab.DEVICES && unknownDevicesCount > 0) {
                                    Box(
                                        modifier = Modifier
                                            .align(Alignment.TopEnd)
                                            .offset(x = 4.dp, y = (-2).dp)
                                            .size(8.dp)
                                            .clip(CircleShape)
                                            .background(HyperColors.HyperCrimson)
                                    )
                                }
                            }
                            Spacer(Modifier.height(2.dp))
                            Text(
                                text = tab.label,
                                color = if (selected) HyperColors.HyperBlue else p.textMuted,
                                fontSize = 11.sp,
                                fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                                maxLines = 1
                            )
                        }
                    }
                }
            }
        }
    }
}

/**
 * TAB 1 (Consumer Simple Mode):
 * 1 traffic-light hero, 4 everyday indicators, 1 big "Kiểm tra & Tối ưu mạng ngay" button,
 * and a crystal-clear plain-Vietnamese AI answer card (technical dossier tucked neatly away).
 */
@Composable
fun ConsumerHomeScreen(
    vm: MainViewModel,
    onRequestBiometricGate: (reason: String, onAuthenticated: () -> Unit) -> Unit,
    onInstallApk: (File) -> Unit,
    onOpenDevicesTab: () -> Unit,
    onOpenSettingsTab: () -> Unit,
    onOpenModemBrowser: () -> Unit
) {
    val p = LocalHyperPalette.current
    val localNet by vm.repo.localNetwork.collectAsState()
    val wan by vm.repo.wanTelemetry.collectAsState()
    val devices by vm.repo.devices.collectAsState()
    val wifiScan by vm.repo.wifiScan.collectAsState()
    val correlation by vm.repo.correlationReport.collectAsState()
    val forensics by vm.repo.lastForensicsReport.collectAsState()
    val finalReport by vm.repo.lastFinalUserReport.collectAsState()
    val aiConfig by vm.repo.aiConfig.collectAsState()
    val aiAutoObserver by vm.repo.aiAutoObserver.collectAsState()
    val networkSwitchNotice by vm.repo.lastNetworkSwitch.collectAsState()
    val bioLock by vm.repo.biometricLockEnabled.collectAsState()
    val fullSweepBusy by vm.fullSweepBusy.collectAsState()
    val fullSweepStatus by vm.fullSweepStatus.collectAsState()
    val autopilotProgress by vm.autopilotProgress.collectAsState()
    val routerActionBusy by vm.routerActionBusy.collectAsState()
    val speedTestBusy by vm.speedTestBusy.collectAsState()
    val otaUpdate by vm.otaUpdateInfo.collectAsState()
    val otaBusy by vm.otaBusy.collectAsState()
    val otaProgress by vm.otaDownloadProgress.collectAsState()

    var userQuestion by remember { mutableStateOf("") }
    var showTechDetails by remember { mutableStateOf(false) }

    val onlineCount = devices.count { it.isOnline }
    val strangers = remember(devices) { devices.filter { it.isOnline && !it.isTrusted } }
    val strangerCount = strangers.size
    val healthScore = remember(devices, wifiScan, correlation, finalReport) {
        finalReport?.overallScore ?: minOf(vm.repo.computeSecurityScore(), correlation.healthScore).coerceIn(0, 100)
    }
    val animatedScoreSweep by animateFloatAsState(
        targetValue = 270f * (healthScore / 100f),
        animationSpec = tween(750),
        label = "consumerScoreArc"
    )
    val hasMatchingRouter = remember(vm.repo.routers.collectAsState().value, localNet, vm.repo.activeProfileId.collectAsState().value) {
        vm.repo.findMatchingRouterForCurrentNetwork() != null
    }

    // Plain-language 4-pillar health & progress bars (ZERO jargon!)
    val wifiHealthLabel = when {
        !localNet.isConnected -> "Chưa bật"
        localNet.transportType.equals("CELLULAR", true) -> "Đang dùng 4G/5G"
        (forensics?.wifiCongestionScore ?: 0) >= 60 -> "Sóng bị nhiễu"
        localNet.rssiDbm in -120..-76 -> "Sóng hơi yếu"
        else -> "Sóng khỏe"
    }
    val wifiScoreRatio = when {
        !localNet.isConnected -> 0.10f
        localNet.transportType.equals("CELLULAR", true) -> 0.82f
        (forensics?.wifiCongestionScore ?: 0) > 0 -> (1f - (forensics!!.wifiCongestionScore / 100f)).coerceIn(0.18f, 0.96f)
        localNet.rssiDbm in -120..-76 -> 0.48f
        else -> 0.92f
    }
    val wifiHealthColor = when (wifiHealthLabel) {
        "Sóng bị nhiễu", "Sóng hơi yếu" -> HyperColors.HyperAmber
        "Chưa bật" -> p.textMuted
        else -> HyperColors.HyperEmerald
    }

    val speedHealthLabel = when (forensics?.bottleneckOrigin) {
        BottleneckOrigin.WAN_OFFLINE -> "Mất Internet"
        BottleneckOrigin.WIFI_LOCAL_BOTTLENECK -> "Chậm tại Wi-Fi"
        BottleneckOrigin.ISP_WAN_BOTTLENECK -> "Chậm nhà mạng"
        BottleneckOrigin.DNS_BOTTLENECK -> "DNS bị chậm"
        BottleneckOrigin.HEALTHY -> if (forensics?.bufferbloatDeltaMs ?: 0.0 >= 50.0) "Lag khi tải nặng" else "Nhanh & ổn định"
        null -> if (localNet.isConnected) "Chưa đo sâu" else "Ngoại tuyến"
    }
    val speedScoreRatio = when (forensics?.bottleneckOrigin) {
        BottleneckOrigin.WAN_OFFLINE -> 0.08f
        BottleneckOrigin.WIFI_LOCAL_BOTTLENECK, BottleneckOrigin.ISP_WAN_BOTTLENECK -> 0.42f
        BottleneckOrigin.DNS_BOTTLENECK -> 0.56f
        BottleneckOrigin.HEALTHY -> if ((forensics?.bufferbloatDeltaMs ?: 0.0) >= 50.0) 0.65f else 0.94f
        null -> if (localNet.isConnected) 0.60f else 0.10f
    }
    val speedHealthColor = when {
        forensics?.bottleneckOrigin == BottleneckOrigin.WAN_OFFLINE -> HyperColors.HyperCrimson
        speedHealthLabel.startsWith("Chậm") || speedHealthLabel.startsWith("DNS") || speedHealthLabel.startsWith("Lag") -> HyperColors.HyperAmber
        forensics?.bottleneckOrigin == BottleneckOrigin.HEALTHY -> HyperColors.HyperEmerald
        else -> HyperColors.HyperBlue
    }

    val secFaultsCount = (forensics?.hiddenFaults?.size ?: 0) + strangerCount
    val secHealthLabel = when {
        strangerCount > 0 -> "Có $strangerCount máy lạ"
        secFaultsCount > 0 -> "$secFaultsCount điểm cần khóa"
        finalReport != null || forensics != null -> "An toàn"
        else -> "Chưa kiểm tra"
    }
    val secScoreRatio = when {
        strangerCount > 0 -> 0.30f
        secFaultsCount > 0 -> (1f - secFaultsCount * 0.14f).coerceIn(0.28f, 0.78f)
        finalReport != null || forensics != null -> 0.95f
        else -> 0.62f
    }
    val secHealthColor = when {
        strangerCount > 0 -> HyperColors.HyperCrimson
        secFaultsCount > 0 -> HyperColors.HyperAmber
        finalReport != null || forensics != null -> HyperColors.HyperEmerald
        else -> HyperColors.HyperBlue
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 6.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // OTA Update Banner (simple 1-tap)
        otaUpdate?.let { upd ->
            item {
                HyperCard(padding = 14.dp) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(Modifier.weight(1f)) {
                            HyperBadge("Có bản nâng cấp mới v${upd.versionName}", HyperColors.HyperBlue)
                            Spacer(Modifier.height(4.dp))
                            Text("Bấm Cập nhật để nhận phiên bản thông minh và ổn định hơn.", color = p.textSecondary, fontSize = 12.sp)
                        }
                        Spacer(Modifier.width(8.dp))
                        HyperPrimaryButton(
                            text = if (otaBusy) "${(otaProgress * 100).toInt()}%" else "Cập nhật",
                            icon = Icons.Rounded.SystemUpdateAlt,
                            compact = true,
                            enabled = !otaBusy,
                            onClick = { vm.downloadAndInstallOta(onInstallApk) }
                        )
                    }
                    if (otaBusy) {
                        Spacer(Modifier.height(8.dp))
                        LinearProgressIndicator(
                            progress = { otaProgress },
                            modifier = Modifier.fillMaxWidth().height(5.dp).clip(RoundedCornerShape(50))
                        )
                    }
                }
            }
        }

        // Plain-language Auto-Profile Switch Notice
        networkSwitchNotice?.let { sw ->
            item {
                HyperCard(padding = 14.dp) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        HyperBadge("Đã tự chuyển sang mạng mới", HyperColors.HyperEmerald)
                        TextButton(onClick = { vm.repo.dismissNetworkSwitchNotice() }, contentPadding = PaddingValues(horizontal = 6.dp)) {
                            Text("Đóng", fontSize = 11.5.sp)
                        }
                    }
                    Text(
                        text = sw.profileName.ifBlank { sw.currentLabel },
                        color = p.textPrimary,
                        fontWeight = FontWeight.Bold,
                        fontSize = 14.sp,
                        modifier = Modifier.padding(top = 2.dp)
                    )
                    Text(
                        text = if (sw.restoredFromCache) {
                            "Ứng dụng đã tự nhận ra mạng quen này và tách sạch dữ liệu của mạng trước đó."
                        } else {
                            "Ứng dụng đã tự tạo hồ sơ mới trắng sạch cho mạng này để không bị lẫn thiết bị cũ."
                        },
                        color = p.textSecondary,
                        fontSize = 12.sp,
                        modifier = Modifier.padding(top = 2.dp)
                    )
                }
            }
        }

        // 1. Flagship Animated Score Gauge Hero Card + 1 Big Hero CTA Button + 4-Step Live Checklist
        item {
            val heroBrush = when (finalReport?.status) {
                SimpleHealthStatus.NGUY_HIEM -> Brush.linearGradient(listOf(Color(0xFFDC2626), Color(0xFF991B1B)))
                SimpleHealthStatus.CAN_CHU_Y -> Brush.linearGradient(listOf(Color(0xFFD97706), Color(0xFFB45309)))
                SimpleHealthStatus.AN_TOAN -> Brush.linearGradient(listOf(Color(0xFF059669), Color(0xFF047857)))
                null -> Brush.linearGradient(listOf(Color(0xFF0A66FF), Color(0xFF1D4ED8), Color(0xFF4338CA)))
            }

            Surface(
                modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(30.dp)),
                shape = RoundedCornerShape(30.dp),
                shadowElevation = if (p.isDark) 4.dp else 12.dp
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(heroBrush)
                        .padding(18.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(14.dp)
                    ) {
                        Box(
                            modifier = Modifier.size(82.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Canvas(modifier = Modifier.fillMaxSize()) {
                                drawArc(
                                    color = Color.White.copy(alpha = 0.24f),
                                    startAngle = 135f,
                                    sweepAngle = 270f,
                                    useCenter = false,
                                    style = Stroke(width = 14f, cap = StrokeCap.Round)
                                )
                                drawArc(
                                    color = Color.White,
                                    startAngle = 135f,
                                    sweepAngle = animatedScoreSweep,
                                    useCenter = false,
                                    style = Stroke(width = 14f, cap = StrokeCap.Round)
                                )
                            }
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                Text(
                                    text = "$healthScore",
                                    color = Color.White,
                                    fontWeight = FontWeight.ExtraBold,
                                    fontSize = 24.sp
                                )
                                Text(
                                    text = "ĐIỂM",
                                    color = Color.White.copy(alpha = 0.85f),
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 9.5.sp
                                )
                            }
                        }
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(
                                text = finalReport?.status?.labelVi ?: "Chào bạn! Mạng hôm nay thế nào?",
                                color = Color.White,
                                fontWeight = FontWeight.ExtraBold,
                                fontSize = 17.5.sp,
                                maxLines = 2
                            )
                            Text(
                                text = finalReport?.headline?.ifBlank { null }
                                    ?: "Bấm 1 nút bên dưới, AI sẽ dò toàn bộ Wi-Fi, đo độ mượt, tìm máy lạ và xử lý gọn cho bạn.",
                                color = Color.White.copy(alpha = 0.92f),
                                fontSize = 12.5.sp,
                                lineHeight = 17.sp,
                                maxLines = 3
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                if ((finalReport?.rootCauseConfidencePct ?: 0) > 0) {
                                    HyperBadge("Độ chắc chắn ${finalReport!!.rootCauseConfidencePct}%", Color.White, onDarkSurface = true)
                                }
                                if (forensics?.bufferbloatGrade?.isNotBlank() == true) {
                                    HyperBadge("Độ mượt ${forensics!!.bufferbloatGrade}", Color.White, onDarkSurface = true)
                                }
                            }
                        }
                    }

                    // ONE BIG HERO BUTTON
                    Button(
                        onClick = {
                            vm.runAiAutopilotRequest("Kiểm tra sâu toàn bộ Wi-Fi, tốc độ đường truyền, cục phát và thiết bị lạ, giải thích nguyên nhân thật dễ hiểu và sửa giúp mình")
                        },
                        enabled = !fullSweepBusy,
                        modifier = Modifier.fillMaxWidth().height(54.dp),
                        shape = RoundedCornerShape(18.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = Color.White,
                            contentColor = Color(0xFF0A3D91),
                            disabledContainerColor = Color.White.copy(alpha = 0.76f),
                            disabledContentColor = Color(0xFF0A3D91)
                        ),
                        elevation = ButtonDefaults.buttonElevation(defaultElevation = 0.dp)
                    ) {
                        Icon(
                            imageVector = if (fullSweepBusy) Icons.Rounded.Sync else Icons.Rounded.AutoAwesome,
                            contentDescription = null,
                            modifier = Modifier.size(20.dp)
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = if (fullSweepBusy) "AI đang điều tra 3 vòng..." else "Kiểm tra & Tối ưu mạng ngay",
                            fontWeight = FontWeight.ExtraBold,
                            fontSize = 14.5.sp
                        )
                    }

                    if (fullSweepBusy) {
                        val stepIdx = when {
                            autopilotProgress < 0.58f -> 0
                            autopilotProgress < 0.78f -> 1
                            autopilotProgress < 0.93f -> 2
                            else -> 3
                        }
                        val steps = listOf(
                            "1. Tìm thiết bị & quét sóng Wi-Fi",
                            "2. Đo độ trễ, Bufferbloat, DNS & cục phát",
                            "3. AI điều tra 8 tầng & kiểm chứng chéo",
                            "4. Tự xử lý & kiểm chứng lại thực tế"
                        )
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(16.dp))
                                .background(Color.Black.copy(alpha = 0.20f))
                                .padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(5.dp)
                        ) {
                            Text(
                                text = fullSweepStatus,
                                color = Color.White,
                                fontWeight = FontWeight.Bold,
                                fontSize = 12.sp
                            )
                            LinearProgressIndicator(
                                progress = { autopilotProgress.coerceIn(0.06f, 1f) },
                                modifier = Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(50)),
                                color = Color.White,
                                trackColor = Color.White.copy(alpha = 0.25f)
                            )
                            Spacer(Modifier.height(2.dp))
                            steps.forEachIndexed { idx, label ->
                                val marker = when {
                                    idx < stepIdx -> "✓"
                                    idx == stepIdx -> "●"
                                    else -> "○"
                                }
                                Text(
                                    text = "$marker $label",
                                    color = if (idx <= stepIdx) Color.White else Color.White.copy(alpha = 0.55f),
                                    fontSize = 11.sp,
                                    fontWeight = if (idx == stepIdx) FontWeight.Bold else FontWeight.Normal
                                )
                            }
                        }
                    }
                }
            }
        }

        // 1.5 Instant Stranger Alert Spotlight (only shown when unknown devices are connected!)
        if (strangers.isNotEmpty()) {
            item {
                HyperCard(padding = 14.dp, cornerRadius = 22.dp, onClick = onOpenDevicesTab) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(38.dp)
                                    .clip(CircleShape)
                                    .background(HyperColors.HyperCrimson.copy(alpha = 0.14f)),
                                contentAlignment = Alignment.Center
                            ) {
                                Icon(Icons.Rounded.PersonSearch, null, tint = HyperColors.HyperCrimson, modifier = Modifier.size(20.dp))
                            }
                            Column {
                                Text(
                                    text = "Phát hiện $strangerCount thiết bị lạ đang dùng Wi-Fi",
                                    color = HyperColors.HyperCrimson,
                                    fontWeight = FontWeight.ExtraBold,
                                    fontSize = 13.5.sp
                                )
                                Text(
                                    text = strangers.take(2).joinToString(" • ") { it.displayName.ifBlank { it.ip } },
                                    color = p.textSecondary,
                                    fontSize = 11.5.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                        HyperBadge("Kiểm tra", HyperColors.HyperCrimson)
                    }
                }
            }
        }

        // 2. 4 Everyday Visual Health Radar Cards (2x2 Grid with Progress Bars — Zero Jargon!)
        item {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    SimpleStatusTile(
                        title = "Sóng Wi-Fi",
                        value = wifiHealthLabel,
                        icon = Icons.Rounded.Wifi,
                        color = wifiHealthColor,
                        progress = wifiScoreRatio,
                        modifier = Modifier.weight(1f)
                    )
                    SimpleStatusTile(
                        title = "Đường truyền",
                        value = speedHealthLabel,
                        icon = Icons.Rounded.Speed,
                        color = speedHealthColor,
                        progress = speedScoreRatio,
                        modifier = Modifier.weight(1f)
                    )
                }
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    SimpleStatusTile(
                        title = "Thiết bị đang dùng",
                        value = "$onlineCount máy kết nối",
                        icon = Icons.Rounded.Devices,
                        color = if (strangerCount > 0) HyperColors.HyperCrimson else HyperColors.HyperBlue,
                        progress = if (strangerCount > 0) 0.35f else 0.90f,
                        modifier = Modifier.weight(1f),
                        onClick = onOpenDevicesTab
                    )
                    SimpleStatusTile(
                        title = "Mức độ an toàn",
                        value = secHealthLabel,
                        icon = Icons.Rounded.Shield,
                        color = secHealthColor,
                        progress = secScoreRatio,
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        // 2.5 1-Tap Live Speed Test Strip right on Home
        item {
            HyperCard(padding = 14.dp, cornerRadius = 22.dp) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("Tốc độ mạng thực tế", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                        Spacer(Modifier.height(3.dp))
                        val speedLine = if (wan.downloadMbps > 0.0 || wan.uploadMbps > 0.0) {
                            "Tải xuống ${String.format(Locale.US, "%.1f", wan.downloadMbps)} Mbps • Tải lên ${String.format(Locale.US, "%.1f", wan.uploadMbps)} Mbps"
                        } else if (speedTestBusy) {
                            wan.speedTestStatus.ifBlank { "Đang đo tốc độ thực tế..." }
                        } else {
                            "Bấm đo nhanh để biết gói cước nhà mạng có chạy đủ tốc độ không"
                        }
                        Text(speedLine, color = p.textSecondary, fontSize = 11.5.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
                    }
                    Spacer(Modifier.width(10.dp))
                    HyperTonalButton(
                        text = if (speedTestBusy) "Đang đo..." else "Đo tốc độ",
                        icon = Icons.Rounded.Speed,
                        accentColor = HyperColors.HyperBlue,
                        compact = true,
                        enabled = !speedTestBusy && localNet.isConnected,
                        onClick = { vm.runWanSpeedTest() }
                    )
                }
            }
        }

        // 3. Plain-Language Result Card (shows right after hero when available!)
        val report = finalReport
        if (report != null) {
            item {
                ConsumerFinalAnswerCard(
                    report = report,
                    hasMatchingRouter = hasMatchingRouter,
                    routerActionBusy = routerActionBusy,
                    showTechDetails = showTechDetails,
                    onToggleTechDetails = { showTechDetails = !showTechDetails },
                    onApproveAction = { act ->
                        val run = { vm.executeAiRouterAction(act) }
                        if (bioLock && act.target != RouterCommandTarget.LOCAL_DPI_RULE) {
                            onRequestBiometricGate("Xác nhận để AI sửa giúp: ${AiUserReportParser.toPlainVietnameseActionLabel(act)}", run)
                        } else {
                            run()
                        }
                    },
                    onApproveRule = { rule ->
                        vm.repo.addFirewallRule(rule.type, rule.value, "[AI Trợ lý] ${rule.reason}")
                        vm.postToast("Đã bật chặn ${rule.value} thành công!")
                    },
                    onOpenModemBrowser = onOpenModemBrowser
                )
            }
        }

        // 4. Ask AI in Everyday Language + 4 Instant Presets
        item {
            HyperCard {
                Text("Hỏi AI bằng ngôn ngữ bình thường", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                Spacer(Modifier.height(8.dp))
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        HyperTonalButton(
                            text = "Sao mạng bị lag?",
                            icon = Icons.Rounded.Speed,
                            compact = true,
                            enabled = !fullSweepBusy,
                            modifier = Modifier.weight(1f),
                            onClick = { vm.runAiAutopilotRequest("Tại sao mạng nhà mình bị chậm hoặc lag? Do Wi-Fi hay do nhà mạng, chỉ mình cách xử lý dễ nhất") }
                        )
                        HyperTonalButton(
                            text = "Có ai dùng chùa?",
                            icon = Icons.Rounded.PersonSearch,
                            accentColor = HyperColors.HyperCrimson,
                            compact = true,
                            enabled = !fullSweepBusy,
                            modifier = Modifier.weight(1f),
                            onClick = { vm.runAiAutopilotRequest("Kiểm tra xem có máy lạ nào đang dùng ké Wi-Fi nhà mình không, nêu đúng tên thiết bị và chặn giúp mình") }
                        )
                    }
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        HyperTonalButton(
                            text = "Camera có lộ không?",
                            icon = Icons.Rounded.Videocam,
                            accentColor = HyperColors.HyperIndigo,
                            compact = true,
                            enabled = !fullSweepBusy,
                            modifier = Modifier.weight(1f),
                            onClick = { vm.runAiAutopilotRequest("Kiểm tra xem Camera và cục phát Wi-Fi nhà mình có bị hở bảo mật hay lộ hình ảnh ra ngoài không") }
                        )
                        HyperTonalButton(
                            text = "Mở trang Modem",
                            icon = Icons.Rounded.Language,
                            accentColor = HyperColors.HyperEmerald,
                            compact = true,
                            modifier = Modifier.weight(1f),
                            onClick = onOpenModemBrowser
                        )
                    }
                }
                Spacer(Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = userQuestion,
                        onValueChange = { userQuestion = it },
                        modifier = Modifier.weight(1f),
                        placeholder = { Text("VD: Wi-Fi phòng ngủ yếu, chỉnh sao?", fontSize = 12.sp) },
                        singleLine = true,
                        shape = RoundedCornerShape(16.dp)
                    )
                    HyperPrimaryButton(
                        text = "Hỏi",
                        icon = Icons.AutoMirrored.Rounded.Send,
                        compact = true,
                        enabled = !fullSweepBusy && userQuestion.isNotBlank(),
                        onClick = {
                            val q = userQuestion
                            userQuestion = ""
                            vm.runAiAutopilotRequest(q)
                        }
                    )
                }

                if (!aiConfig.isConfigured) {
                    Spacer(Modifier.height(10.dp))
                    HyperOutlineButton(
                        text = "Cài Khóa AI trong Cài đặt để AI phân tích sâu hơn",
                        icon = Icons.Rounded.Key,
                        compact = true,
                        accentColor = HyperColors.HyperBlue,
                        modifier = Modifier.fillMaxWidth(),
                        onClick = onOpenSettingsTab
                    )
                } else {
                    Spacer(Modifier.height(8.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("Tự động sửa lỗi an toàn giúp bạn", color = p.textSecondary, fontSize = 12.sp, fontWeight = FontWeight.Medium)
                        Switch(
                            checked = aiAutoObserver.aiAutoFixSafeEnabled,
                            onCheckedChange = { vm.toggleAiAutoFixSafe(it) }
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun SimpleStatusTile(
    title: String,
    value: String,
    icon: ImageVector,
    color: Color,
    progress: Float = 0.75f,
    modifier: Modifier = Modifier,
    onClick: (() -> Unit)? = null
) {
    val p = LocalHyperPalette.current
    HyperCard(modifier = modifier, padding = 12.dp, cornerRadius = 20.dp, onClick = onClick) {
        Column(verticalArrangement = Arrangement.spacedBy(7.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(34.dp)
                        .clip(CircleShape)
                        .background(color.copy(alpha = 0.14f)),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(icon, contentDescription = null, tint = color, modifier = Modifier.size(18.dp))
                }
                Column(Modifier.weight(1f)) {
                    Text(title, color = p.textSecondary, fontSize = 11.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    Text(value, color = color, fontWeight = FontWeight.Bold, fontSize = 12.5.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
            }
            LinearProgressIndicator(
                progress = { progress.coerceIn(0.05f, 1f) },
                modifier = Modifier.fillMaxWidth().height(4.dp).clip(RoundedCornerShape(50)),
                color = color,
                trackColor = color.copy(alpha = 0.16f)
            )
        }
    }
}

@Composable
private fun ConsumerFinalAnswerCard(
    report: AiFinalUserReport,
    hasMatchingRouter: Boolean,
    routerActionBusy: Boolean,
    showTechDetails: Boolean,
    onToggleTechDetails: () -> Unit,
    onApproveAction: (AiRouterAction) -> Unit,
    onApproveRule: (AiSuggestedRule) -> Unit,
    onOpenModemBrowser: () -> Unit
) {
    val p = LocalHyperPalette.current
    val statusColor = when (report.status) {
        SimpleHealthStatus.AN_TOAN -> HyperColors.HyperEmerald
        SimpleHealthStatus.CAN_CHU_Y -> HyperColors.HyperAmber
        SimpleHealthStatus.NGUY_HIEM -> HyperColors.HyperCrimson
    }

    HyperCard {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            HyperBadge("Kết quả kiểm tra sâu", statusColor)
            Text(formatTimestamp(report.generatedAtMs), color = p.textMuted, fontSize = 11.sp)
        }
        Spacer(Modifier.height(8.dp))
        Text(report.headline, color = p.textPrimary, fontWeight = FontWeight.ExtraBold, fontSize = 16.sp, lineHeight = 22.sp)
        if (report.plainSummary.isNotBlank()) {
            Spacer(Modifier.height(6.dp))
            Text(report.plainSummary, color = p.textSecondary, fontSize = 13.sp, lineHeight = 19.sp)
        }

        if (report.autoFixedItems.isNotEmpty()) {
            Spacer(Modifier.height(10.dp))
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(16.dp))
                    .background(HyperColors.HyperEmerald.copy(alpha = if (p.isDark) 0.16f else 0.10f))
                    .padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Text("AI đã tự xử lý giúp bạn:", color = HyperColors.HyperEmerald, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                report.autoFixedItems.forEach { item ->
                    Text("✓ $item", color = p.textPrimary, fontSize = 12.5.sp, lineHeight = 18.sp)
                }
            }
        }

        if (report.verifiedAfterFixItems.isNotEmpty()) {
            Spacer(Modifier.height(8.dp))
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(16.dp))
                    .background(HyperColors.HyperBlue.copy(alpha = if (p.isDark) 0.18f else 0.09f))
                    .border(1.dp, HyperColors.HyperBlue.copy(alpha = 0.26f), RoundedCornerShape(16.dp))
                    .padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Icon(Icons.Rounded.Verified, null, tint = HyperColors.HyperBlue, modifier = Modifier.size(16.dp))
                    Text("AI đã kiểm chứng lại thực tế (Vòng 3):", color = HyperColors.HyperBlue, fontWeight = FontWeight.Bold, fontSize = 12.5.sp)
                }
                report.verifiedAfterFixItems.forEach { proof ->
                    Text("• $proof", color = p.textPrimary, fontSize = 12.sp, lineHeight = 17.sp)
                }
            }
        }

        if (report.foundIssues.isNotEmpty()) {
            Spacer(Modifier.height(12.dp))
            Text("Vấn đề tìm thấy & Cách khắc phục (${report.foundIssues.size})", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 14.sp)
            Spacer(Modifier.height(6.dp))
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                report.foundIssues.forEach { issue ->
                    val ic = severityColor(issue.severity)
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(16.dp))
                            .background(p.surfaceSubtle)
                            .border(1.dp, ic.copy(alpha = 0.28f), RoundedCornerShape(16.dp))
                            .padding(12.dp)
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            Box(Modifier.size(8.dp).clip(CircleShape).background(ic))
                            Text(issue.title, color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                        }
                        Spacer(Modifier.height(4.dp))
                        Text(issue.explanation, color = p.textSecondary, fontSize = 12.sp, lineHeight = 17.sp)
                        Spacer(Modifier.height(6.dp))
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .background(HyperColors.HyperBlue.copy(alpha = if (p.isDark) 0.16f else 0.09f))
                                .padding(10.dp)
                        ) {
                            Text("Cách xử lý đơn giản:", color = HyperColors.HyperBlue, fontWeight = FontWeight.Bold, fontSize = 11.5.sp)
                            Text(issue.howToFix, color = p.textPrimary, fontSize = 12.sp, lineHeight = 17.sp, modifier = Modifier.padding(top = 2.dp))
                        }
                    }
                }
            }
        } else {
            Spacer(Modifier.height(10.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(HyperColors.HyperEmerald.copy(alpha = 0.10f))
                    .padding(12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Icon(Icons.Rounded.ThumbUp, null, tint = HyperColors.HyperEmerald, modifier = Modifier.size(20.dp))
                Text("Mạng đang ổn định, không phát hiện lỗi ẩn nghiêm trọng nào.", color = p.textPrimary, fontSize = 12.5.sp, fontWeight = FontWeight.Medium)
            }
        }

        val executablePending = report.pendingActions.filter { it.riskLevel != CommandRiskLevel.BLOCKED }
        if (executablePending.isNotEmpty() || report.pendingRules.isNotEmpty()) {
            Spacer(Modifier.height(12.dp))
            Text("Bấm để xử lý ngay:", color = HyperColors.HyperIndigo, fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
            Spacer(Modifier.height(6.dp))
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                executablePending.forEach { act ->
                    val canRun = act.target == RouterCommandTarget.LOCAL_DPI_RULE || hasMatchingRouter
                    HyperPrimaryButton(
                        text = AiUserReportParser.toPlainVietnameseActionLabel(act),
                        icon = Icons.Rounded.AutoFixHigh,
                        accentColor = HyperColors.HyperIndigo,
                        compact = true,
                        enabled = !routerActionBusy && canRun,
                        modifier = Modifier.fillMaxWidth(),
                        onClick = { onApproveAction(act) }
                    )
                }
                report.pendingRules.forEach { r ->
                    HyperTonalButton(
                        text = "Chặn ${r.value} (${r.reason})",
                        icon = Icons.Rounded.Shield,
                        accentColor = HyperColors.HyperCrimson,
                        compact = true,
                        modifier = Modifier.fillMaxWidth(),
                        onClick = { onApproveRule(r) }
                    )
                }
                if (executablePending.any { it.target != RouterCommandTarget.LOCAL_DPI_RULE } && !hasMatchingRouter) {
                    HyperOutlineButton(
                        text = "Mở trang Modem để chỉnh trực tiếp cùng AI",
                        icon = Icons.Rounded.Language,
                        compact = true,
                        accentColor = HyperColors.HyperBlue,
                        modifier = Modifier.fillMaxWidth(),
                        onClick = onOpenModemBrowser
                    )
                }
            }
        }

        if (report.bestAdvice.isNotEmpty()) {
            Spacer(Modifier.height(12.dp))
            Text("Mẹo giúp mạng nhà nhanh & an toàn hơn", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
            Spacer(Modifier.height(6.dp))
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(p.surfaceSubtle)
                    .padding(11.dp),
                verticalArrangement = Arrangement.spacedBy(5.dp)
            ) {
                report.bestAdvice.forEach { tip ->
                    Text("• $tip", color = p.textSecondary, fontSize = 12.sp, lineHeight = 17.sp)
                }
            }
        }

        if (report.technicalReport.isNotBlank()) {
            Spacer(Modifier.height(10.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .clickable(onClick = onToggleTechDetails)
                    .padding(vertical = 6.dp, horizontal = 4.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = if (showTechDetails) "Ẩn hồ sơ điều tra sâu" else "Xem hồ sơ điều tra phần chìm (IT)",
                    color = HyperColors.HyperBlue,
                    fontWeight = FontWeight.SemiBold,
                    fontSize = 12.sp
                )
                Icon(
                    imageVector = if (showTechDetails) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                    contentDescription = null,
                    tint = HyperColors.HyperBlue,
                    modifier = Modifier.size(18.dp)
                )
            }
            if (showTechDetails) {
                Spacer(Modifier.height(4.dp))
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .background(p.surfaceSubtle)
                        .padding(12.dp)
                ) {
                    HyperRichMarkdownView(markdown = report.technicalReport)
                }
            }
        }
    }
}

/**
 * TAB 2 (Consumer Simple Mode):
 * Everyday "Who is on my Wi-Fi?" list — friendly names, "Máy nhà mình" vs "Máy lạ",
 * 1-tap rename and 1-tap ask AI to check/block strangers.
 */
@Composable
fun ConsumerDevicesScreen(
    vm: MainViewModel,
    onAskAiCheckDevice: (NetworkDevice) -> Unit
) {
    val p = LocalHyperPalette.current
    val devices by vm.repo.devices.collectAsState()
    val isScanning by vm.isScanningLan.collectAsState()
    val scanProgress by vm.scanProgress.collectAsState()
    val fullSweepBusy by vm.fullSweepBusy.collectAsState()

    var renamingDevice by remember { mutableStateOf<NetworkDevice?>(null) }

    val onlineDevices = devices.filter { it.isOnline }
    val strangers = onlineDevices.filter { !it.isTrusted }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 6.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            HyperCard {
                Text("Ai đang dùng mạng Wi-Fi này?", color = p.textPrimary, fontWeight = FontWeight.ExtraBold, fontSize = 16.sp)
                Spacer(Modifier.height(4.dp))
                Text(
                    text = if (strangers.isEmpty()) {
                        "Hiện có ${onlineDevices.size} thiết bị đang kết nối. Tất cả đều đã được nhận diện."
                    } else {
                        "Có ${onlineDevices.size} máy đang kết nối — trong đó có ${strangers.size} máy lạ chưa đánh dấu quen thuộc."
                    },
                    color = p.textSecondary,
                    fontSize = 12.5.sp
                )
                Spacer(Modifier.height(10.dp))
                HyperPrimaryButton(
                    text = if (isScanning) "Đang tìm thiết bị (${(scanProgress * 100).toInt()}%)..." else "Quét lại danh sách thiết bị",
                    icon = Icons.Rounded.Radar,
                    enabled = !isScanning,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = { vm.startLanDiscovery() }
                )
                if (isScanning) {
                    Spacer(Modifier.height(6.dp))
                    LinearProgressIndicator(
                        progress = { scanProgress.coerceIn(0.05f, 1f) },
                        modifier = Modifier.fillMaxWidth().height(5.dp).clip(RoundedCornerShape(50))
                    )
                }
            }
        }

        if (devices.isEmpty()) {
            item {
                HyperCard(padding = 18.dp) {
                    Text("Chưa có thiết bị nào được quét ở mạng này", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                    Spacer(Modifier.height(4.dp))
                    Text("Bấm nút Quét lại danh sách thiết bị ở trên để xem toàn bộ điện thoại, máy tính, TV và Camera đang dùng chung Wi-Fi.", color = p.textSecondary, fontSize = 12.sp)
                }
            }
        } else {
            items(devices, key = { it.uniqueKey }) { dev ->
                val isStranger = dev.isOnline && !dev.isTrusted
                val hasIssue = dev.detectedFaults.isNotEmpty() || dev.riskLevel == RiskLevel.HIGH || dev.riskLevel == RiskLevel.CRITICAL
                val friendlyType = when {
                    dev.isGateway -> "Cục phát Wi-Fi / Modem chính"
                    dev.isLocalDevice -> "Điện thoại này của bạn"
                    else -> dev.category.labelVi
                }

                HyperCard(padding = 14.dp, cornerRadius = 20.dp) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(42.dp)
                                .clip(CircleShape)
                                .background(
                                    (if (isStranger) HyperColors.HyperCrimson else HyperColors.HyperBlue).copy(alpha = 0.13f)
                                ),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(
                                imageVector = categoryIcon(dev.category),
                                contentDescription = null,
                                tint = if (isStranger) HyperColors.HyperCrimson else HyperColors.HyperBlue,
                                modifier = Modifier.size(22.dp)
                            )
                        }
                        Column(Modifier.weight(1f)) {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                Text(
                                    text = dev.displayName,
                                    color = p.textPrimary,
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 14.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f, fill = false)
                                )
                                HyperBadge(
                                    text = when {
                                        !dev.isOnline -> "Đang tắt"
                                        dev.isTrusted -> "Quen thuộc"
                                        else -> "Máy lạ"
                                    },
                                    color = when {
                                        !dev.isOnline -> p.textMuted
                                        dev.isTrusted -> HyperColors.HyperEmerald
                                        else -> HyperColors.HyperCrimson
                                    }
                                )
                            }
                            Text(
                                text = buildList {
                                    add(friendlyType)
                                    if (dev.vendor.isNotBlank() && !dev.vendor.startsWith("Không xác định")) add(dev.vendor)
                                    if (dev.modelName.isNotBlank() && !dev.displayName.contains(dev.modelName, true)) add(dev.modelName)
                                }.joinToString(" • "),
                                color = p.textSecondary,
                                fontSize = 11.5.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            if (hasIssue) {
                                Text(
                                    text = "⚠ ${dev.detectedFaults.firstOrNull() ?: "Cần kiểm tra bảo mật thiết bị này"}",
                                    color = HyperColors.HyperAmber,
                                    fontSize = 11.sp,
                                    maxLines = 2,
                                    modifier = Modifier.padding(top = 2.dp)
                                )
                            }
                        }
                    }

                    Spacer(Modifier.height(10.dp))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (!dev.isTrusted) {
                            HyperTonalButton(
                                text = "Là máy nhà mình",
                                icon = Icons.Rounded.Verified,
                                accentColor = HyperColors.HyperEmerald,
                                compact = true,
                                modifier = Modifier.weight(1f),
                                onClick = {
                                    vm.repo.setDeviceTrusted(dev.ip, true)
                                    vm.postToast("Đã đánh dấu '${dev.displayName}' là thiết bị quen thuộc")
                                }
                            )
                        } else {
                            HyperOutlineButton(
                                text = "Đặt tên gợi nhớ",
                                icon = Icons.Rounded.Edit,
                                compact = true,
                                modifier = Modifier.weight(1f),
                                onClick = { renamingDevice = dev }
                            )
                        }
                        HyperTonalButton(
                            text = if (fullSweepBusy) "AI đang xử lý..." else if (isStranger) "AI kiểm tra & chặn" else "AI kiểm tra máy",
                            icon = Icons.Rounded.AutoAwesome,
                            accentColor = if (isStranger) HyperColors.HyperCrimson else HyperColors.HyperBlue,
                            compact = true,
                            enabled = !fullSweepBusy,
                            modifier = Modifier.weight(1f),
                            onClick = { onAskAiCheckDevice(dev) }
                        )
                    }
                }
            }
        }
    }

    renamingDevice?.let { dev ->
        var labelDraft by remember(dev.ip) { mutableStateOf(dev.customLabel.ifBlank { dev.displayName }) }
        var trustedDraft by remember(dev.ip) { mutableStateOf(dev.isTrusted) }
        AlertDialog(
            onDismissRequest = { renamingDevice = null },
            title = { Text("Tùy chỉnh thiết bị") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = labelDraft,
                        onValueChange = { labelDraft = it },
                        label = { Text("VD: iPhone của Bố, Camera Cổng, TV Phòng khách") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text("Thiết bị quen thuộc (Tin cậy)", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                            Text(
                                "Tắt mục này nếu bạn nghi ngờ máy lạ để AI đánh dấu cảnh báo.",
                                fontSize = 11.sp,
                                color = p.textSecondary
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        Switch(checked = trustedDraft, onCheckedChange = { trustedDraft = it })
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        vm.repo.setDeviceLabel(dev.ip, labelDraft, dev.category)
                        if (trustedDraft != dev.isTrusted) {
                            vm.repo.setDeviceTrusted(dev.ip, trustedDraft)
                        }
                        vm.postToast("Đã cập nhật '${labelDraft.trim()}'")
                        renamingDevice = null
                    },
                    enabled = labelDraft.isNotBlank()
                ) { Text("Lưu") }
            },
            dismissButton = {
                TextButton(onClick = { renamingDevice = null }) { Text("Hủy") }
            }
        )
    }
}

/**
 * TAB 3 (Consumer Simple Mode):
 * Minimalist everyday Settings: Switch to IT Pro Mode, AI Key 1-card setup, Open Modem Browser, OTA Update.
 */
@Composable
fun ConsumerSettingsScreen(
    vm: MainViewModel,
    onSwitchToItPro: () -> Unit,
    onOpenModemBrowser: () -> Unit,
    onInstallApk: (File) -> Unit
) {
    val p = LocalHyperPalette.current
    val aiConfig by vm.repo.aiConfig.collectAsState()
    val aiBusy by vm.aiBusy.collectAsState()
    val aiStatusNote by vm.aiStatusNote.collectAsState()
    val aiAutoObserver by vm.repo.aiAutoObserver.collectAsState()
    val autoProfileSwitch by vm.repo.autoProfileSwitchEnabled.collectAsState()
    val otaUpdate by vm.otaUpdateInfo.collectAsState()
    val otaStatus by vm.otaStatus.collectAsState()
    val otaBusy by vm.otaBusy.collectAsState()
    val otaProgress by vm.otaDownloadProgress.collectAsState()

    var apiKeyDraft by remember(aiConfig.apiKey) { mutableStateOf(aiConfig.apiKey) }
    var baseUrlDraft by remember(aiConfig.baseUrl) { mutableStateOf(aiConfig.baseUrl) }
    var showModelPicker by remember { mutableStateOf(false) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 6.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // 1. Dual-Mode Switch Card
        item {
            HyperCard {
                Text("Chế độ sử dụng ứng dụng", color = p.textPrimary, fontWeight = FontWeight.ExtraBold, fontSize = 15.5.sp)
                Spacer(Modifier.height(4.dp))
                Text(
                    "Bạn đang dùng Chế độ Phổ thông (đơn giản, dễ hiểu). Nếu bạn là kỹ sư IT cần đủ công cụ chuyên sâu (DPI, RouterOS, SSH, SNMP, sơ đồ mạng), bấm nút bên dưới để mở khóa ngay.",
                    color = p.textSecondary,
                    fontSize = 12.sp,
                    lineHeight = 17.sp
                )
                Spacer(Modifier.height(10.dp))
                HyperPrimaryButton(
                    text = "Chuyển sang Chế độ Kỹ sư IT (5 tab chuyên sâu)",
                    icon = Icons.Rounded.Terminal,
                    accentColor = HyperColors.HyperIndigo,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = onSwitchToItPro
                )
            }
        }

        // 2. Smart Auto-Profile & Modem Browser shortcuts
        item {
            HyperCard {
                Text("Tự nhớ mạng & Chỉnh cục phát Wi-Fi", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("Tự tạo & nhớ Profile từng mạng", color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                        Text(
                            "Tự nhận diện theo tên Wi-Fi, dòng Modem/Router & nhà mạng để tách sạch dữ liệu mỗi nơi.",
                            color = p.textSecondary,
                            fontSize = 11.5.sp
                        )
                    }
                    Switch(checked = autoProfileSwitch, onCheckedChange = { vm.setAutoProfileSwitch(it) })
                }
                Spacer(Modifier.height(8.dp))
                HyperTonalButton(
                    text = "Mở trang cài đặt Modem/Wi-Fi (có Trợ lý AI)",
                    icon = Icons.Rounded.Language,
                    accentColor = HyperColors.HyperBlue,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = onOpenModemBrowser
                )
            }
        }

        // 3. Simple 1-Card AI Setup
        item {
            HyperCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Cài đặt Trợ lý AI", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                    HyperBadge(
                        if (aiConfig.isConfigured) "Đã sẵn sàng" else "Chưa nhập khóa",
                        if (aiConfig.isConfigured) HyperColors.HyperEmerald else HyperColors.HyperAmber
                    )
                }
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = apiKeyDraft,
                    onValueChange = { apiKeyDraft = it },
                    label = { Text("Khóa AI (API Key)") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp)
                )
                Spacer(Modifier.height(8.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    HyperPrimaryButton(
                        text = if (aiBusy) "Đang kiểm tra..." else "Lưu & Quét Model AI",
                        icon = Icons.Rounded.AutoAwesome,
                        compact = true,
                        enabled = !aiBusy && apiKeyDraft.isNotBlank(),
                        modifier = Modifier.weight(1f),
                        onClick = { vm.scanAiModelsFromApi(baseUrlDraft, apiKeyDraft) }
                    )
                    if (aiConfig.availableModels.isNotEmpty()) {
                        HyperOutlineButton(
                            text = "Chọn Model",
                            compact = true,
                            onClick = { showModelPicker = true }
                        )
                    }
                }
                if (aiConfig.selectedModel.isNotBlank()) {
                    Text(
                        "Đang dùng AI: ${aiConfig.selectedModel}",
                        color = HyperColors.HyperBlue,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 12.sp,
                        modifier = Modifier.padding(top = 6.dp)
                    )
                }
                if (aiStatusNote.isNotBlank()) {
                    Text(aiStatusNote, color = p.textSecondary, fontSize = 11.5.sp, modifier = Modifier.padding(top = 4.dp))
                }
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Cho phép AI tự xử lý lỗi an toàn", color = p.textPrimary, fontSize = 13.sp, fontWeight = FontWeight.Medium)
                    Switch(checked = aiAutoObserver.aiAutoFixSafeEnabled, onCheckedChange = { vm.toggleAiAutoFixSafe(it) })
                }
            }
        }

        // 4. Online OTA Update Card
        item {
            HyperCard {
                Text("Cập nhật ứng dụng (v${BuildConfig.VERSION_NAME})", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                Spacer(Modifier.height(4.dp))
                Text(otaStatus, color = p.textSecondary, fontSize = 12.sp)
                Spacer(Modifier.height(10.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    HyperTonalButton(
                        text = "Kiểm tra bản mới",
                        icon = Icons.Rounded.Refresh,
                        compact = true,
                        enabled = !otaBusy,
                        modifier = Modifier.weight(1f),
                        onClick = { vm.checkOtaUpdate(silent = false) }
                    )
                    if (otaUpdate != null) {
                        HyperPrimaryButton(
                            text = if (otaBusy) "${(otaProgress * 100).toInt()}%" else "Cập nhật ngay",
                            icon = Icons.Rounded.SystemUpdateAlt,
                            compact = true,
                            enabled = !otaBusy,
                            modifier = Modifier.weight(1f),
                            onClick = { vm.downloadAndInstallOta(onInstallApk) }
                        )
                    }
                }
                if (otaBusy) {
                    Spacer(Modifier.height(8.dp))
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

    if (showModelPicker) {
        AlertDialog(
            onDismissRequest = { showModelPicker = false },
            title = { Text("Chọn Model AI") },
            text = {
                LazyColumn(modifier = Modifier.heightIn(max = 320.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    items(aiConfig.availableModels) { m ->
                        val selected = m == aiConfig.selectedModel
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = if (selected) HyperColors.HyperBlue.copy(alpha = 0.14f) else p.surfaceSubtle,
                            modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).clickable {
                                vm.selectAiModelQuick(m)
                                showModelPicker = false
                            }
                        ) {
                            Text(
                                text = m,
                                color = if (selected) HyperColors.HyperBlue else p.textPrimary,
                                fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal,
                                fontSize = 13.sp,
                                modifier = Modifier.padding(12.dp)
                            )
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showModelPicker = false }) { Text("Đóng") }
            }
        )
    }
}
