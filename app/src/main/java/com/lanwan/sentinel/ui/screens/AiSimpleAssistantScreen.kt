package com.lanwan.sentinel.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.FactCheck
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.lanwan.sentinel.engine.ai.AiCommandOsEngine
import com.lanwan.sentinel.engine.ai.AiUserReportParser
import com.lanwan.sentinel.model.AiAppCommand
import com.lanwan.sentinel.model.AiFinalUserReport
import com.lanwan.sentinel.model.AiRouterAction
import com.lanwan.sentinel.model.CommandRiskLevel
import com.lanwan.sentinel.model.RouterCommandTarget
import com.lanwan.sentinel.model.SimpleHealthStatus
import com.lanwan.sentinel.model.VpnInspectionMode
import com.lanwan.sentinel.ui.MainViewModel
import com.lanwan.sentinel.ui.components.*
import com.lanwan.sentinel.ui.theme.HyperColors
import com.lanwan.sentinel.ui.theme.HyperType
import com.lanwan.sentinel.ui.theme.LocalHyperPalette
import java.io.File

/**
 * Default User-Friendly AI Autopilot Home Screen (v3.0).
 * Flattens top navigation into a single-level 3-pill strip:
 * 0 = Trợ lý AI, 1 = IT SOC Console, 2 = AI Hub & Kho.
 */
@Composable
fun AiSimpleAssistantScreen(
    vm: MainViewModel,
    selectedModeTab: Int,
    onSelectModeTab: (Int) -> Unit,
    onRequestBiometricGate: (reason: String, onAuthenticated: () -> Unit) -> Unit,
    onInstallApk: (File) -> Unit,
    onOpenSettingsTab: () -> Unit,
    onOpenBrowserTab: () -> Unit,
    onToggleVpnRequest: (VpnInspectionMode) -> Unit = {}
) {
    Column(modifier = Modifier.fillMaxSize()) {
        Box(modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) {
            HyperSinglePillTabs(
                tabs = listOf("Trợ lý AI", "IT SOC Console", "AI Hub & Kho"),
                selectedIndex = selectedModeTab.coerceIn(0, 2),
                onSelect = onSelectModeTab
            )
        }

        when (selectedModeTab) {
            0 -> SimpleAiAutopilotContent(
                vm = vm,
                onRequestBiometricGate = onRequestBiometricGate,
                onInstallApk = onInstallApk,
                onOpenSettingsTab = onOpenSettingsTab,
                onOpenBrowserTab = onOpenBrowserTab,
                onToggleVpnRequest = onToggleVpnRequest
            )
            1 -> AiAdvisorScreen(
                vm = vm,
                onRequestBiometricGate = onRequestBiometricGate,
                onInstallApk = onInstallApk,
                selectedSection = 0,
                onNavigateToSection = onSelectModeTab,
                onToggleVpnRequest = onToggleVpnRequest,
                onOpenModemBrowser = { _ -> onOpenBrowserTab() }
            )
            else -> AiAdvisorScreen(
                vm = vm,
                onRequestBiometricGate = onRequestBiometricGate,
                onInstallApk = onInstallApk,
                selectedSection = 1,
                onNavigateToSection = onSelectModeTab,
                onToggleVpnRequest = onToggleVpnRequest,
                onOpenModemBrowser = { _ -> onOpenBrowserTab() }
            )
        }
    }
}

@Composable
private fun SimpleAiAutopilotContent(
    vm: MainViewModel,
    onRequestBiometricGate: (reason: String, onAuthenticated: () -> Unit) -> Unit,
    onInstallApk: (File) -> Unit,
    onOpenSettingsTab: () -> Unit,
    onOpenBrowserTab: () -> Unit,
    onToggleVpnRequest: (VpnInspectionMode) -> Unit
) {
    val p = LocalHyperPalette.current
    val aiConfig by vm.repo.aiConfig.collectAsStateWithLifecycle()
    val aiHubConfig by vm.aiHubConfig.collectAsStateWithLifecycle()
    val aiReady = aiHubConfig.isConfigured || aiConfig.isConfigured
    val aiAutoObserver by vm.repo.aiAutoObserver.collectAsStateWithLifecycle()
    val advSettings by vm.repo.aiAdvancedSettings.collectAsStateWithLifecycle()
    val finalReport by vm.repo.lastFinalUserReport.collectAsStateWithLifecycle()
    val devices by vm.repo.devices.collectAsStateWithLifecycle()
    val wifiScan by vm.repo.wifiScan.collectAsStateWithLifecycle()
    val routers by vm.repo.routers.collectAsStateWithLifecycle()
    val localNet by vm.repo.localNetwork.collectAsStateWithLifecycle()
    val activeProfileId by vm.repo.activeProfileId.collectAsStateWithLifecycle()
    val currentNetLabel by vm.repo.currentNetworkLabel.collectAsStateWithLifecycle()
    val networkSwitchNotice by vm.repo.lastNetworkSwitch.collectAsStateWithLifecycle()
    val bioLock by vm.repo.biometricLockEnabled.collectAsStateWithLifecycle()
    val vpnRunning by vm.repo.vpnRunning.collectAsStateWithLifecycle()
    val vpnMode by vm.repo.vpnMode.collectAsStateWithLifecycle()
    val pendingHighRiskCommands by vm.repo.pendingHighRiskCommands.collectAsStateWithLifecycle()
    val appCommandBusy by vm.appCommandBusy.collectAsStateWithLifecycle()
    val aiBusy by vm.aiBusy.collectAsStateWithLifecycle()
    val fullSweepBusy by vm.fullSweepBusy.collectAsStateWithLifecycle()
    val fullSweepStatus by vm.fullSweepStatus.collectAsStateWithLifecycle()
    val autopilotProgress by vm.autopilotProgress.collectAsStateWithLifecycle()
    val streamingAiText by vm.streamingAiText.collectAsStateWithLifecycle()
    val routerActionBusy by vm.routerActionBusy.collectAsStateWithLifecycle()
    val otaUpdate by vm.otaUpdateInfo.collectAsStateWithLifecycle()
    val otaBusy by vm.otaBusy.collectAsStateWithLifecycle()
    val otaDownloading by vm.otaDownloading.collectAsStateWithLifecycle()
    val otaProgress by vm.otaDownloadProgress.collectAsStateWithLifecycle()

    val lastCrashLog by vm.lastCrashReport.collectAsStateWithLifecycle()
    var userRequest by remember(activeProfileId) { mutableStateOf("") }
    var showTechDetails by remember(activeProfileId) { mutableStateOf(false) }
    var confirmCleanWorkspace by remember { mutableStateOf(false) }
    var pendingHighRiskRouterAction by remember(activeProfileId) { mutableStateOf<AiRouterAction?>(null) }
    var pendingShieldFeedback by remember(activeProfileId) { mutableStateOf<ConsumerTextFormatter.FirewallRuleFeedback?>(null) }

    val onlineCount = remember(devices) { devices.count { it.isOnline } }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 6.dp, bottom = 108.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // OTA Online Update Banner right at the top when available
        otaUpdate?.let { upd ->
            item(key = "ota_banner", contentType = "ota_banner") {
                HyperCard(padding = 14.dp) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(Modifier.weight(1f)) {
                            HyperBadge("Có bản mới v${upd.versionName}", HyperColors.HyperBlue)
                            Spacer(Modifier.height(4.dp))
                            Text(
                                "Bấm Cập nhật để nâng cấp tự động phiên bản mới nhất.",
                                color = p.textSecondary,
                                fontSize = 12.sp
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
                                    .height(5.dp)
                                    .clip(RoundedCornerShape(50))
                            )
                        } else {
                            LinearProgressIndicator(
                                progress = { otaProgress.coerceIn(0f, 1f) },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(5.dp)
                                    .clip(RoundedCornerShape(50))
                            )
                        }
                    }
                }
            }
        }

        // Network Profile Switch Banner whenever phone switches network or user switches/creates profile
        networkSwitchNotice?.let { sw ->
            item(key = "switch_notice", contentType = "switch_notice") {
                HyperCard(padding = 14.dp) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        HyperBadge(
                            when {
                                sw.disambiguatedByWanIp -> "Phát hiện mạng khác (WAN IP)"
                                sw.isManualSwitch -> "Đã chuyển Profile Mạng"
                                else -> "Đã chuyển sang Profile mới"
                            },
                            HyperColors.HyperCyan
                        )
                        TextButton(
                            onClick = { vm.repo.dismissNetworkSwitchNotice() },
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp)
                        ) { Text("Ẩn", fontSize = 11.5.sp) }
                    }
                    Text(
                        text = sw.profileName.ifBlank { sw.currentLabel },
                        color = p.textPrimary,
                        fontWeight = FontWeight.Bold,
                        fontSize = 13.5.sp,
                        modifier = Modifier.padding(top = 4.dp)
                    )
                    Text(
                        text = if (sw.restoredFromCache) {
                            "Đã tách riêng hoàn toàn dữ liệu cũ (${sw.previousLabel}) và mở Profile này (${sw.restoredDeviceCount} thiết bị đã lưu)."
                        } else {
                            "Đã đóng gói Profile cũ (${sw.previousLabel}) và khởi tạo Profile mới hoàn toàn trắng sạch."
                        },
                        color = p.textSecondary,
                        fontSize = 11.5.sp,
                        modifier = Modifier.padding(top = 2.dp)
                    )
                    Spacer(Modifier.height(8.dp))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        HyperPrimaryButton(
                            text = "Quét mạng mới ngay",
                            icon = Icons.Rounded.Radar,
                            compact = true,
                            enabled = !fullSweepBusy,
                            modifier = Modifier.weight(1f),
                            onClick = {
                                vm.repo.dismissNetworkSwitchNotice()
                                vm.runAiAutopilotRequest("Kiểm tra toàn bộ mạng mới này, tìm thiết bị và lỗi giúp mình")
                            }
                        )
                        HyperOutlineButton(
                            text = "Xóa sạch cache",
                            icon = Icons.Rounded.CleaningServices,
                            compact = true,
                            modifier = Modifier.weight(1f),
                            onClick = { confirmCleanWorkspace = true }
                        )
                    }
                }
            }
        }

        // CrashGuard brief dismissible notice if prior crash happened
        if (lastCrashLog != null) {
            item(key = "crash_notice", contentType = "crash_notice") {
                HyperCard(padding = 12.dp) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text("Ứng dụng vừa khôi phục an toàn sau lỗi phiên trước.", color = HyperColors.HyperAmber, fontSize = 12.sp, modifier = Modifier.weight(1f))
                        TextButton(onClick = { vm.dismissLastCrashReport() }) { Text("Đã hiểu", fontSize = 12.sp) }
                    }
                }
            }
        }

        // 1. Flagship HyperOS 4 Friendly Gradient Greeting & Status Hero
        item(key = "hero_greeting", contentType = "hero_greeting") {
            val heroBrush = when (finalReport?.status) {
                SimpleHealthStatus.NGUY_HIEM -> Brush.linearGradient(listOf(Color(0xFFDC2626), Color(0xFFB91C1C)))
                SimpleHealthStatus.CAN_CHU_Y -> Brush.linearGradient(listOf(Color(0xFFD97706), Color(0xFFB45309)))
                SimpleHealthStatus.AN_TOAN -> Brush.linearGradient(listOf(Color(0xFF059669), Color(0xFF047857)))
                null -> Brush.linearGradient(listOf(Color(0xFF0A66FF), Color(0xFF4F46E5)))
            }
            val heroIcon = when (finalReport?.status) {
                SimpleHealthStatus.NGUY_HIEM -> Icons.Rounded.GppBad
                SimpleHealthStatus.CAN_CHU_Y -> Icons.Rounded.WarningAmber
                SimpleHealthStatus.AN_TOAN -> Icons.Rounded.VerifiedUser
                null -> Icons.Rounded.AutoAwesome
            }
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
                        .background(heroBrush)
                        .padding(18.dp)
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(50.dp)
                                .clip(CircleShape)
                                .background(Color.White.copy(alpha = 0.22f)),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(heroIcon, contentDescription = null, tint = Color.White, modifier = Modifier.size(28.dp))
                        }
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = finalReport?.status?.labelVi ?: "Trợ lý Mạng AI Tự động",
                                color = Color.White,
                                fontWeight = FontWeight.ExtraBold,
                                fontSize = 18.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = finalReport?.headline?.ifBlank { null }
                                    ?: "Bạn chỉ cần yêu cầu, AI sẽ tự kiểm tra toàn bộ mạng, tìm lỗi và xử lý giúp bạn.",
                                color = Color.White.copy(alpha = 0.90f),
                                fontSize = 12.5.sp,
                                lineHeight = 17.sp,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }

                    Spacer(Modifier.height(10.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(5.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Rounded.Wifi, contentDescription = null, tint = Color.White.copy(alpha = 0.88f), modifier = Modifier.size(14.dp))
                            Text(
                                text = currentNetLabel,
                                color = Color.White.copy(alpha = 0.92f),
                                fontSize = 11.5.sp,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        Spacer(Modifier.width(6.dp))
                        Surface(
                            shape = RoundedCornerShape(50),
                            color = Color.White.copy(alpha = 0.18f),
                            modifier = Modifier
                                .defaultMinSize(minWidth = 48.dp, minHeight = 48.dp)
                                .clip(RoundedCornerShape(50))
                                .clickable { confirmCleanWorkspace = true }
                        ) {
                            Box(
                                contentAlignment = Alignment.Center,
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)
                            ) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                                ) {
                                    Icon(Icons.Rounded.CleaningServices, contentDescription = "Làm sạch mạng này", tint = Color.White, modifier = Modifier.size(13.dp))
                                    Text("Làm sạch", color = Color.White, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                                }
                            }
                        }
                    }

                    Spacer(Modifier.height(8.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        HyperBadge("$onlineCount thiết bị", Color.White, onDarkSurface = true)
                        HyperBadge("${wifiScan.accessPoints.size} Wi-Fi", Color.White, onDarkSurface = true)
                        HyperBadge(
                            when {
                                aiReady -> advSettings.authorityLevel.labelVi
                                aiAutoObserver.enabled -> "Tự trị Offline"
                                else -> "Offline sẵn sàng"
                            },
                            Color.White,
                            onDarkSurface = true
                        )
                    }
                }
            }
        }

        // 2. Simple AI Request Box + 4 Everyday 1-Tap Actions
        item(key = "ai_request_box", contentType = "ai_request_box") {
            HyperCard {
                Text(
                    "Yêu cầu AI kiểm tra & xử lý giúp bạn",
                    color = p.textPrimary,
                    fontWeight = FontWeight.Bold,
                    fontSize = 15.5.sp
                )
                Text(
                    "Không cần hiểu kỹ thuật — cứ nói việc bạn cần, AI tự làm hết và trả kết quả dễ hiểu.",
                    color = p.textSecondary,
                    fontSize = 12.sp,
                    modifier = Modifier.padding(top = 2.dp)
                )

                Spacer(Modifier.height(10.dp))
                OutlinedTextField(
                    value = userRequest,
                    onValueChange = { userRequest = it },
                    modifier = Modifier.fillMaxWidth(),
                    placeholder = { Text("VD: Kiểm tra mạng giúp mình, tìm thiết bị lạ hoặc lỗi mạng chậm và sửa giúp luôn", fontSize = 12.5.sp) },
                    maxLines = 3,
                    shape = RoundedCornerShape(16.dp)
                )

                Spacer(Modifier.height(10.dp))
                HyperPrimaryButton(
                    text = if (fullSweepBusy) "AI đang kiểm tra & xử lý..." else "Gửi AI kiểm tra & xử lý ngay",
                    icon = if (fullSweepBusy) Icons.Rounded.Sync else Icons.Rounded.AutoAwesome,
                    accentColor = HyperColors.HyperBlue,
                    enabled = !fullSweepBusy,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = {
                        val req = userRequest
                        userRequest = ""
                        vm.runAiAutopilotRequest(req)
                    }
                )

                // Friendly 1-line progress bar when AI is working
                if (fullSweepBusy) {
                    Spacer(Modifier.height(10.dp))
                    Text(
                        text = fullSweepStatus,
                        color = HyperColors.HyperBlue,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 12.sp
                    )
                    Spacer(Modifier.height(5.dp))
                    LinearProgressIndicator(
                        progress = { autopilotProgress.coerceIn(0.05f, 1f) },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(6.dp)
                            .clip(RoundedCornerShape(50)),
                        color = HyperColors.HyperBlue,
                        trackColor = p.surfaceSubtle
                    )
                }

                Spacer(Modifier.height(12.dp))
                Text("Hoặc chọn nhanh 1 chạm:", color = p.textSecondary, fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold)
                Spacer(Modifier.height(6.dp))

                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        HyperTonalButton(
                            text = "Kiểm tra toàn mạng",
                            icon = Icons.AutoMirrored.Rounded.FactCheck,
                            compact = true,
                            enabled = !fullSweepBusy,
                            modifier = Modifier.weight(1f),
                            onClick = { vm.runAiAutopilotRequest("Kiểm tra toàn bộ mạng giúp mình, xem có lỗi gì không và hướng dẫn cách xử lý dễ hiểu nhất") }
                        )
                        HyperTonalButton(
                            text = "Lỗi mạng chậm/rớt",
                            icon = Icons.Rounded.Speed,
                            accentColor = HyperColors.HyperCyan,
                            compact = true,
                            enabled = !fullSweepBusy,
                            modifier = Modifier.weight(1f),
                            onClick = { vm.runAiAutopilotRequest("Mạng đang chậm hoặc hay rớt kết nối, hãy tìm đúng nguyên nhân và chỉ cách khắc phục nhanh nhất") }
                        )
                    }
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        HyperTonalButton(
                            text = "Tìm & chặn máy lạ",
                            icon = Icons.Rounded.PersonSearch,
                            accentColor = HyperColors.HyperCrimson,
                            compact = true,
                            enabled = !fullSweepBusy,
                            modifier = Modifier.weight(1f),
                            onClick = { vm.runAiAutopilotRequest("Kiểm tra xem có thiết bị lạ hoặc ai dùng trộm Wi-Fi/mạng không, nêu đúng tên thiết bị và chặn giúp mình") }
                        )
                        HyperTonalButton(
                            text = "Bảo mật Router/Cam",
                            icon = Icons.Rounded.Shield,
                            accentColor = HyperColors.HyperIndigo,
                            compact = true,
                            enabled = !fullSweepBusy,
                            modifier = Modifier.weight(1f),
                            onClick = { vm.runAiAutopilotRequest("Kiểm tra lỗi bảo mật của Router và Camera, tự động khóa các lỗ hổng an toàn và cấu hình bảo vệ giúp mình") }
                        )
                    }
                }

                Spacer(Modifier.height(12.dp))
                HorizontalDivider(color = p.border)
                Spacer(Modifier.height(8.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Cho phép AI tự động sửa lỗi an toàn", color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                        Text(
                            "AI tự tắt cổng kém an toàn & chặn kết nối xấu; không bao giờ reset hay làm mất mạng Router.",
                            color = p.textSecondary,
                            fontSize = 11.sp,
                            lineHeight = 15.sp
                        )
                    }
                    Spacer(Modifier.width(8.dp))
                    Switch(
                        checked = aiAutoObserver.aiAutoFixSafeEnabled,
                        onCheckedChange = { vm.toggleAiAutoFixSafe(it) }
                    )
                }

                Spacer(Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    AssistChip(
                        enabled = !aiBusy && !appCommandBusy,
                        onClick = {
                            if (!aiReady) onOpenSettingsTab()
                            else vm.runAiModelDiagnosticsAndFallback()
                        },
                        leadingIcon = { Icon(Icons.Rounded.Psychology, null, Modifier.size(15.dp)) },
                        label = { Text("Kiểm tra Model AI", fontSize = 12.sp) }
                    )
                    AssistChip(
                        onClick = onOpenBrowserTab,
                        leadingIcon = { Icon(Icons.Rounded.Language, null, Modifier.size(15.dp)) },
                        label = { Text("Mở Modem Wi-Fi", fontSize = 12.sp) }
                    )
                }

                Spacer(Modifier.height(8.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    HyperTonalButton(
                        text = "Trình duyệt Router AI",
                        icon = Icons.Rounded.Language,
                        accentColor = HyperColors.HyperBlue,
                        compact = true,
                        modifier = Modifier.weight(1f),
                        onClick = onOpenBrowserTab
                    )
                    HyperOutlineButton(
                        text = if (aiReady) "Tùy chỉnh AI" else "Cài API Key",
                        icon = Icons.Rounded.Tune,
                        accentColor = HyperColors.HyperIndigo,
                        compact = true,
                        modifier = Modifier.weight(0.9f),
                        onClick = onOpenSettingsTab
                    )
                }
            }
        }

        // HIGH-RISK APPROVAL GATE CARD (Destructive / Credential operations ALWAYS require explicit user approval)
        if (pendingHighRiskCommands.isNotEmpty()) {
            item(key = "high_risk_confirm", contentType = "high_risk_confirm") {
                SimpleAiHighRiskConfirmCard(
                    commands = pendingHighRiskCommands,
                    busy = appCommandBusy,
                    isCommandValid = { vm.isValidCurrentExecutionIdentity(it) },
                    onApprove = { cmd ->
                        val run = { vm.approveHighRiskCommand(cmd) }
                        if (bioLock) {
                            onRequestBiometricGate(
                                "Xác nhận thao tác quan trọng: ${AiCommandOsEngine.toPlainVietnameseAppCommandLabel(cmd)}",
                                run
                            )
                        } else {
                            run()
                        }
                    },
                    onReject = { cmd -> vm.rejectHighRiskCommand(cmd) }
                )
            }
        }

        // Live SSE Streaming Preview
        if (streamingAiText.isNotBlank() && (aiBusy || fullSweepBusy)) {
            item(key = "streaming_preview", contentType = "streaming_preview") {
                HyperCard(padding = 14.dp) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        HyperBadge("AI đang phân tích trực tiếp", HyperColors.HyperBlue)
                        HyperAnimatedScanIcon(scanning = true, icon = Icons.Rounded.AutoAwesome, size = 16.dp)
                    }
                    Spacer(Modifier.height(6.dp))
                    Text(streamingAiText, style = HyperType.codeMono, color = p.textPrimary, fontSize = 11.5.sp)
                }
            }
        }

        // 3. KẾT QUẢ CUỐI CÙNG — Zero-Jargon Final User Report Card
        val report = finalReport
        if (report != null) {
            item(key = "final_report_${report.generatedAtMs}", contentType = "final_report") {
                val hasMatchingRouter = remember(routers, localNet, activeProfileId) {
                    vm.repo.findMatchingRouterForCurrentNetwork() != null
                }
                val highRiskIds = remember(pendingHighRiskCommands) { pendingHighRiskCommands.map { it.id }.toSet() }
                FinalPlainResultCard(
                    report = report,
                    hasRouterSaved = hasMatchingRouter,
                    routerActionBusy = routerActionBusy || appCommandBusy,
                    showTechDetails = showTechDetails,
                    pendingHighRiskIds = highRiskIds,
                    isActionValid = { vm.isValidCurrentExecutionIdentity(it) },
                    isCommandValid = { vm.isValidCurrentExecutionIdentity(it) },
                    onToggleTechDetails = { showTechDetails = !showTechDetails },
                    onApproveAction = { act ->
                        if (act.riskLevel == CommandRiskLevel.HIGH_IMPACT) {
                            pendingHighRiskRouterAction = act
                        } else {
                            val run = { vm.executeAiRouterAction(act) }
                            if (bioLock && act.target != RouterCommandTarget.LOCAL_DPI_RULE) {
                                onRequestBiometricGate("Xác nhận để AI sửa giúp: ${AiUserReportParser.toPlainVietnameseActionLabel(act)}", run)
                            } else {
                                run()
                            }
                        }
                    },
                    onApproveRule = { rule ->
                        val ok = vm.repo.addFirewallRule(rule.type, rule.value, "[AI Trợ lý] ${rule.reason}")
                        val fb = ConsumerTextFormatter.evaluateFirewallRuleFeedback(
                            ruleType = rule.type,
                            ruleValue = rule.value,
                            added = ok,
                            vpnRunning = vpnRunning,
                            vpnMode = vpnMode
                        )
                        vm.postToast(fb.message)
                        if (fb.needsShieldAction) {
                            pendingShieldFeedback = fb
                        }
                    },
                    onExecuteAppCommand = { cmd ->
                        // Never double-prompt biometric when enqueuing into pendingHighRiskCommands
                        vm.executeAiAppCommand(cmd)
                    }
                )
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
            displaySummary = AiUserReportParser.toPlainVietnameseActionLabel(act),
            onConfirm = {
                pendingHighRiskRouterAction = null
                val run = { vm.executeAiRouterAction(act) }
                if (bioLock && act.target != RouterCommandTarget.LOCAL_DPI_RULE) {
                    onRequestBiometricGate("Xác nhận để AI sửa giúp: ${AiUserReportParser.toPlainVietnameseActionLabel(act)}", run)
                } else {
                    run()
                }
            },
            onDismiss = {
                pendingHighRiskRouterAction = null
                vm.postToast("Đã hủy thao tác: ${AiUserReportParser.toPlainVietnameseActionLabel(act)}")
            }
        )
    }

    pendingShieldFeedback?.let { fb ->
        val reqMode = fb.requiredShieldMode ?: VpnInspectionMode.FULL_DPI
        AlertDialog(
            onDismissRequest = { pendingShieldFeedback = null },
            title = {
                Text(
                    if (fb.isUpgradeFromDnsGuard) "Cần nâng cấp Lá chắn Toàn phần" else "Bật Lá chắn để áp dụng luật chặn",
                    fontWeight = FontWeight.Bold
                )
            },
            text = { Column(Modifier.verticalScroll(rememberScrollState())) { Text(fb.message, fontSize = 13.sp, lineHeight = 19.sp) } },
            confirmButton = {
                HyperPrimaryButton(
                    text = if (fb.isUpgradeFromDnsGuard) "Chuyển Full DPI" else "Bật Lá chắn",
                    icon = Icons.Rounded.Shield,
                    accentColor = HyperColors.HyperBlue,
                    compact = true,
                    onClick = {
                        pendingShieldFeedback = null
                        when (ConsumerTextFormatter.resolveShieldActivationAction(vpnRunning, vpnMode, reqMode)) {
                            ConsumerTextFormatter.ShieldActionKind.UPGRADE_MODE -> vm.setVpnModeAndNotify(reqMode)
                            ConsumerTextFormatter.ShieldActionKind.START_VPN -> onToggleVpnRequest(reqMode)
                            ConsumerTextFormatter.ShieldActionKind.NONE -> Unit
                        }
                    }
                )
            },
            dismissButton = {
                TextButton(onClick = { pendingShieldFeedback = null }) { Text("Để sau") }
            }
        )
    }

    if (confirmCleanWorkspace) {
        AlertDialog(
            onDismissRequest = { confirmCleanWorkspace = false },
            title = { Text("Dọn sạch dữ liệu mạng hiện tại?") },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    Text("Thao tác này sẽ xóa toàn bộ danh sách thiết bị, cảnh báo, lịch sử chat AI và báo cáo cũ của Profile mạng đang mở để quét mới lại từ đầu. Các Profile mạng khác vẫn được giữ nguyên.")
                }
            },
            confirmButton = {
                HyperPrimaryButton(
                    text = "Xóa & Quét lại",
                    accentColor = HyperColors.HyperAmber,
                    compact = true,
                    onClick = {
                        confirmCleanWorkspace = false
                        vm.resetCurrentNetworkWorkspace()
                    }
                )
            },
            dismissButton = {
                TextButton(onClick = { confirmCleanWorkspace = false }) { Text("Hủy") }
            }
        )
    }
}

@Composable
private fun SimpleAiHighRiskConfirmCard(
    commands: List<AiAppCommand>,
    busy: Boolean,
    isCommandValid: (AiAppCommand) -> Boolean = { true },
    onApprove: (AiAppCommand) -> Unit,
    onReject: (AiAppCommand) -> Unit
) {
    val p = LocalHyperPalette.current
    Surface(
        shape = RoundedCornerShape(22.dp),
        color = HyperColors.HyperAmber.copy(alpha = if (p.isDark) 0.16f else 0.10f),
        border = BorderStroke(1.5.dp, HyperColors.HyperAmber.copy(alpha = 0.55f)),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Icon(Icons.Rounded.WarningAmber, null, tint = HyperColors.HyperAmber, modifier = Modifier.size(22.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        "Cổng xác nhận An toàn (${commands.size} thao tác rủi ro cao)",
                        color = p.textPrimary,
                        fontWeight = FontWeight.ExtraBold,
                        fontSize = 14.sp
                    )
                    Text(
                        "AI yêu cầu bạn duyệt thủ công trước khi chạy các thao tác ảnh hưởng lớn.",
                        color = p.textSecondary,
                        fontSize = 11.5.sp
                    )
                }
            }
            commands.forEach { cmd ->
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .background(p.surface)
                        .border(1.dp, p.border, RoundedCornerShape(14.dp))
                        .padding(11.dp),
                    verticalArrangement = Arrangement.spacedBy(5.dp)
                ) {
                    Text(
                        ConsumerUiCompactLabels.sanitizeConsumerCopy(AiCommandOsEngine.toPlainVietnameseAppCommandLabel(cmd)),
                        color = p.textPrimary,
                        fontWeight = FontWeight.Bold,
                        fontSize = 13.sp
                    )
                    if (cmd.description.isNotBlank()) {
                        Text(ConsumerUiCompactLabels.sanitizeConsumerCopy(cmd.description), color = p.textSecondary, fontSize = 12.sp)
                    }
                    if (cmd.safetyReason.isNotBlank()) {
                        Text(
                            "⚠ ${ConsumerUiCompactLabels.sanitizeConsumerCopy(cmd.safetyReason)}",
                            color = HyperColors.HyperCrimson,
                            fontSize = 11.5.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                    if (cmd.rollbackHint.isNotBlank()) {
                        Text(
                            "Hoàn tác: ${cmd.rollbackHint}",
                            color = HyperColors.HyperBlue,
                            fontSize = 11.sp
                        )
                    }
                    val cmdValid = isCommandValid(cmd)
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        HyperPrimaryButton(
                            text = if (cmdValid) "Xác nhận thực hiện" else "Phiên cũ — quét lại để chạy",
                            icon = Icons.Rounded.CheckCircle,
                            accentColor = HyperColors.HyperAmber,
                            compact = true,
                            maxLines = 2,
                            enabled = !busy && cmdValid,
                            modifier = Modifier.weight(1f),
                            onClick = { onApprove(cmd) }
                        )
                        HyperOutlineButton(
                            text = "Bỏ qua",
                            compact = true,
                            enabled = !busy,
                            onClick = { onReject(cmd) }
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun FinalPlainResultCard(
    report: AiFinalUserReport,
    hasRouterSaved: Boolean,
    routerActionBusy: Boolean,
    showTechDetails: Boolean,
    pendingHighRiskIds: Set<String> = emptySet(),
    isActionValid: (AiRouterAction) -> Boolean = { true },
    isCommandValid: (AiAppCommand) -> Boolean = { true },
    onToggleTechDetails: () -> Unit,
    onApproveAction: (AiRouterAction) -> Unit,
    onApproveRule: (com.lanwan.sentinel.model.AiSuggestedRule) -> Unit,
    onExecuteAppCommand: (AiAppCommand) -> Unit = {}
) {
    val p = LocalHyperPalette.current
    val statusColor = when (report.status) {
        SimpleHealthStatus.AN_TOAN -> HyperColors.HyperEmerald
        SimpleHealthStatus.CAN_CHU_Y -> HyperColors.HyperAmber
        SimpleHealthStatus.NGUY_HIEM -> HyperColors.HyperCrimson
    }

    HyperCard {
        // Header
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                modifier = Modifier.weight(1f).horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                HyperBadge("Kết quả: ${report.status.labelVi}", statusColor)
                if (report.rootCauseConfidencePct > 0) {
                    HyperBadge("Tin cậy ${report.rootCauseConfidencePct}%", HyperColors.HyperBlue)
                }
            }
            Spacer(Modifier.width(6.dp))
            Text(
                text = formatTimestamp(report.generatedAtMs),
                color = p.textMuted,
                fontFamily = FontFamily.Monospace,
                fontSize = 11.sp
            )
        }

        Spacer(Modifier.height(8.dp))
        Text(
            text = report.headline,
            color = p.textPrimary,
            fontWeight = FontWeight.ExtraBold,
            fontSize = 16.sp,
            lineHeight = 22.sp
        )
        if (report.modelUsedStatus.isNotBlank()) {
            Text(
                text = "Model AI: ${report.modelUsedStatus}",
                color = HyperColors.HyperCyan,
                fontFamily = FontFamily.Monospace,
                fontSize = 10.5.sp,
                modifier = Modifier.padding(top = 3.dp)
            )
        }
        if (report.plainSummary.isNotBlank()) {
            Spacer(Modifier.height(6.dp))
            Text(
                text = report.plainSummary,
                color = p.textSecondary,
                fontSize = 13.sp,
                lineHeight = 19.sp
            )
        }

        // Section A: What AI ALREADY auto-fixed for the user!
        if (report.autoFixedItems.isNotEmpty()) {
            Spacer(Modifier.height(12.dp))
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(16.dp))
                    .background(HyperColors.HyperEmerald.copy(alpha = if (p.isDark) 0.16f else 0.10f))
                    .border(1.dp, HyperColors.HyperEmerald.copy(alpha = 0.30f), RoundedCornerShape(16.dp))
                    .padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(5.dp)
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Icon(Icons.Rounded.CheckCircle, null, tint = HyperColors.HyperEmerald, modifier = Modifier.size(18.dp))
                    Text("AI đã tự xử lý giúp bạn (${report.autoFixedItems.size})", color = HyperColors.HyperEmerald, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                }
                report.autoFixedItems.forEach { fixed ->
                    Text("✓ $fixed", color = p.textPrimary, fontSize = 12.5.sp, lineHeight = 18.sp)
                }
            }
        }

        // Section A2: Stage 3 Post-Fix Re-Verification Proof
        if (report.verifiedAfterFixItems.isNotEmpty()) {
            Spacer(Modifier.height(10.dp))
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(16.dp))
                    .background(HyperColors.HyperBlue.copy(alpha = if (p.isDark) 0.16f else 0.08f))
                    .border(1.dp, HyperColors.HyperBlue.copy(alpha = 0.28f), RoundedCornerShape(16.dp))
                    .padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Icon(Icons.Rounded.Verified, null, tint = HyperColors.HyperBlue, modifier = Modifier.size(18.dp))
                    Text("Vòng 3 — Đã đo kiểm chứng sau khi xử lý", color = HyperColors.HyperBlue, fontWeight = FontWeight.Bold, fontSize = 12.5.sp)
                }
                report.verifiedAfterFixItems.forEach { item ->
                    Text("• $item", color = p.textPrimary, fontSize = 12.sp, lineHeight = 17.sp)
                }
            }
        }

        // Section B: Found Issues & Easy Step-by-Step Fix
        Spacer(Modifier.height(12.dp))
        if (report.foundIssues.isEmpty()) {
            val trulySafe = report.status == SimpleHealthStatus.AN_TOAN
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(p.surfaceSubtle)
                    .padding(12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Icon(
                    if (trulySafe) Icons.Rounded.ThumbUp else Icons.Rounded.Info,
                    null,
                    tint = if (trulySafe) HyperColors.HyperEmerald else statusColor,
                    modifier = Modifier.size(20.dp)
                )
                Text(
                    if (trulySafe) {
                        "Không phát hiện lỗi nguy hiểm nào trong ${report.devicesChecked} thiết bị đã kiểm tra."
                    } else {
                        "Chưa tách mục lỗi riêng, nhưng trạng thái mạng đang ở mức '${report.status.labelVi}' — vui lòng xem tóm tắt ở trên."
                    },
                    color = p.textPrimary,
                    fontSize = 12.5.sp,
                    fontWeight = FontWeight.Medium
                )
            }
        } else {
            Text(
                "Các lỗi AI tìm thấy & Cách xử lý (${report.foundIssues.size})",
                color = p.textPrimary,
                fontWeight = FontWeight.Bold,
                fontSize = 14.sp
            )
            Spacer(Modifier.height(8.dp))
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
                                .clip(RoundedCornerShape(10.dp))
                                .background(HyperColors.HyperBlue.copy(alpha = if (p.isDark) 0.16f else 0.09f))
                                .padding(9.dp)
                        ) {
                            Text("Hướng xử lý tốt nhất:", color = HyperColors.HyperBlue, fontWeight = FontWeight.Bold, fontSize = 11.5.sp)
                            Text(issue.howToFix, color = p.textPrimary, fontSize = 12.sp, lineHeight = 17.sp, modifier = Modifier.padding(top = 2.dp))
                        }
                    }
                }
            }
        }

        // Section C: 1-Tap Pending Fixes (Plain Vietnamese — Zero Scary Jargon!)
        val executablePending = report.pendingActions.filter { it.riskLevel != CommandRiskLevel.BLOCKED }
        val extraAppCmds = report.pendingAppCommands.filter {
            it.riskLevel != CommandRiskLevel.BLOCKED && it.id !in pendingHighRiskIds
        }
        if (executablePending.isNotEmpty() || report.pendingRules.isNotEmpty() || extraAppCmds.isNotEmpty()) {
            Spacer(Modifier.height(12.dp))
            Text("Bấm để AI xử lý giúp bạn ngay:", color = HyperColors.HyperIndigo, fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
            Spacer(Modifier.height(6.dp))
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                extraAppCmds.forEach { cmd ->
                    val cmdValid = isCommandValid(cmd)
                    HyperPrimaryButton(
                        text = if (cmdValid) ConsumerUiCompactLabels.sanitizeConsumerCopy(AiCommandOsEngine.toPlainVietnameseAppCommandLabel(cmd)) else "Phiên cũ — quét lại để chạy",
                        icon = Icons.Rounded.AutoAwesome,
                        accentColor = if (cmd.requiresExplicitConfirm) HyperColors.HyperAmber else HyperColors.HyperIndigo,
                        compact = true,
                        maxLines = 2,
                        enabled = !routerActionBusy && cmdValid,
                        modifier = Modifier.fillMaxWidth(),
                        onClick = { onExecuteAppCommand(cmd) }
                    )
                }
                executablePending.forEach { act ->
                    val canRun = act.target == RouterCommandTarget.LOCAL_DPI_RULE || hasRouterSaved
                    val actValid = isActionValid(act)
                    HyperPrimaryButton(
                        text = if (actValid) ConsumerUiCompactLabels.sanitizeConsumerCopy(AiUserReportParser.toPlainVietnameseActionLabel(act)) else "Phiên cũ — quét lại để chạy",
                        icon = Icons.Rounded.AutoFixHigh,
                        accentColor = if (act.riskLevel == CommandRiskLevel.HIGH_IMPACT) Color(0xFFFF6B00) else HyperColors.HyperIndigo,
                        compact = true,
                        maxLines = 2,
                        enabled = !routerActionBusy && canRun && actValid,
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
                        maxLines = 2,
                        modifier = Modifier.fillMaxWidth(),
                        onClick = { onApproveRule(r) }
                    )
                }
            }
            if (executablePending.any { it.target != RouterCommandTarget.LOCAL_DPI_RULE } && !hasRouterSaved) {
                Text(
                    "Lưu ý: Để AI tự bấm chỉnh trực tiếp trên Router, hãy thêm tài khoản Router trong mục Thiết bị -> Router & Site.",
                    color = p.textMuted,
                    fontSize = 11.sp,
                    modifier = Modifier.padding(top = 4.dp)
                )
            }
        }

        // Section D: Best Practical Advice
        if (report.bestAdvice.isNotEmpty()) {
            Spacer(Modifier.height(12.dp))
            Text("Lời khuyên tốt nhất cho mạng của bạn", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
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

        // Section E: Collapsible Technical Details (Closed by default — for IT engineers only!)
        if (report.technicalReport.isNotBlank()) {
            Spacer(Modifier.height(10.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .defaultMinSize(minHeight = 48.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .clickable(onClick = onToggleTechDetails)
                    .padding(vertical = 8.dp, horizontal = 4.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = if (showTechDetails) "Ẩn chi tiết kỹ thuật (IT)" else "Xem chi tiết kỹ thuật (dành cho IT)",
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
                HyperRichMarkdownView(markdown = report.technicalReport)
            }
        }
    }
}
