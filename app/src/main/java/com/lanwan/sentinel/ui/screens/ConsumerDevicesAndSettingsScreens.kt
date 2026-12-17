package com.lanwan.sentinel.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.lanwan.sentinel.BuildConfig
import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.MainViewModel
import com.lanwan.sentinel.ui.components.*
import com.lanwan.sentinel.ui.theme.HyperColors
import com.lanwan.sentinel.ui.theme.LocalHyperPalette
import kotlinx.coroutines.flow.first
import java.io.File

/**
 * TAB 2 (Consumer 3-Tab Experience — "Thiết bị"):
 * Spacious device cards with Line 1 full-width displayName, Line 2 badge + vendor/type,
 * optional 1-line warning, and strictly 2 equal spacious action buttons.
 */
@Composable
fun ConsumerDevicesScreen(
    vm: MainViewModel,
    onAskAiCheckDevice: (NetworkDevice) -> Unit,
    onToggleVpnRequest: (VpnInspectionMode) -> Unit = {}
) {
    val p = LocalHyperPalette.current
    val devices by vm.repo.devices.collectAsStateWithLifecycle()
    val isScanning by vm.isScanningLan.collectAsStateWithLifecycle()
    val scanProgress by vm.scanProgress.collectAsStateWithLifecycle()
    val fullSweepBusy by vm.fullSweepBusy.collectAsStateWithLifecycle()
    val vpnRunning by vm.repo.vpnRunning.collectAsStateWithLifecycle()
    val vpnMode by vm.repo.vpnMode.collectAsStateWithLifecycle()

    var renamingDevice by remember { mutableStateOf<NetworkDevice?>(null) }
    var inspectedDeviceIp by remember { mutableStateOf<String?>(null) }

    val onlineDevices = remember(devices) { devices.filter { it.isOnline } }
    val strangers = remember(onlineDevices) { onlineDevices.filter { !it.isTrusted } }
    val sortedSimpleDevices = remember(devices) {
        devices.sortedWith(
            compareByDescending<NetworkDevice> { it.isOnline && !it.isTrusted }
                .thenByDescending { it.isOnline }
                .thenBy { it.category.ordinal }
        )
    }
    val inspectedDevice = remember(devices, inspectedDeviceIp) {
        inspectedDeviceIp?.let { ip -> devices.firstOrNull { it.ip == ip } }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item(key = "devices_summary") {
            HyperCard {
                Text("Ai đang dùng mạng Wi-Fi này?", color = p.textPrimary, fontWeight = FontWeight.ExtraBold, fontSize = 16.sp)
                Spacer(Modifier.height(4.dp))
                Text(
                    text = if (strangers.isEmpty()) {
                        "Hiện có ${onlineDevices.size} thiết bị đang kết nối. Tất cả đều đã quen thuộc."
                    } else {
                        "Có ${onlineDevices.size} máy đang kết nối — trong đó có ${strangers.size} máy lạ chưa nhận diện."
                    },
                    color = p.textSecondary,
                    fontSize = 12.5.sp
                )
                Spacer(Modifier.height(10.dp))
                HyperPrimaryButton(
                    text = if (isScanning) "Đang tìm thiết bị (${(scanProgress * 100).toInt()}%)..." else "Quét lại thiết bị",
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
            item(key = "devices_empty") {
                HyperCard(padding = 18.dp) {
                    Text("Chưa có thiết bị nào được quét ở mạng này", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                    Spacer(Modifier.height(4.dp))
                    Text(
                        "Bấm nút Quét lại thiết bị ở trên để xem toàn bộ điện thoại, Smart TV, Wi-Fi Mesh, máy tính và Camera trong nhà.",
                        color = p.textSecondary,
                        fontSize = 12.sp
                    )
                }
            }
        } else {
            items(sortedSimpleDevices, key = { "${it.uniqueKey}_${it.ip}" }) { dev ->
                val isStranger = dev.isOnline && !dev.isTrusted
                val hasIssue = dev.detectedFaults.isNotEmpty() || dev.riskReasons.isNotEmpty() ||
                    dev.riskLevel == RiskLevel.HIGH || dev.riskLevel == RiskLevel.CRITICAL
                val friendlyType = when {
                    dev.isGateway -> "Cục phát Wi-Fi"
                    dev.isLocalDevice -> "Điện thoại của bạn"
                    dev.category == DeviceCategory.SMART_TV_MEDIA -> "Smart TV / Loa"
                    dev.category == DeviceCategory.MESH_NODE -> "Cục Wi-Fi Mesh"
                    else -> dev.category.labelVi
                }
                val vendorShort = buildList {
                    add(friendlyType)
                    if (dev.vendor.isNotBlank() && !dev.vendor.startsWith("Không xác định")) add(dev.vendor)
                }.joinToString(" • ")

                val (primaryLabel, aiLabel) = ConsumerUiCompactLabels.devicePrimaryButtons(dev.isTrusted)

                HyperCard(
                    padding = 14.dp,
                    cornerRadius = 20.dp,
                    modifier = Modifier.graphicsLayer { alpha = if (dev.isOnline) 1f else 0.58f },
                    onClick = { inspectedDeviceIp = dev.ip }
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(40.dp)
                                .clip(CircleShape)
                                .background((if (isStranger) HyperColors.HyperCrimson else HyperColors.HyperBlue).copy(alpha = 0.13f)),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(
                                imageVector = categoryIcon(dev.category),
                                contentDescription = null,
                                tint = if (isStranger) p.crimsonInk else p.blueInk,
                                modifier = Modifier.size(21.dp)
                            )
                        }
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            // Line 1: full-width displayName
                            Text(
                                text = dev.displayName,
                                color = p.textPrimary,
                                fontWeight = FontWeight.Bold,
                                fontSize = 14.5.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            // Line 2: Status Badge + short vendor/type
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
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
                                Text(
                                    text = vendorShort,
                                    color = p.textSecondary,
                                    fontSize = 11.5.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f)
                                )
                            }
                            if (hasIssue) {
                                val firstReason = dev.detectedFaults.firstOrNull() ?: dev.riskReasons.firstOrNull().orEmpty()
                                val friendlyFault = remember(dev.detectedFaults, dev.riskReasons) {
                                    ConsumerUiCompactLabels.sanitizeConsumerCopy(
                                        ConsumerTextFormatter.formatDeviceFaultForConsumer(firstReason)
                                    )
                                }
                                Text(
                                    text = "⚠ $friendlyFault",
                                    color = p.amberInk,
                                    fontSize = 11.5.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }

                    Spacer(Modifier.height(10.dp))
                    // Strictly 2 equal spacious buttons
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (!dev.isTrusted) {
                            HyperTonalButton(
                                text = primaryLabel,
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
                                text = primaryLabel,
                                icon = Icons.Rounded.Edit,
                                compact = true,
                                modifier = Modifier.weight(1f),
                                onClick = { renamingDevice = dev }
                            )
                        }
                        HyperTonalButton(
                            text = aiLabel,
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

    inspectedDevice?.let { dev ->
        ConsumerDeviceDetailSheet(
            dev = dev,
            vm = vm,
            vpnRunning = vpnRunning,
            vpnMode = vpnMode,
            fullSweepBusy = fullSweepBusy,
            onRequestRename = {
                inspectedDeviceIp = null
                renamingDevice = dev
            },
            onAskAiCheck = {
                inspectedDeviceIp = null
                onAskAiCheckDevice(dev)
            },
            onToggleVpnRequest = onToggleVpnRequest,
            onDismiss = { inspectedDeviceIp = null }
        )
    }

    renamingDevice?.let { dev ->
        ConsumerRenameDeviceDialog(
            dev = dev,
            onSave = { trimmed, trustedDraft ->
                if (trimmed != dev.customLabel) {
                    vm.repo.setDeviceLabel(dev.ip, trimmed, dev.category)
                }
                if (trustedDraft != dev.isTrusted) {
                    vm.repo.setDeviceTrusted(dev.ip, trustedDraft)
                }
                vm.postToast("Đã cập nhật '${trimmed.ifBlank { dev.displayName }}'")
                renamingDevice = null
            },
            onDismiss = { renamingDevice = null }
        )
    }
}

/**
 * TAB 3 (Consumer 3-Tab Experience — "Cài đặt"):
 * Strictly 3 clean cards:
 *   1) AI Tự động Toàn quyền (Master switch + engine status + "Cài đặt Khóa AI" sheet trigger)
 *   2) Lá chắn Bảo vệ — SINGLE Shield control section in Consumer Mode
 *   3) Mạng, Modem & Chế độ Kỹ sư IT (+ OTA update row)
 */
@Composable
fun ConsumerSettingsScreen(
    vm: MainViewModel,
    onRequestBiometricGate: (reason: String, onAuthenticated: () -> Unit) -> Unit,
    onSwitchToItPro: () -> Unit,
    onOpenModemBrowser: () -> Unit,
    onOpenHomeTab: () -> Unit = {},
    onInstallApk: (File) -> Unit,
    onToggleVpnRequest: (VpnInspectionMode) -> Unit = {},
    openBlockedRulesSheetSignal: Int = 0,
    openAiKeySheetSignal: Int = 0,
    focusShieldSignal: Int = 0,
    onConsumeBlockedRulesSheetSignal: () -> Unit = {},
    onConsumeAiKeySheetSignal: () -> Unit = {},
    onConsumeFocusShieldSignal: () -> Unit = {}
) {
    val p = LocalHyperPalette.current
    val aiConfig by vm.repo.aiConfig.collectAsStateWithLifecycle()
    val aiHubConfig by vm.aiHubConfig.collectAsStateWithLifecycle()
    val aiAutoObserver by vm.repo.aiAutoObserver.collectAsStateWithLifecycle()
    val autoProfileSwitch by vm.repo.autoProfileSwitchEnabled.collectAsStateWithLifecycle()
    val vpnRunning by vm.repo.vpnRunning.collectAsStateWithLifecycle()
    val vpnMode by vm.repo.vpnMode.collectAsStateWithLifecycle()
    val lastActiveVpnMode by vm.repo.lastActiveVpnMode.collectAsStateWithLifecycle()
    val activeShieldPacks by vm.activeShieldPacks.collectAsStateWithLifecycle()
    val totalBlocked by vm.repo.totalPacketsBlocked.collectAsStateWithLifecycle()
    val rules by vm.repo.rules.collectAsStateWithLifecycle()
    val alerts by vm.repo.alerts.collectAsStateWithLifecycle()
    val otaUpdate by vm.otaUpdateInfo.collectAsStateWithLifecycle()
    val otaStatus by vm.otaStatus.collectAsStateWithLifecycle()
    val otaBusy by vm.otaBusy.collectAsStateWithLifecycle()
    val otaChecking by vm.otaChecking.collectAsStateWithLifecycle()
    val otaDownloading by vm.otaDownloading.collectAsStateWithLifecycle()
    val otaProgress by vm.otaDownloadProgress.collectAsStateWithLifecycle()

    val aiReady = aiHubConfig.isConfigured || aiConfig.isConfigured
    val unackedAlertsCount = remember(alerts) { alerts.count { !it.acknowledged } }

    var showAiKeySheet by rememberSaveable { mutableStateOf(false) }
    var showBlockedAndAlertsSheet by rememberSaveable { mutableStateOf(false) }
    var shieldPacksExpanded by rememberSaveable { mutableStateOf(false) }
    val listState = rememberLazyListState()

    LaunchedEffect(openAiKeySheetSignal) {
        if (ConsumerDeepLinkSignalGate.consumeIfPending(openAiKeySheetSignal, onConsumeAiKeySheetSignal)) {
            showAiKeySheet = true
        }
    }
    LaunchedEffect(openBlockedRulesSheetSignal) {
        if (ConsumerDeepLinkSignalGate.consumeIfPending(openBlockedRulesSheetSignal, onConsumeBlockedRulesSheetSignal)) {
            showBlockedAndAlertsSheet = true
        }
    }
    LaunchedEffect(focusShieldSignal) {
        if (focusShieldSignal > 0) {
            shieldPacksExpanded = true
            snapshotFlow { listState.layoutInfo.totalItemsCount }.first { it > 1 }
            listState.animateScrollToItem(1)
            onConsumeFocusShieldSignal()
        }
    }

    LazyColumn(
        state = listState,
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // CARD 1: AI Tự động Toàn quyền
        item(key = "card_autonomy") {
            HyperCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("AI Tự động Toàn quyền", color = p.textPrimary, fontWeight = FontWeight.ExtraBold, fontSize = 15.5.sp)
                        Text(
                            text = if (aiReady) "Đang dùng: AI Đám mây + Tự trị Offline" else "Chế độ Tự trị Offline (không cần Key)",
                            color = if (aiAutoObserver.enabled) p.emeraldInk else p.textSecondary,
                            fontSize = 12.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Spacer(Modifier.width(8.dp))
                    Switch(
                        checked = aiAutoObserver.enabled,
                        onCheckedChange = { vm.setConsumerAutonomyMasterEnabled(it) }
                    )
                }
                Spacer(Modifier.height(4.dp))
                Text(
                    "AI tự hoạt động & tự sửa 24/7 cho những lỗi an toàn, không làm gián đoạn mạng.",
                    color = p.textSecondary,
                    fontSize = 12.sp
                )
                Spacer(Modifier.height(10.dp))
                HyperTonalButton(
                    text = "Cài đặt Khóa AI",
                    icon = Icons.Rounded.Key,
                    accentColor = HyperColors.HyperBlue,
                    compact = true,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = { showAiKeySheet = true }
                )
            }
        }

        // CARD 2: Lá chắn Bảo vệ (SINGLE Shield control section in Consumer Mode)
        item(key = "card_shield") {
            HyperCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("Lá chắn Bảo vệ", color = p.textPrimary, fontWeight = FontWeight.ExtraBold, fontSize = 15.5.sp)
                        HyperBadge("Đã chặn: $totalBlocked", if (totalBlocked > 0) p.crimsonInk else p.emeraldInk)
                    }
                    Spacer(Modifier.width(8.dp))
                    Switch(
                        checked = vpnRunning,
                        onCheckedChange = { onToggleVpnRequest(if (vpnRunning) vpnMode else lastActiveVpnMode) }
                    )
                }
                Spacer(Modifier.height(10.dp))
                HyperSinglePillTabs(
                    tabs = listOf("Lá chắn nhẹ", "Bảo vệ toàn diện"),
                    selectedIndex = if (vpnMode == VpnInspectionMode.FULL_DPI) 1 else 0,
                    onSelect = { idx ->
                        val nextMode = if (idx == 1) VpnInspectionMode.FULL_DPI else VpnInspectionMode.DNS_GUARD
                        vm.setVpnModeAndNotify(nextMode)
                        if (!vpnRunning) vm.postToast("Đã chọn ${nextMode.labelVi} — gạt công tắc Lá chắn Bảo vệ ở trên để bật")
                    }
                )
                Spacer(Modifier.height(10.dp))
                HorizontalDivider(color = p.border)
                // Collapsible Shield Packs
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .defaultMinSize(minHeight = 48.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .clickable { shieldPacksExpanded = !shieldPacksExpanded }
                        .padding(vertical = 6.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        "Gói chặn tự động (${activeShieldPacks.size}/${ShieldPackId.entries.size})",
                        color = p.textPrimary,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 13.5.sp
                    )
                    Icon(
                        if (shieldPacksExpanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                        contentDescription = null,
                        tint = p.textSecondary
                    )
                }
                if (shieldPacksExpanded) {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(bottom = 6.dp)) {
                        ShieldPackId.entries.forEach { pack ->
                            val enabled = pack in activeShieldPacks
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(14.dp))
                                    .background(p.surfaceSubtle)
                                    .padding(horizontal = 12.dp, vertical = 8.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(Modifier.weight(1f)) {
                                    Text(pack.labelVi, color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                                    Text(
                                        ConsumerUiCompactLabels.sanitizeConsumerCopy(pack.subtitleVi),
                                        color = p.textSecondary,
                                        fontSize = 11.sp,
                                        lineHeight = 15.sp
                                    )
                                }
                                Spacer(Modifier.width(8.dp))
                                Switch(checked = enabled, onCheckedChange = { vm.toggleShieldPack(pack, it) })
                            }
                        }
                    }
                }
                HorizontalDivider(color = p.border)
                // Clickable row for Blocked Rules & Alerts sheet
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .defaultMinSize(minHeight = 48.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .clickable { showBlockedAndAlertsSheet = true }
                        .padding(vertical = 6.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        "Mục đang chặn (${rules.size}) & Cảnh báo ($unackedAlertsCount)",
                        color = p.blueInk,
                        fontWeight = FontWeight.Bold,
                        fontSize = 13.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                    Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, contentDescription = null, tint = p.blueInk)
                }
            }
        }

        // CARD 3: Mạng, Modem & Chế độ Kỹ sư IT
        item(key = "card_network_it_ota") {
            HyperCard {
                Text("Mạng, Modem & Chế độ Kỹ sư IT", color = p.textPrimary, fontWeight = FontWeight.ExtraBold, fontSize = 15.5.sp)
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("Tự nhớ từng mạng Wi-Fi", color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 13.5.sp)
                        Text(
                            "Tự tách dữ liệu an toàn theo từng Wi-Fi ở nhà hoặc công ty.",
                            color = p.textSecondary,
                            fontSize = 11.5.sp
                        )
                    }
                    Spacer(Modifier.width(8.dp))
                    Switch(checked = autoProfileSwitch, onCheckedChange = { vm.setAutoProfileSwitch(it) })
                }
                Spacer(Modifier.height(10.dp))
                HyperTonalButton(
                    text = "Mở trang cài đặt Modem / Wi-Fi (cùng AI)",
                    icon = Icons.Rounded.Language,
                    accentColor = HyperColors.HyperBlue,
                    compact = true,
                    maxLines = 2,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = onOpenModemBrowser
                )
                Spacer(Modifier.height(8.dp))
                HyperPrimaryButton(
                    text = "Chuyển sang Chế độ Kỹ sư IT (5 tab)",
                    icon = Icons.Rounded.Terminal,
                    accentColor = HyperColors.HyperIndigo,
                    maxLines = 2,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = onSwitchToItPro
                )
                Spacer(Modifier.height(10.dp))
                HorizontalDivider(color = p.border)
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            "Cập nhật ứng dụng (v${BuildConfig.VERSION_NAME})",
                            color = p.textPrimary,
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 13.sp
                        )
                        Text(
                            ConsumerUiCompactLabels.sanitizeConsumerCopy(otaStatus),
                            color = p.textSecondary,
                            fontSize = 11.5.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Spacer(Modifier.width(8.dp))
                    if (otaUpdate != null) {
                        HyperPrimaryButton(
                            text = when {
                                otaDownloading && otaProgress >= 0f -> "${(otaProgress * 100).toInt()}%"
                                otaDownloading -> "Đang tải"
                                else -> "Cập nhật"
                            },
                            icon = Icons.Rounded.SystemUpdateAlt,
                            compact = true,
                            enabled = !otaBusy,
                            onClick = { vm.downloadAndInstallOta(onInstallApk) }
                        )
                    } else {
                        HyperTonalButton(
                            text = if (otaChecking) "Đang kiểm..." else "Kiểm tra",
                            icon = Icons.Rounded.Refresh,
                            compact = true,
                            enabled = !otaBusy,
                            onClick = { vm.checkOtaUpdate(silent = false) }
                        )
                    }
                }
                if (otaDownloading) {
                    Spacer(Modifier.height(6.dp))
                    if (otaProgress < 0f) {
                        LinearProgressIndicator(modifier = Modifier.fillMaxWidth().height(5.dp).clip(RoundedCornerShape(50)))
                    } else {
                        LinearProgressIndicator(
                            progress = { otaProgress.coerceIn(0f, 1f) },
                            modifier = Modifier.fillMaxWidth().height(5.dp).clip(RoundedCornerShape(50))
                        )
                    }
                }
            }
        }
    }

    if (showAiKeySheet) {
        ConsumerAiKeySheet(
            vm = vm,
            onRequestBiometricGate = onRequestBiometricGate,
            onDismiss = { showAiKeySheet = false }
        )
    }

    if (showBlockedAndAlertsSheet) {
        ConsumerBlockedAndAlertsSheet(
            vm = vm,
            initialTab = 0,
            onAskAiExplainAlert = { alert ->
                showBlockedAndAlertsSheet = false
                vm.runAiAutopilotRequest("Giải thích đơn giản cảnh báo '${alert.title}' (${alert.detail}) và hướng dẫn xử lý an toàn giúp mình")
                onOpenHomeTab()
            },
            onDismiss = { showBlockedAndAlertsSheet = false }
        )
    }
}
