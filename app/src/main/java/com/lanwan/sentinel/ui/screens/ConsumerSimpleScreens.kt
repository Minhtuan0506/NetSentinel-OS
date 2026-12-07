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
import com.lanwan.sentinel.engine.ai.AiCommandOsEngine
import com.lanwan.sentinel.engine.ai.AiUserReportParser
import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.MainViewModel
import com.lanwan.sentinel.ui.components.*
import com.lanwan.sentinel.ui.theme.HyperColors
import com.lanwan.sentinel.ui.theme.LocalHyperPalette
import java.io.File
import java.util.Locale

object ConsumerTextFormatter {
    private val RAW_APP_STATE_REGEX = Regex("""(mode=|VPN=|Watchdog=|Collector=|AI-Observer=)""")
    private val DPI_COUNT_REGEX = Regex("""(\d+)\s+luật chặn DPI""", RegexOption.IGNORE_CASE)
    private val PORT23_REGEX = Regex("""\bport\s*23\b|\b23/tcp\b""", RegexOption.IGNORE_CASE)
    private val TECH_ACRONYM_REGEX = Regex("""\b(CVE-\d+|TCP/\d+|UDP/\d+|SNMPv?\d*c?|SSHv?\d?|ARP|ICMP|MTU|BSSID|CNXN|HTTP)\b""")

    fun formatVerifiedAfterFixForConsumer(raw: String): String {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return ""
        if (RAW_APP_STATE_REGEX.containsMatchIn(trimmed)) {
            val parts = mutableListOf<String>()
            val modeVal = Regex("""mode=([^,\s]+)""").find(trimmed)?.groupValues?.get(1)
            when (modeVal?.uppercase()) {
                "SIMPLE" -> parts += "Chế độ Phổ thông"
                "IT_PRO" -> parts += "Chế độ Kỹ sư IT"
            }
            val vpnVal = Regex("""VPN=(true|false)""", RegexOption.IGNORE_CASE).find(trimmed)?.groupValues?.get(1)
            if (vpnVal != null) {
                parts += if (vpnVal.equals("true", true)) "Lá chắn bảo vệ đang bật" else "Lá chắn bảo vệ đang tắt"
            }
            val wdVal = Regex("""Watchdog=(true|false)""", RegexOption.IGNORE_CASE).find(trimmed)?.groupValues?.get(1)
            if (wdVal != null) {
                parts += if (wdVal.equals("true", true)) "Cảnh báo nền đang bật" else "Cảnh báo nền đang tắt"
            }
            val profVal = Regex("""Profile=([^,\r\n]+)""").find(trimmed)?.groupValues?.get(1)?.trim()
            if (!profVal.isNullOrBlank() && profVal != "-") {
                parts += "Mạng '$profVal'"
            }
            return if (parts.isNotEmpty()) {
                "Đã kiểm tra lại ứng dụng: ${parts.joinToString(" • ")}"
            } else {
                "Đã kiểm tra lại trạng thái ứng dụng."
            }
        }
        val low = trimmed.lowercase()
        val isFailed = trimmed.startsWith("✗") || low.contains("thất bại") || low.contains("chưa đạt")
        if (low.contains("luật chặn dpi") || low.contains("luật dpi")) {
            return if (isFailed || low.contains("hoàn tác")) {
                "Một số mục chặn chưa kích hoạt đúng và đã được khôi phục an toàn."
            } else {
                val count = DPI_COUNT_REGEX.find(trimmed)?.groupValues?.get(1)
                "Đã xác nhận ${count ?: "các"} mục chặn kết nối xấu đang hoạt động trên Lá chắn bảo vệ."
            }
        }
        if (low.contains("dns")) {
            return if (isFailed) {
                "Cần lưu ý: Kiểm tra lại kết nối truy cập web chưa đạt như kỳ vọng."
            } else {
                "Đã kiểm tra lại kết nối truy cập web: Hoạt động thông suốt và ổn định."
            }
        }
        if (low.contains("model ai")) {
            return if (isFailed) {
                "Trợ lý AI gặp trục trặc khi kiểm tra kết nối, bạn hãy thử lại sau."
            } else {
                "Trợ lý AI đã kiểm tra lại kết nối: Hoạt động ổn định."
            }
        }
        if (isFailed) {
            return "Một thiết lập chưa đạt như kỳ vọng sau khi thay đổi — bạn hãy kiểm tra lại."
        }
        return trimmed
            .replace(Regex("""\bDPI\b"""), "Lá chắn bảo vệ")
            .replace(Regex("""\bRouterOS\b""", RegexOption.IGNORE_CASE), "Modem/Router")
            .replace(Regex("""\b(SNMP|SSH|REST API|rollback)\b""", RegexOption.IGNORE_CASE), "cài đặt mạng")
    }

    fun formatDeviceFaultForConsumer(rawFault: String): String {
        val trimmed = rawFault.trim()
        if (trimmed.isEmpty()) return "Cần kiểm tra bảo mật thiết bị này."
        val low = trimmed.lowercase()
        return when {
            low.contains("snmp") ->
                "Thiết bị đang mở chế độ đọc thông tin mạng không có mật khẩu — nên tắt hoặc đổi mật khẩu bảo vệ."
            low.contains("adb") || low.contains("5555") || low.contains("cnxn") ->
                "TV/Box đang bật cổng gỡ lỗi từ xa — người lạ có thể điều khiển thiết bị, nên tắt trong Cài đặt."
            low.contains("basic auth") || low.contains("cleartext") || low.contains("telnet") || PORT23_REGEX.containsMatchIn(low) ->
                "Trang quản trị đang dùng kết nối chưa mã hóa — nên tắt để tránh lộ mật khẩu."
            low.contains("rtsp") || low.contains("onvif") || low.contains("554") ->
                "Camera đang mở luồng xem chưa khóa chặt — hãy đặt mật khẩu bảo vệ ngay."
            low.contains("smb") || low.contains("445") ->
                "Thiết bị đang mở chia sẻ tệp mạng nội bộ kém an toàn — nên tắt nếu không sử dụng."
            low.contains("upnp") || low.contains("tr-069") || low.contains("7547") ->
                "Cục phát Wi-Fi đang mở cổng tự động ra Internet — nên kiểm tra lại trong trang cài đặt Modem."
            low.contains("redis") || low.contains("mqtt") || low.contains("docker") || low.contains("vnc") || low.contains("ftp") || low.contains("rdp") ->
                "Thiết bị đang mở dịch vụ điều khiển từ xa chưa khóa chặt — nên tắt hoặc đặt mật khẩu mạnh."
            low.contains("dns") && (low.contains("hijack") || low.contains("sinkhole") || low.contains("lỗi")) ->
                "Kết nối truy cập web có dấu hiệu bất thường — hãy bật Lá chắn bảo vệ."
            low.contains("tls") || low.contains("ssl") || low.contains("self-signed") || low.contains("chứng chỉ") ->
                "Chứng chỉ bảo mật kết nối của thiết bị cần được kiểm tra lại."
            TECH_ACRONYM_REGEX.containsMatchIn(trimmed) ->
                "Thiết bị có mục cài đặt mạng kém an toàn — bấm 'AI kiểm tra máy' để xem hướng dẫn đơn giản."
            else -> trimmed
        }
    }

    fun resolveConsumerHeaderDisplay(
        activeProfile: NetworkProfile?,
        localNet: LocalNetworkSnapshot
    ): Pair<String, String?> {
        val physicalSsid = localNet.wifiSsid.trim()
            .takeIf { it.isNotBlank() && !it.equals("<unknown ssid>", ignoreCase = true) }
        val profileName = activeProfile?.name?.trim().orEmpty()
        if (profileName.isNotBlank()) {
            val primary = "Mạng đang xem: $profileName"
            val isDifferentWifi = localNet.isConnected &&
                physicalSsid != null &&
                !activeProfile!!.ssid.trim().equals(physicalSsid, ignoreCase = true) &&
                !profileName.equals(physicalSsid, ignoreCase = true)
            val isDifferentCellular = localNet.isConnected &&
                localNet.transportType.equals("CELLULAR", ignoreCase = true) &&
                !activeProfile!!.transportType.equals("CELLULAR", ignoreCase = true)
            val subtitle = when {
                isDifferentWifi -> "Đang nối Wi-Fi: $physicalSsid"
                isDifferentCellular -> "Đang dùng 4G / 5G"
                !localNet.isConnected -> "Chưa kết nối Wi-Fi"
                else -> null
            }
            return primary to subtitle
        }
        val fallbackPrimary = when {
            physicalSsid != null -> "Wi-Fi: $physicalSsid"
            localNet.isConnected -> if (localNet.transportType.equals("CELLULAR", true)) "Đang dùng 4G / 5G" else "Đã kết nối mạng"
            else -> "Chưa kết nối Wi-Fi"
        }
        return fallbackPrimary to null
    }

    data class FirewallRuleFeedback(
        val message: String,
        val requiredShieldMode: VpnInspectionMode? = null,
        val isUpgradeFromDnsGuard: Boolean = false
    ) {
        val needsShieldAction: Boolean get() = requiredShieldMode != null
    }

    fun evaluateFirewallRuleFeedback(
        ruleType: RuleType,
        ruleValue: String,
        added: Boolean,
        vpnRunning: Boolean,
        vpnMode: VpnInspectionMode = VpnInspectionMode.FULL_DPI
    ): FirewallRuleFeedback {
        val v = ruleValue.trim()
        if (!added) {
            return FirewallRuleFeedback(
                message = "Không thể thêm luật chặn $v (không hợp lệ hoặc đã tồn tại)"
            )
        }
        val requiresFullDpi = ruleType == RuleType.BLOCK_IP || ruleType == RuleType.BLOCK_PORT
        return when {
            vpnRunning && (vpnMode == VpnInspectionMode.FULL_DPI || ruleType == RuleType.BLOCK_DOMAIN) ->
                FirewallRuleFeedback(
                    message = "Đã bật chặn $v thành công!"
                )
            vpnRunning && vpnMode == VpnInspectionMode.DNS_GUARD && requiresFullDpi ->
                FirewallRuleFeedback(
                    message = "Đã lưu luật chặn $v — chế độ Lá chắn DNS hiện chỉ chặn tên miền; hãy bật Lá chắn Toàn phần (Full DPI) để chặn IP/Cổng này",
                    requiredShieldMode = VpnInspectionMode.FULL_DPI,
                    isUpgradeFromDnsGuard = true
                )
            !vpnRunning && requiresFullDpi ->
                FirewallRuleFeedback(
                    message = "Đã lưu luật chặn $v — hãy bật Lá chắn Toàn phần (Full DPI) để chặn IP/Cổng này ngay",
                    requiredShieldMode = VpnInspectionMode.FULL_DPI,
                    isUpgradeFromDnsGuard = false
                )
            else ->
                FirewallRuleFeedback(
                    message = "Đã lưu luật chặn $v — chạm 'Bật Lá chắn' để kích hoạt ngay",
                    requiredShieldMode = VpnInspectionMode.DNS_GUARD,
                    isUpgradeFromDnsGuard = false
                )
        }
    }

    fun formatFirewallRuleFeedback(
        ruleType: RuleType,
        ruleValue: String,
        added: Boolean,
        vpnRunning: Boolean,
        vpnMode: VpnInspectionMode = VpnInspectionMode.FULL_DPI
    ): String = evaluateFirewallRuleFeedback(ruleType, ruleValue, added, vpnRunning, vpnMode).message

    fun formatFirewallRuleFeedback(
        ruleValue: String,
        added: Boolean,
        vpnRunning: Boolean,
        vpnMode: VpnInspectionMode = VpnInspectionMode.FULL_DPI
    ): String = formatFirewallRuleFeedback(RuleType.BLOCK_DOMAIN, ruleValue, added, vpnRunning, vpnMode)
}

enum class ConsumerNavTab(val label: String, val icon: ImageVector) {
    HOME("Trang chủ", Icons.Rounded.Home),
    DEVICES("Thiết bị", Icons.Rounded.Devices),
    SETTINGS("Cài đặt", Icons.Rounded.Tune)
}

/**
 * Ultra-clean, zero-jargon top header for everyday users.
 * Shows current Wi-Fi / network name quietly (tappable to switch saved networks if >1 exist)
 * plus a single subtle pill to enter IT Pro mode.
 */
@Composable
fun ConsumerTopHeader(
    vm: MainViewModel,
    darkTheme: Boolean,
    onToggleTheme: () -> Unit,
    onSwitchToItPro: () -> Unit
) {
    val p = LocalHyperPalette.current
    val localNet by vm.repo.localNetwork.collectAsState()
    val profiles by vm.repo.networkProfiles.collectAsState()
    val activeProfileId by vm.repo.activeProfileId.collectAsState()
    var showNetworkPicker by remember { mutableStateOf(false) }

    val activeProfile = remember(profiles, activeProfileId) { profiles.firstOrNull { it.id == activeProfileId } }
    val (friendlyNetName, physicalSubtitle) = remember(activeProfile, localNet) {
        ConsumerTextFormatter.resolveConsumerHeaderDisplay(activeProfile, localNet)
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 8.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(
            modifier = Modifier
                .weight(1f)
                .clip(RoundedCornerShape(12.dp))
                .clickable(enabled = profiles.size > 1) { showNetworkPicker = true }
                .padding(vertical = 2.dp)
        ) {
            Text(
                text = "NetSentinel",
                color = p.textPrimary,
                fontWeight = FontWeight.ExtraBold,
                fontSize = 21.sp,
                maxLines = 1
            )
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                Box(
                    modifier = Modifier
                        .size(7.dp)
                        .clip(CircleShape)
                        .background(if (localNet.isConnected) HyperColors.HyperEmerald else p.textMuted)
                )
                Text(
                    text = friendlyNetName,
                    color = p.textSecondary,
                    fontSize = 12.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false)
                )
                if (profiles.size > 1) {
                    Icon(Icons.Rounded.KeyboardArrowDown, contentDescription = null, tint = p.textMuted, modifier = Modifier.size(14.dp))
                }
            }
            if (!physicalSubtitle.isNullOrBlank()) {
                Text(
                    text = physicalSubtitle,
                    color = p.textMuted,
                    fontSize = 10.5.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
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

    if (showNetworkPicker) {
        AlertDialog(
            onDismissRequest = { showNetworkPicker = false },
            title = { Text("Chọn mạng đã lưu") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    profiles.forEach { prof ->
                        val active = prof.id == activeProfileId
                        Surface(
                            shape = RoundedCornerShape(14.dp),
                            color = if (active) HyperColors.HyperBlue.copy(alpha = 0.14f) else p.surfaceSubtle,
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(14.dp))
                                .clickable {
                                    vm.switchNetworkProfile(prof.id)
                                    showNetworkPicker = false
                                }
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = prof.name,
                                    color = if (active) HyperColors.HyperBlue else p.textPrimary,
                                    fontWeight = if (active) FontWeight.Bold else FontWeight.Medium,
                                    fontSize = 13.5.sp
                                )
                                if (active) {
                                    Icon(Icons.Rounded.Check, null, tint = HyperColors.HyperBlue, modifier = Modifier.size(18.dp))
                                }
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showNetworkPicker = false }) { Text("Đóng") }
            }
        )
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
 * TAB 1 (Consumer Simple Mode — Ultra-Minimalist v2.4):
 * Strictly 3 clean, calm everyday blocks — zero clutter, zero tech jargon:
 *   1) One clear Health Hero + 1 big button "Kiểm tra & Sửa mạng giúp tôi"
 *   2) One compact 3-column summary row (Wi-Fi / Thiết bị / Tốc độ)
 *   3) Plain-Vietnamese AI Answer Card (when available) + simple 1-line ask bar
 */
@Composable
fun ConsumerHomeScreen(
    vm: MainViewModel,
    onRequestBiometricGate: (reason: String, onAuthenticated: () -> Unit) -> Unit,
    onInstallApk: (File) -> Unit,
    onOpenDevicesTab: () -> Unit,
    onOpenSettingsTab: () -> Unit,
    onOpenModemBrowser: () -> Unit,
    onToggleVpnRequest: (VpnInspectionMode) -> Unit = {}
) {
    val p = LocalHyperPalette.current
    val localNet by vm.repo.localNetwork.collectAsState()
    val wan by vm.repo.wanTelemetry.collectAsState()
    val devices by vm.repo.devices.collectAsState()
    val alerts by vm.repo.alerts.collectAsState()
    val rules by vm.repo.rules.collectAsState()
    val vpnRunning by vm.repo.vpnRunning.collectAsState()
    val vpnMode by vm.repo.vpnMode.collectAsState()
    val wifiScan by vm.repo.wifiScan.collectAsState()
    val meshReport by vm.repo.lastMeshReport.collectAsState()
    val correlation by vm.repo.correlationReport.collectAsState()
    val forensics by vm.repo.lastForensicsReport.collectAsState()
    val finalReport by vm.repo.lastFinalUserReport.collectAsState()
    val aiConfig by vm.repo.aiConfig.collectAsState()
    val networkSwitchNotice by vm.repo.lastNetworkSwitch.collectAsState()
    val bioLock by vm.repo.biometricLockEnabled.collectAsState()
    val pendingHighRiskCommands by vm.repo.pendingHighRiskCommands.collectAsState()
    val appCommandBusy by vm.appCommandBusy.collectAsState()
    val aiBusy by vm.aiBusy.collectAsState()
    val fullSweepBusy by vm.fullSweepBusy.collectAsState()
    val autopilotProgress by vm.autopilotProgress.collectAsState()
    val routerActionBusy by vm.routerActionBusy.collectAsState()
    val speedTestBusy by vm.speedTestBusy.collectAsState()
    val meshBusy by vm.meshBusy.collectAsState()
    val otaUpdate by vm.otaUpdateInfo.collectAsState()
    val otaBusy by vm.otaBusy.collectAsState()
    val otaDownloading by vm.otaDownloading.collectAsState()
    val otaProgress by vm.otaDownloadProgress.collectAsState()
    val routers by vm.repo.routers.collectAsState()
    val activeProfileId by vm.repo.activeProfileId.collectAsState()

    var userQuestion by remember(activeProfileId) { mutableStateOf("") }
    var showTechDetails by remember(activeProfileId) { mutableStateOf(false) }
    var pendingHighRiskRouterAction by remember(activeProfileId) { mutableStateOf<AiRouterAction?>(null) }
    var pendingShieldEnablePrompt by remember(activeProfileId) {
        mutableStateOf<Pair<String, ConsumerTextFormatter.FirewallRuleFeedback>?>(null)
    }

    val (onlineCount, strangerCount) = remember(devices) {
        devices.count { it.isOnline } to devices.count { it.isOnline && !it.isTrusted }
    }
    val activeRuleCount = remember(rules) { rules.count { it.enabled } }
    val healthScore = remember(devices, wifiScan, alerts, vpnRunning, correlation, finalReport) {
        finalReport?.overallScore ?: minOf(vm.repo.computeSecurityScore(), correlation.healthScore).coerceIn(0, 100)
    }
    val animatedScoreSweep by animateFloatAsState(
        targetValue = 270f * (healthScore / 100f),
        animationSpec = tween(700),
        label = "consumerScoreArc"
    )
    val hasMatchingRouter = remember(routers, localNet, activeProfileId) {
        vm.repo.findMatchingRouterForCurrentNetwork() != null
    }

    val wifiShortLabel = when {
        !localNet.isConnected -> "Chưa bật"
        localNet.transportType.equals("CELLULAR", true) -> "4G / 5G"
        meshReport?.isMeshDetected == true -> "Mesh ${meshReport!!.nodeCount} cục"
        (forensics?.wifiCongestionScore ?: 0) >= 60 -> "Hơi nhiễu"
        localNet.rssiDbm in -120..-76 -> "Sóng yếu"
        else -> "Sóng khỏe"
    }
    val wifiShortColor = when {
        !localNet.isConnected -> p.textMuted
        wifiShortLabel == "Hơi nhiễu" || wifiShortLabel == "Sóng yếu" -> HyperColors.HyperAmber
        else -> HyperColors.HyperEmerald
    }
    val speedShortLabel = when {
        speedTestBusy -> "Đang đo..."
        wan.downloadMbps > 0.0 -> "${String.format(Locale.US, "%.0f", wan.downloadMbps)} Mbps"
        forensics?.bottleneckOrigin == BottleneckOrigin.WAN_OFFLINE -> "Mất mạng"
        forensics?.bottleneckOrigin == BottleneckOrigin.HEALTHY -> "Ổn định"
        else -> "Đo tốc độ"
    }
    val speedShortColor = when {
        forensics?.bottleneckOrigin == BottleneckOrigin.WAN_OFFLINE -> HyperColors.HyperCrimson
        wan.downloadMbps > 0.0 || forensics?.bottleneckOrigin == BottleneckOrigin.HEALTHY -> HyperColors.HyperEmerald
        else -> HyperColors.HyperBlue
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 6.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // Optional compact OTA Update strip
        otaUpdate?.let { upd ->
            item {
                HyperCard(padding = 12.dp, cornerRadius = 20.dp) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "Có bản cập nhật mới v${upd.versionName}",
                            color = p.textPrimary,
                            fontWeight = FontWeight.Bold,
                            fontSize = 13.sp,
                            modifier = Modifier.weight(1f),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Spacer(Modifier.width(8.dp))
                        HyperPrimaryButton(
                            text = when {
                                otaDownloading && otaProgress >= 0f -> "${(otaProgress * 100).toInt()}%"
                                otaDownloading -> "Đang tải..."
                                otaBusy -> "Đang kiểm..."
                                else -> "Cập nhật"
                            },
                            icon = Icons.Rounded.SystemUpdateAlt,
                            compact = true,
                            enabled = !otaBusy,
                            onClick = { vm.downloadAndInstallOta(onInstallApk) }
                        )
                    }
                    if (otaDownloading) {
                        Spacer(Modifier.height(6.dp))
                        if (otaProgress < 0f) {
                            LinearProgressIndicator(
                                modifier = Modifier.fillMaxWidth().height(5.dp).clip(RoundedCornerShape(50))
                            )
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

        // Optional 1-line network switch notice
        networkSwitchNotice?.let { sw ->
            item {
                Surface(
                    shape = RoundedCornerShape(18.dp),
                    color = HyperColors.HyperEmerald.copy(alpha = if (p.isDark) 0.16f else 0.10f),
                    border = BorderStroke(1.dp, HyperColors.HyperEmerald.copy(alpha = 0.28f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "Đã chuyển sang mạng: ${sw.profileName.ifBlank { sw.currentLabel }}",
                            color = p.textPrimary,
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 12.5.sp,
                            modifier = Modifier.weight(1f),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        TextButton(onClick = { vm.repo.dismissNetworkSwitchNotice() }, contentPadding = PaddingValues(horizontal = 6.dp)) {
                            Text("OK", fontSize = 12.sp)
                        }
                    }
                }
            }
        }

        // BLOCK 1: ONE CALM HERO CARD + ONE BIG BUTTON
        item {
            val heroBrush = when {
                !localNet.isConnected -> Brush.linearGradient(listOf(Color(0xFF475569), Color(0xFF334155)))
                finalReport?.status == SimpleHealthStatus.NGUY_HIEM || strangerCount > 0 && healthScore < 60 ->
                    Brush.linearGradient(listOf(Color(0xFFDC2626), Color(0xFF991B1B)))
                finalReport?.status == SimpleHealthStatus.CAN_CHU_Y || strangerCount > 0 ->
                    Brush.linearGradient(listOf(Color(0xFFD97706), Color(0xFFB45309)))
                finalReport?.status == SimpleHealthStatus.AN_TOAN ->
                    Brush.linearGradient(listOf(Color(0xFF059669), Color(0xFF047857)))
                else -> Brush.linearGradient(listOf(Color(0xFF0A66FF), Color(0xFF2563EB)))
            }
            val heroTitle = when {
                !localNet.isConnected -> "Chưa kết nối Wi-Fi"
                finalReport != null -> finalReport!!.status.labelVi
                strangerCount > 0 -> "Phát hiện $strangerCount thiết bị lạ"
                else -> "Mạng nhà bạn hôm nay thế nào?"
            }
            val heroSub = when {
                !localNet.isConnected -> "Bật Wi-Fi để AI kiểm tra giúp bạn."
                finalReport != null -> finalReport!!.headline
                strangerCount > 0 -> "Bấm nút bên dưới để AI kiểm tra máy lạ và xử lý giúp bạn."
                else -> "Chỉ cần bấm 1 nút, AI sẽ tự kiểm tra Wi-Fi, TV, Camera và sửa lỗi gọn gàng."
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
                        .padding(20.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(14.dp)
                ) {
                    Box(modifier = Modifier.size(96.dp), contentAlignment = Alignment.Center) {
                        Canvas(modifier = Modifier.fillMaxSize()) {
                            drawArc(
                                color = Color.White.copy(alpha = 0.24f),
                                startAngle = 135f,
                                sweepAngle = 270f,
                                useCenter = false,
                                style = Stroke(width = 16f, cap = StrokeCap.Round)
                            )
                            drawArc(
                                color = Color.White,
                                startAngle = 135f,
                                sweepAngle = animatedScoreSweep,
                                useCenter = false,
                                style = Stroke(width = 16f, cap = StrokeCap.Round)
                            )
                        }
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            Text(
                                text = "$healthScore",
                                color = Color.White,
                                fontWeight = FontWeight.ExtraBold,
                                fontSize = 30.sp
                            )
                            Text(
                                text = "ĐIỂM",
                                color = Color.White.copy(alpha = 0.85f),
                                fontWeight = FontWeight.Bold,
                                fontSize = 10.sp
                            )
                        }
                    }

                    Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(
                            text = heroTitle,
                            color = Color.White,
                            fontWeight = FontWeight.ExtraBold,
                            fontSize = 19.sp,
                            maxLines = 2
                        )
                        Text(
                            text = heroSub,
                            color = Color.White.copy(alpha = 0.90f),
                            fontSize = 13.sp,
                            lineHeight = 18.sp,
                            maxLines = 3
                        )
                    }

                    Button(
                        onClick = {
                            vm.runAiAutopilotRequest("Kiểm tra toàn bộ Wi-Fi, hệ thống Mesh, Smart TV, Camera, tốc độ mạng và máy lạ; giải thích cực kỳ dễ hiểu và tự sửa lỗi an toàn giúp tôi")
                        },
                        enabled = !fullSweepBusy,
                        modifier = Modifier.fillMaxWidth().height(56.dp),
                        shape = RoundedCornerShape(18.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = Color.White,
                            contentColor = Color(0xFF0A3D91),
                            disabledContainerColor = Color.White.copy(alpha = 0.78f),
                            disabledContentColor = Color(0xFF0A3D91)
                        ),
                        elevation = ButtonDefaults.buttonElevation(defaultElevation = 0.dp)
                    ) {
                        Icon(
                            imageVector = if (fullSweepBusy) Icons.Rounded.Sync else Icons.Rounded.AutoAwesome,
                            contentDescription = null,
                            modifier = Modifier.size(21.dp)
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = if (fullSweepBusy) "Đang kiểm tra mạng..." else "Kiểm tra & Sửa mạng giúp tôi",
                            fontWeight = FontWeight.ExtraBold,
                            fontSize = 15.sp
                        )
                    }

                    if (fullSweepBusy) {
                        val stepText = when {
                            autopilotProgress < 0.65f -> "Bước 1/3: Đang kiểm tra Wi-Fi và tất cả thiết bị trong nhà..."
                            autopilotProgress < 0.90f -> "Bước 2/3: AI đang tìm nguyên nhân và xử lý giúp bạn..."
                            else -> "Bước 3/3: Đang kiểm tra lại cho chắc chắn..."
                        }
                        Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(stepText, color = Color.White, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                            LinearProgressIndicator(
                                progress = { autopilotProgress.coerceIn(0.08f, 1f) },
                                modifier = Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(50)),
                                color = Color.White,
                                trackColor = Color.White.copy(alpha = 0.25f)
                            )
                        }
                    }
                }
            }
        }

        // BLOCK 2: ONE COMPACT 3-COLUMN STATUS ROW (Wi-Fi / Thiết bị / Tốc độ)
        item {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                CompactEverydayPill(
                    title = "Wi-Fi",
                    value = if (meshBusy) "Đang đo..." else wifiShortLabel,
                    icon = Icons.Rounded.Wifi,
                    color = wifiShortColor,
                    modifier = Modifier.weight(1f),
                    onClick = {
                        when {
                            !localNet.isConnected -> vm.postToast("Hãy kết nối Wi-Fi trước khi kiểm tra")
                            !meshBusy -> vm.runStandaloneMeshAudit()
                        }
                    }
                )
                CompactEverydayPill(
                    title = "Thiết bị",
                    value = if (strangerCount > 0) "$strangerCount máy lạ!" else "$onlineCount máy",
                    icon = Icons.Rounded.Devices,
                    color = if (strangerCount > 0) HyperColors.HyperCrimson else HyperColors.HyperBlue,
                    modifier = Modifier.weight(1f),
                    onClick = onOpenDevicesTab
                )
                CompactEverydayPill(
                    title = "Tốc độ",
                    value = speedShortLabel,
                    icon = Icons.Rounded.Speed,
                    color = speedShortColor,
                    modifier = Modifier.weight(1f),
                    onClick = {
                        when {
                            !localNet.isConnected -> vm.postToast("Hãy kết nối Wi-Fi trước khi kiểm tra")
                            !speedTestBusy -> vm.runWanSpeedTest()
                        }
                    }
                )
            }
        }

        // BLOCK 2B: 1-TAP PLAIN-VIETNAMESE SHIELD TOGGLE (DNS_GUARD)
        item {
            HyperCard(padding = 14.dp, cornerRadius = 22.dp) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(
                        modifier = Modifier.weight(1f),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(38.dp)
                                .clip(CircleShape)
                                .background(
                                    (if (vpnRunning) HyperColors.HyperEmerald else HyperColors.HyperBlue).copy(alpha = 0.14f)
                                ),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(
                                imageVector = if (vpnRunning) Icons.Rounded.VerifiedUser else Icons.Rounded.Shield,
                                contentDescription = null,
                                tint = if (vpnRunning) HyperColors.HyperEmerald else HyperColors.HyperBlue,
                                modifier = Modifier.size(20.dp)
                            )
                        }
                        Column(Modifier.weight(1f)) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                Text(
                                    text = "Lá chắn chặn kết nối xấu",
                                    color = p.textPrimary,
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 13.5.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f, fill = false)
                                )
                                HyperBadge(
                                    text = if (vpnRunning) "Đang bật" else "Đang tắt",
                                    color = if (vpnRunning) HyperColors.HyperEmerald else p.textMuted
                                )
                            }
                            Text(
                                text = if (vpnRunning && vpnMode == VpnInspectionMode.FULL_DPI) {
                                    "Đang bật Lá chắn Toàn phần (Full DPI) & áp dụng $activeRuleCount mục chặn kết nối xấu."
                                } else if (vpnRunning) {
                                    "Đang bật Lá chắn DNS (siêu nhẹ, chặn tên miền) & $activeRuleCount mục đã lưu."
                                } else if (activeRuleCount > 0) {
                                    "Bạn có $activeRuleCount mục chặn đã lưu — bật công tắc để kích hoạt ngay."
                                } else {
                                    "Chặn trang web độc hại và các mục bạn bấm chặn (siêu nhẹ, tiết kiệm pin)."
                                },
                                color = p.textSecondary,
                                fontSize = 11.5.sp,
                                lineHeight = 16.sp
                            )
                        }
                    }
                    Spacer(Modifier.width(8.dp))
                    Switch(
                        checked = vpnRunning,
                        onCheckedChange = {
                            onToggleVpnRequest(if (vpnRunning) vpnMode else VpnInspectionMode.DNS_GUARD)
                        }
                    )
                }
            }
        }

        // HIGH-RISK APPROVAL GATE CARD (Destructive/Credential operations ALWAYS require explicit user confirmation)
        if (pendingHighRiskCommands.isNotEmpty()) {
            item {
                ConsumerHighRiskConfirmCard(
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

        // BLOCK 3 (When available): ULTRA-CLEAR PLAIN-VIETNAMESE AI RESULT CARD
        val report = finalReport
        if (report != null) {
            item {
                val highRiskIds = remember(pendingHighRiskCommands) { pendingHighRiskCommands.map { it.id }.toSet() }
                ConsumerFinalAnswerCard(
                    report = report,
                    hasMatchingRouter = hasMatchingRouter,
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
                        val added = vm.repo.addFirewallRule(rule.type, rule.value, "[AI Trợ lý] ${rule.reason}")
                        val feedback = ConsumerTextFormatter.evaluateFirewallRuleFeedback(
                            ruleType = rule.type,
                            ruleValue = rule.value,
                            added = added,
                            vpnRunning = vpnRunning,
                            vpnMode = vpnMode
                        )
                        vm.postToast(feedback.message)
                        if (added && feedback.needsShieldAction) {
                            pendingShieldEnablePrompt = rule.value to feedback
                        }
                    },
                    onExecuteAppCommand = { cmd ->
                        // Never trigger biometric when merely enqueuing a requiresExplicitConfirm command;
                        // biometric triggers ONCE upon final confirmation in ConsumerHighRiskConfirmCard.
                        vm.executeAiAppCommand(cmd)
                    },
                    onOpenModemBrowser = onOpenModemBrowser
                )
            }
        }

        // BLOCK 4: SIMPLE 1-LINE ASK AI BOX + 3 EVERYDAY QUICK CHIPS
        item {
            HyperCard(padding = 14.dp, cornerRadius = 24.dp) {
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    AssistChip(
                        enabled = !fullSweepBusy,
                        onClick = { vm.runAiAutopilotRequest("Tại sao mạng nhà tôi bị chậm hoặc giật? Chỉ cách xử lý đơn giản nhất") },
                        leadingIcon = { Icon(Icons.Rounded.Speed, null, Modifier.size(15.dp)) },
                        label = { Text("Mạng chậm", fontSize = 12.sp) }
                    )
                    AssistChip(
                        enabled = !fullSweepBusy,
                        onClick = { vm.runAiAutopilotRequest("Kiểm tra xem có ai dùng chùa Wi-Fi nhà tôi không và chặn giúp tôi") },
                        leadingIcon = { Icon(Icons.Rounded.PersonSearch, null, Modifier.size(15.dp)) },
                        label = { Text("Ai dùng chùa?", fontSize = 12.sp) }
                    )
                    AssistChip(
                        enabled = !fullSweepBusy,
                        onClick = { vm.runAiAutopilotRequest("Kiểm tra toàn bộ Smart TV, Camera và cục Wi-Fi Mesh trong nhà có ổn định và an toàn không") },
                        leadingIcon = { Icon(Icons.Rounded.Tv, null, Modifier.size(15.dp)) },
                        label = { Text("Kiểm tra TV & Wi-Fi", fontSize = 12.sp) }
                    )
                    AssistChip(
                        enabled = !aiBusy && !appCommandBusy,
                        onClick = {
                            if (!aiConfig.isConfigured) onOpenSettingsTab()
                            else vm.runAiModelDiagnosticsAndFallback()
                        },
                        leadingIcon = { Icon(Icons.Rounded.Psychology, null, Modifier.size(15.dp)) },
                        label = { Text("Kiểm tra Model AI", fontSize = 12.sp) }
                    )
                    AssistChip(
                        onClick = onOpenModemBrowser,
                        leadingIcon = { Icon(Icons.Rounded.Language, null, Modifier.size(15.dp)) },
                        label = { Text("Mở Modem Wi-Fi", fontSize = 12.sp) }
                    )
                }
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = userQuestion,
                        onValueChange = { userQuestion = it },
                        modifier = Modifier.weight(1f),
                        placeholder = { Text("Hỏi AI điều bạn muốn...", fontSize = 13.sp) },
                        singleLine = true,
                        shape = RoundedCornerShape(16.dp)
                    )
                    HyperPrimaryButton(
                        text = "Gửi",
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
                    Spacer(Modifier.height(8.dp))
                    TextButton(
                        onClick = onOpenSettingsTab,
                        contentPadding = PaddingValues(horizontal = 4.dp, vertical = 2.dp)
                    ) {
                        Icon(Icons.Rounded.Key, null, modifier = Modifier.size(15.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Thêm Khóa AI trong Cài đặt để AI thông minh tối đa", fontSize = 12.sp)
                    }
                }
            }
        }
    }

    pendingHighRiskRouterAction?.let { act ->
        val matchedRouter = remember(routers, activeProfileId, localNet.gatewayIp) {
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

    pendingShieldEnablePrompt?.let { (blockedValue, feedback) ->
        val targetMode = feedback.requiredShieldMode ?: VpnInspectionMode.DNS_GUARD
        val isFullDpiTarget = targetMode == VpnInspectionMode.FULL_DPI
        AlertDialog(
            onDismissRequest = { pendingShieldEnablePrompt = null },
            title = {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Icon(Icons.Rounded.Shield, contentDescription = null, tint = HyperColors.HyperBlue)
                    Text(
                        text = when {
                            feedback.isUpgradeFromDnsGuard -> "Chuyển sang Lá chắn Toàn phần (Full DPI)?"
                            isFullDpiTarget -> "Bật Lá chắn Toàn phần để chặn IP/Cổng?"
                            else -> "Bật Lá chắn để kích hoạt chặn?"
                        },
                        fontSize = 16.sp,
                        fontWeight = FontWeight.Bold
                    )
                }
            },
            text = {
                Text(
                    text = when {
                        feedback.isUpgradeFromDnsGuard ->
                            "Đã lưu mục chặn '$blockedValue'. Chế độ Lá chắn DNS hiện chỉ chặn tên miền — hãy chuyển sang Lá chắn Toàn phần (Full DPI) để chặn địa chỉ IP/Cổng này ngay."
                        isFullDpiTarget ->
                            "Đã lưu mục chặn '$blockedValue'. Để chặn địa chỉ IP/Cổng này ngay lập tức, hãy bật Lá chắn Toàn phần (Full DPI)."
                        else ->
                            "Đã lưu mục chặn '$blockedValue'. Để chặn kết nối xấu ngay lập tức, hãy bật Lá chắn bảo vệ (chế độ siêu nhẹ, tiết kiệm pin)."
                    },
                    fontSize = 13.sp,
                    lineHeight = 18.sp
                )
            },
            confirmButton = {
                HyperPrimaryButton(
                    text = when {
                        feedback.isUpgradeFromDnsGuard -> "Chuyển sang Full DPI"
                        isFullDpiTarget -> "Bật Full DPI ngay"
                        else -> "Bật Lá chắn ngay"
                    },
                    icon = Icons.Rounded.VerifiedUser,
                    accentColor = HyperColors.HyperEmerald,
                    compact = true,
                    maxLines = 2,
                    onClick = {
                        pendingShieldEnablePrompt = null
                        if (vpnRunning) {
                            if (vpnMode != targetMode) {
                                vm.setVpnModeAndNotify(targetMode)
                            }
                        } else {
                            onToggleVpnRequest(targetMode)
                        }
                    }
                )
            },
            dismissButton = {
                TextButton(onClick = { pendingShieldEnablePrompt = null }) { Text("Để sau") }
            }
        )
    }
}

@Composable
private fun CompactEverydayPill(
    title: String,
    value: String,
    icon: ImageVector,
    color: Color,
    modifier: Modifier = Modifier,
    onClick: (() -> Unit)? = null
) {
    val p = LocalHyperPalette.current
    HyperCard(modifier = modifier, padding = 12.dp, cornerRadius = 22.dp, onClick = onClick) {
        Column(
            modifier = Modifier.fillMaxWidth(),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(5.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(36.dp)
                    .clip(CircleShape)
                    .background(color.copy(alpha = 0.14f)),
                contentAlignment = Alignment.Center
            ) {
                Icon(icon, contentDescription = null, tint = color, modifier = Modifier.size(19.dp))
            }
            Text(title, color = p.textSecondary, fontSize = 11.sp, maxLines = 1)
            Text(
                text = value,
                color = color,
                fontWeight = FontWeight.ExtraBold,
                fontSize = 12.5.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun ConsumerHighRiskConfirmCard(
    commands: List<AiAppCommand>,
    busy: Boolean,
    isCommandValid: (AiAppCommand) -> Boolean = { true },
    onApprove: (AiAppCommand) -> Unit,
    onReject: (AiAppCommand) -> Unit
) {
    val p = LocalHyperPalette.current
    Surface(
        shape = RoundedCornerShape(24.dp),
        color = HyperColors.HyperAmber.copy(alpha = if (p.isDark) 0.16f else 0.10f),
        border = BorderStroke(1.5.dp, HyperColors.HyperAmber.copy(alpha = 0.55f)),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(Icons.Rounded.WarningAmber, null, tint = HyperColors.HyperAmber, modifier = Modifier.size(22.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        "Cần bạn xác nhận trước khi thực hiện (${commands.size})",
                        color = p.textPrimary,
                        fontWeight = FontWeight.ExtraBold,
                        fontSize = 14.5.sp
                    )
                    Text(
                        "AI không bao giờ tự chạy thao tác ảnh hưởng lớn nếu chưa có sự đồng ý của bạn.",
                        color = p.textSecondary,
                        fontSize = 11.5.sp
                    )
                }
            }

            commands.forEach { cmd ->
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(16.dp))
                        .background(p.surface)
                        .border(1.dp, p.border, RoundedCornerShape(16.dp))
                        .padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Text(
                        text = AiCommandOsEngine.toPlainVietnameseAppCommandLabel(cmd),
                        color = p.textPrimary,
                        fontWeight = FontWeight.Bold,
                        fontSize = 13.5.sp
                    )
                    if (cmd.description.isNotBlank()) {
                        Text(cmd.description, color = p.textSecondary, fontSize = 12.sp)
                    }
                    if (cmd.safetyReason.isNotBlank()) {
                        Text(
                            text = "⚠ Ảnh hưởng: ${cmd.safetyReason}",
                            color = HyperColors.HyperCrimson,
                            fontSize = 11.5.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                    if (cmd.rollbackHint.isNotBlank()) {
                        Text(
                            text = "Cách khôi phục: ${cmd.rollbackHint}",
                            color = HyperColors.HyperBlue,
                            fontSize = 11.sp
                        )
                    }
                    val cmdValid = isCommandValid(cmd)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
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
private fun ConsumerFinalAnswerCard(
    report: AiFinalUserReport,
    hasMatchingRouter: Boolean,
    routerActionBusy: Boolean,
    showTechDetails: Boolean,
    pendingHighRiskIds: Set<String> = emptySet(),
    isActionValid: (AiRouterAction) -> Boolean = { true },
    isCommandValid: (AiAppCommand) -> Boolean = { true },
    onToggleTechDetails: () -> Unit,
    onApproveAction: (AiRouterAction) -> Unit,
    onApproveRule: (AiSuggestedRule) -> Unit,
    onExecuteAppCommand: (AiAppCommand) -> Unit = {},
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
            val friendlyProofs = remember(report.verifiedAfterFixItems) {
                report.verifiedAfterFixItems.map { ConsumerTextFormatter.formatVerifiedAfterFixForConsumer(it) }
                    .filter { it.isNotBlank() }
            }
            if (friendlyProofs.isNotEmpty()) {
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
                        Text("AI đã kiểm tra lại sau khi sửa:", color = HyperColors.HyperBlue, fontWeight = FontWeight.Bold, fontSize = 12.5.sp)
                    }
                    friendlyProofs.forEach { proof ->
                        Text("• $proof", color = p.textPrimary, fontSize = 12.sp, lineHeight = 17.sp)
                    }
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
        } else if (report.status == SimpleHealthStatus.AN_TOAN) {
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
        } else {
            Spacer(Modifier.height(10.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(statusColor.copy(alpha = 0.10f))
                    .padding(12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Icon(Icons.Rounded.Info, null, tint = statusColor, modifier = Modifier.size(20.dp))
                Text("Có điểm cần lưu ý ở phần tóm tắt phía trên — bấm kiểm tra lại hoặc xem mục Thiết bị.", color = p.textPrimary, fontSize = 12.5.sp, fontWeight = FontWeight.Medium)
            }
        }

        val executablePending = report.pendingActions.filter { it.riskLevel != CommandRiskLevel.BLOCKED }
        val extraAppCmds = report.pendingAppCommands.filter {
            it.riskLevel != CommandRiskLevel.BLOCKED && it.id !in pendingHighRiskIds
        }
        if (executablePending.isNotEmpty() || report.pendingRules.isNotEmpty() || extraAppCmds.isNotEmpty()) {
            Spacer(Modifier.height(12.dp))
            Text("Bấm để xử lý ngay:", color = HyperColors.HyperIndigo, fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
            Spacer(Modifier.height(6.dp))
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                extraAppCmds.forEach { cmd ->
                    val cmdValid = isCommandValid(cmd)
                    HyperPrimaryButton(
                        text = if (cmdValid) AiCommandOsEngine.toPlainVietnameseAppCommandLabel(cmd) else "Phiên cũ — quét lại để chạy",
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
                    val canRun = act.target == RouterCommandTarget.LOCAL_DPI_RULE || hasMatchingRouter
                    val actValid = isActionValid(act)
                    HyperPrimaryButton(
                        text = if (actValid) AiUserReportParser.toPlainVietnameseActionLabel(act) else "Phiên cũ — quét lại để chạy",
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
                        .padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    if (report.modelUsedStatus.isNotBlank()) {
                        Text(
                            text = "Model AI: ${report.modelUsedStatus}",
                            color = HyperColors.HyperCyan,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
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

    val onlineDevices = remember(devices) { devices.filter { it.isOnline } }
    val strangers = remember(onlineDevices) { onlineDevices.filter { !it.isTrusted } }
    val sortedSimpleDevices = remember(devices) {
        devices.sortedWith(
            compareByDescending<NetworkDevice> { it.isOnline && !it.isTrusted }
                .thenByDescending { it.isOnline }
                .thenBy { it.category.ordinal }
        )
    }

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
                    Text("Bấm nút Quét lại ở trên để xem toàn bộ điện thoại, Smart TV, Wi-Fi Mesh, máy tính và Camera trong nhà.", color = p.textSecondary, fontSize = 12.sp)
                }
            }
        } else {
            items(sortedSimpleDevices, key = { "${it.uniqueKey}_${it.ip}" }) { dev ->
                val isStranger = dev.isOnline && !dev.isTrusted
                val hasIssue = dev.detectedFaults.isNotEmpty() || dev.riskLevel == RiskLevel.HIGH || dev.riskLevel == RiskLevel.CRITICAL
                val friendlyType = when {
                    dev.isGateway -> "Cục phát Wi-Fi / Modem chính"
                    dev.isLocalDevice -> "Điện thoại này của bạn"
                    dev.category == DeviceCategory.SMART_TV_MEDIA -> "Smart TV / Đầu thu / Loa"
                    dev.category == DeviceCategory.MESH_NODE -> "Cục phát Wi-Fi Mesh"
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
                                val friendlyFault = remember(dev.detectedFaults) {
                                    ConsumerTextFormatter.formatDeviceFaultForConsumer(
                                        dev.detectedFaults.firstOrNull().orEmpty()
                                    )
                                }
                                Text(
                                    text = "⚠ $friendlyFault",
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
        var labelDraft by remember(dev.ip) { mutableStateOf(dev.customLabel) }
        var trustedDraft by remember(dev.ip) { mutableStateOf(dev.isTrusted) }
        AlertDialog(
            onDismissRequest = { renamingDevice = null },
            title = { Text("Tùy chỉnh thiết bị") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = labelDraft,
                        onValueChange = { labelDraft = it },
                        label = { Text("Tên gợi nhớ (tùy chọn)") },
                        placeholder = { Text(dev.displayName) },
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
                        val trimmed = labelDraft.trim()
                        if (trimmed != dev.customLabel) {
                            vm.repo.setDeviceLabel(dev.ip, trimmed, dev.category)
                        }
                        if (trustedDraft != dev.isTrusted) {
                            vm.repo.setDeviceTrusted(dev.ip, trustedDraft)
                        }
                        vm.postToast("Đã cập nhật '${trimmed.ifBlank { dev.displayName }}'")
                        renamingDevice = null
                    },
                    enabled = labelDraft.trim() != dev.customLabel || trustedDraft != dev.isTrusted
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
    onInstallApk: (File) -> Unit,
    onToggleVpnRequest: (VpnInspectionMode) -> Unit = {}
) {
    val p = LocalHyperPalette.current
    val aiConfig by vm.repo.aiConfig.collectAsState()
    val aiBusy by vm.aiBusy.collectAsState()
    val aiStatusNote by vm.aiStatusNote.collectAsState()
    val aiAutoObserver by vm.repo.aiAutoObserver.collectAsState()
    val advSettings by vm.repo.aiAdvancedSettings.collectAsState()
    val autoProfileSwitch by vm.repo.autoProfileSwitchEnabled.collectAsState()
    val vpnRunning by vm.repo.vpnRunning.collectAsState()
    val vpnMode by vm.repo.vpnMode.collectAsState()
    val rules by vm.repo.rules.collectAsState()
    val otaUpdate by vm.otaUpdateInfo.collectAsState()
    val otaStatus by vm.otaStatus.collectAsState()
    val otaBusy by vm.otaBusy.collectAsState()
    val otaChecking by vm.otaChecking.collectAsState()
    val otaDownloading by vm.otaDownloading.collectAsState()
    val otaProgress by vm.otaDownloadProgress.collectAsState()

    var apiKeyDraft by remember(aiConfig.apiKey) { mutableStateOf(aiConfig.apiKey) }
    var baseUrlDraft by remember(aiConfig.baseUrl) {
        mutableStateOf(aiConfig.baseUrl.ifBlank { AiProviderConfig.DEFAULT_AI_BASE_URL })
    }
    var showModelPicker by remember { mutableStateOf(false) }
    var confirmClearAiKey by remember { mutableStateOf(false) }
    val uniqueModels = remember(aiConfig.availableModels) { aiConfig.availableModels.distinct() }
    val activeRuleCount = remember(rules) { rules.count { it.enabled } }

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
                    maxLines = 2,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = onSwitchToItPro
                )
            }
        }

        // 1B. Plain-Vietnamese 1-Tap Shield Protection Card (DNS_GUARD)
        item {
            HyperCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            "Lá chắn chặn kết nối xấu",
                            color = p.textPrimary,
                            fontWeight = FontWeight.Bold,
                            fontSize = 15.sp
                        )
                        Text(
                            if (vpnRunning && vpnMode == VpnInspectionMode.FULL_DPI) {
                                "Đang bật Lá chắn Toàn phần (Full DPI) ($activeRuleCount mục chặn đang hoạt động)."
                            } else if (vpnRunning) {
                                "Đang bật Lá chắn DNS siêu nhẹ ($activeRuleCount mục đã lưu)."
                            } else {
                                "Bật để tự động chặn tên miền độc hại và các mục bạn bấm chặn (tiết kiệm pin)."
                            },
                            color = p.textSecondary,
                            fontSize = 11.5.sp,
                            lineHeight = 16.sp
                        )
                    }
                    Spacer(Modifier.width(8.dp))
                    Switch(
                        checked = vpnRunning,
                        onCheckedChange = {
                            onToggleVpnRequest(if (vpnRunning) vpnMode else VpnInspectionMode.DNS_GUARD)
                        }
                    )
                }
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
                        text = "Lưu khóa",
                        icon = Icons.Rounded.Save,
                        compact = true,
                        enabled = !aiBusy && apiKeyDraft.isNotBlank(),
                        modifier = Modifier.weight(1f),
                        onClick = {
                            vm.saveAiProviderSettings(
                                baseUrlDraft.ifBlank { AiProviderConfig.DEFAULT_AI_BASE_URL },
                                apiKeyDraft,
                                aiConfig.selectedModel
                            )
                        }
                    )
                    HyperTonalButton(
                        text = if (aiBusy) "Đang dò..." else "Tự dò Model",
                        icon = Icons.Rounded.AutoAwesome,
                        compact = true,
                        enabled = !aiBusy && apiKeyDraft.isNotBlank(),
                        modifier = Modifier.weight(1f),
                        onClick = {
                            vm.scanAiModelsFromApi(
                                baseUrlDraft.ifBlank { AiProviderConfig.DEFAULT_AI_BASE_URL },
                                apiKeyDraft
                            )
                        }
                    )
                }
                if (uniqueModels.isNotEmpty() || aiConfig.isConfigured) {
                    Spacer(Modifier.height(8.dp))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (uniqueModels.isNotEmpty()) {
                            HyperOutlineButton(
                                text = "Chọn Model",
                                compact = true,
                                modifier = Modifier.weight(1f),
                                onClick = { showModelPicker = true }
                            )
                        }
                        if (aiConfig.isConfigured) {
                            HyperOutlineButton(
                                text = "Xóa khóa AI",
                                icon = Icons.Rounded.DeleteOutline,
                                accentColor = HyperColors.HyperCrimson,
                                compact = true,
                                enabled = !aiBusy,
                                modifier = Modifier.weight(1f),
                                onClick = { confirmClearAiKey = true }
                            )
                        }
                    }
                }
                if (aiConfig.selectedModel.isNotBlank() || aiConfig.isConfigured) {
                    Spacer(Modifier.height(8.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(
                                "Model đang dùng: ${aiConfig.selectedModel.ifBlank { "Chưa chọn" }}",
                                color = HyperColors.HyperBlue,
                                fontWeight = FontWeight.SemiBold,
                                fontSize = 12.sp
                            )
                            Text(
                                "Trạng thái: ${aiConfig.lastTestStatus} • Dự phòng tự động: ${if (advSettings.autoFallbackEnabled) "BẬT" else "TẮT"}",
                                color = p.textSecondary,
                                fontSize = 11.sp
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        HyperTonalButton(
                            text = "Kiểm tra Model",
                            icon = Icons.Rounded.NetworkCheck,
                            compact = true,
                            enabled = !aiBusy,
                            onClick = { vm.runAiModelDiagnosticsAndFallback() }
                        )
                    }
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
                    Column(Modifier.weight(1f)) {
                        Text(
                            "Tự động chuyển Model AI dự phòng khi lỗi",
                            color = p.textPrimary,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.Medium
                        )
                        Text(
                            "Nếu model đang dùng bị quá tải hoặc lỗi, tự dò sang model khác đang chạy tốt.",
                            color = p.textSecondary,
                            fontSize = 11.sp
                        )
                    }
                    Spacer(Modifier.width(8.dp))
                    Switch(
                        checked = advSettings.autoFallbackEnabled,
                        onCheckedChange = { vm.updateAiAdvancedSettings(advSettings.copy(autoFallbackEnabled = it)) }
                    )
                }
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        "Cho phép AI tự xử lý lỗi an toàn",
                        color = p.textPrimary,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Medium,
                        modifier = Modifier.weight(1f)
                    )
                    Spacer(Modifier.width(8.dp))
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
                        text = if (otaChecking) "Đang kiểm..." else "Kiểm tra bản mới",
                        icon = Icons.Rounded.Refresh,
                        compact = true,
                        enabled = !otaBusy,
                        modifier = Modifier.weight(1f),
                        onClick = { vm.checkOtaUpdate(silent = false) }
                    )
                    if (otaUpdate != null) {
                        HyperPrimaryButton(
                            text = when {
                                otaDownloading && otaProgress >= 0f -> "${(otaProgress * 100).toInt()}%"
                                otaDownloading -> "Đang tải..."
                                else -> "Cập nhật ngay"
                            },
                            icon = Icons.Rounded.SystemUpdateAlt,
                            compact = true,
                            enabled = !otaBusy,
                            modifier = Modifier.weight(1f),
                            onClick = { vm.downloadAndInstallOta(onInstallApk) }
                        )
                    }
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

    if (showModelPicker) {
        AlertDialog(
            onDismissRequest = { showModelPicker = false },
            title = { Text("Chọn Model AI") },
            text = {
                LazyColumn(modifier = Modifier.heightIn(max = 320.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    items(uniqueModels, key = { it }) { m ->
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

    if (confirmClearAiKey) {
        AlertDialog(
            onDismissRequest = { confirmClearAiKey = false },
            title = { Text("Xóa khóa Trợ lý AI?") },
            text = {
                Text("Khóa AI (API Key) đang lưu trong bộ nhớ mã hóa sẽ bị xóa. Bạn có thể nhập lại bất cứ lúc nào.")
            },
            confirmButton = {
                HyperPrimaryButton(
                    text = "Xóa khóa AI",
                    accentColor = HyperColors.HyperCrimson,
                    compact = true,
                    onClick = {
                        confirmClearAiKey = false
                        val cleared = vm.repo.updateAiConfig(
                            AiProviderConfig(
                                baseUrl = baseUrlDraft.ifBlank { AiProviderConfig.DEFAULT_AI_BASE_URL }
                            )
                        )
                        if (cleared) {
                            apiKeyDraft = ""
                            vm.postToast("Đã xóa khóa AI khỏi bộ nhớ mã hóa")
                        } else {
                            vm.postToast("Không thể xóa khóa AI: ${vm.repo.vault.lastVaultError ?: "lỗi Keystore"}")
                        }
                    }
                )
            },
            dismissButton = {
                TextButton(onClick = { confirmClearAiKey = false }) { Text("Hủy") }
            }
        )
    }
}
