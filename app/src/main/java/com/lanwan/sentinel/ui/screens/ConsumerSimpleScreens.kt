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
import androidx.compose.material.icons.automirrored.rounded.Undo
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
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.lanwan.sentinel.BuildConfig
import com.lanwan.sentinel.engine.ai.AiCommandOsEngine
import com.lanwan.sentinel.engine.ai.AiUserReportParser
import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.MainViewModel
import com.lanwan.sentinel.ui.components.*
import com.lanwan.sentinel.ui.theme.HyperColors
import com.lanwan.sentinel.ui.theme.HyperType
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

    enum class ShieldActionKind {
        NONE,
        START_VPN,
        UPGRADE_MODE
    }

    fun resolveShieldActivationAction(
        vpnRunning: Boolean,
        currentMode: VpnInspectionMode,
        requiredMode: VpnInspectionMode
    ): ShieldActionKind = when {
        !vpnRunning -> ShieldActionKind.START_VPN
        currentMode != requiredMode -> ShieldActionKind.UPGRADE_MODE
        else -> ShieldActionKind.NONE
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

enum class ConsumerHeroTone {
    DISCONNECTED_SLATE,
    CRITICAL_RED,
    CAUTION_AMBER,
    SAFE_EMERALD,
    HEALTHY_BLUE
}

data class ConsumerHeroUiState(
    val tone: ConsumerHeroTone,
    val title: String,
    val subtitle: String,
    val score: Int
)

/**
 * Unified Consumer Hero card color/title/status state machine.
 * Guarantees score < 80 never maps to calm HEALTHY_BLUE and Amber/Red states never display "An toàn".
 */
object ConsumerHeroStateMapper {
    fun resolve(
        localNet: LocalNetworkSnapshot,
        healthScore: Int,
        strangerCount: Int,
        finalReport: AiFinalUserReport?,
        unackedHighAlerts: Int = 0
    ): ConsumerHeroUiState {
        val safeScore = healthScore.coerceIn(0, 100)
        if (!localNet.isConnected) {
            return ConsumerHeroUiState(
                tone = ConsumerHeroTone.DISCONNECTED_SLATE,
                title = "Chưa kết nối mạng",
                subtitle = "Hãy bật Wi-Fi hoặc 4G/5G để AI kiểm tra bảo mật mạng giúp bạn.",
                score = safeScore
            )
        }
        val reportStatus = finalReport?.status
        val isCritical = reportStatus == SimpleHealthStatus.NGUY_HIEM ||
            safeScore < 55 ||
            (strangerCount > 0 && safeScore < 70) ||
            unackedHighAlerts >= 2
        if (isCritical) {
            val title = when {
                strangerCount > 0 -> "Cảnh báo: Có $strangerCount thiết bị lạ"
                reportStatus == SimpleHealthStatus.NGUY_HIEM -> SimpleHealthStatus.NGUY_HIEM.labelVi
                else -> "Cần kiểm tra & xử lý ngay"
            }
            val sub = finalReport?.headline?.ifBlank { null }
                ?: "Phát hiện rủi ro cần xử lý — bấm nút bên dưới để AI kiểm tra & khóa an toàn."
            return ConsumerHeroUiState(
                tone = ConsumerHeroTone.CRITICAL_RED,
                title = title,
                subtitle = sub,
                score = safeScore
            )
        }
        val isCaution = strangerCount > 0 ||
            reportStatus == SimpleHealthStatus.CAN_CHU_Y ||
            safeScore < 80 ||
            unackedHighAlerts > 0
        if (isCaution) {
            val title = when {
                strangerCount > 0 -> "Phát hiện $strangerCount thiết bị lạ"
                reportStatus == SimpleHealthStatus.CAN_CHU_Y -> SimpleHealthStatus.CAN_CHU_Y.labelVi
                else -> "Mạng cần chú ý"
            }
            val sub = when {
                strangerCount > 0 -> "Bấm nút bên dưới để AI kiểm tra máy lạ và xử lý giúp bạn."
                finalReport?.headline?.isNotBlank() == true -> finalReport.headline
                else -> "Có một vài điểm chưa tối ưu — bấm kiểm tra để AI xử lý gọn gàng."
            }
            return ConsumerHeroUiState(
                tone = ConsumerHeroTone.CAUTION_AMBER,
                title = title,
                subtitle = sub,
                score = safeScore
            )
        }
        if (reportStatus == SimpleHealthStatus.AN_TOAN) {
            return ConsumerHeroUiState(
                tone = ConsumerHeroTone.SAFE_EMERALD,
                title = SimpleHealthStatus.AN_TOAN.labelVi,
                subtitle = finalReport.headline.ifBlank { "Mạng nhà bạn đang hoạt động an toàn và ổn định." },
                score = safeScore
            )
        }
        val isCellular = localNet.transportType.equals("CELLULAR", ignoreCase = true)
        return ConsumerHeroUiState(
            tone = ConsumerHeroTone.HEALTHY_BLUE,
            title = if (isCellular) "Đang dùng 4G / 5G" else "Mạng nhà bạn ổn định",
            subtitle = "Chỉ cần bấm 1 nút, AI sẽ tự kiểm tra Wi-Fi, TV, Camera và sửa lỗi gọn gàng.",
            score = safeScore
        )
    }
}

data class ConsumerNavigationTarget(
    val tab: ConsumerNavTab,
    val openModemBrowser: Boolean = false,
    val openAiAssistant: Boolean = false
)

object ConsumerDeepLinkRouter {
    fun resolve(rawTabName: String?): ConsumerNavigationTarget {
        val norm = rawTabName.orEmpty().trim().uppercase(Locale.US)
        return when (norm) {
            "PROTECTION", "SHIELD", "ALERTS", "IDS", "PACKETS", "FIREWALL", "DPI" ->
                ConsumerNavigationTarget(tab = ConsumerNavTab.PROTECTION)
            "DEVICES" ->
                ConsumerNavigationTarget(tab = ConsumerNavTab.DEVICES)
            "SETTINGS", "WAN_TOOLS", "WAN", "SPEED", "TOOLBOX", "TOOLS", "AI_HUB", "AI_SETTINGS" ->
                ConsumerNavigationTarget(tab = ConsumerNavTab.SETTINGS)
            "MODEM_BROWSER", "BROWSER" ->
                ConsumerNavigationTarget(tab = ConsumerNavTab.HOME, openModemBrowser = true)
            "AI_SOC", "AI_SIMPLE", "AI_CONSOLE", "CONSOLE", "AI" ->
                ConsumerNavigationTarget(tab = ConsumerNavTab.HOME, openAiAssistant = true)
            "HOME", "DASHBOARD", "NOC", "" ->
                ConsumerNavigationTarget(tab = ConsumerNavTab.HOME)
            else ->
                ConsumerNavigationTarget(tab = ConsumerNavTab.HOME)
        }
    }
}

private fun consumerTabIcon(tab: ConsumerNavTab): ImageVector = when (tab) {
    ConsumerNavTab.HOME -> Icons.Rounded.Home
    ConsumerNavTab.PROTECTION -> Icons.Rounded.Shield
    ConsumerNavTab.DEVICES -> Icons.Rounded.Devices
    ConsumerNavTab.SETTINGS -> Icons.Rounded.Tune
}

/**
 * Draw-phase isolated Hero Score Arc Gauge — reads animated value strictly inside Canvas onDraw.
 */
@Composable
private fun ConsumerScoreArcGauge(
    score: Int,
    sizeDp: Dp = 96.dp
) {
    val sweepState = animateFloatAsState(
        targetValue = 270f * (score.coerceIn(0, 100) / 100f),
        animationSpec = tween(700),
        label = "consumerScoreArc"
    )
    Box(modifier = Modifier.size(sizeDp), contentAlignment = Alignment.Center) {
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
                sweepAngle = sweepState.value,
                useCenter = false,
                style = Stroke(width = 16f, cap = StrokeCap.Round)
            )
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(
                text = "$score",
                style = HyperType.displayScore,
                color = Color.White,
                fontSize = 30.sp
            )
            Text(
                text = "ĐIỂM",
                style = HyperType.labelBadge,
                color = Color.White.copy(alpha = 0.85f),
                fontSize = 10.sp
            )
        }
    }
}

/**
 * Ultra-clean top header for everyday users.
 * Network Profile switcher is ALWAYS clickable (even with 1 profile) and opens full NetworkProfileManagerDialog.
 */
@Composable
fun ConsumerTopHeader(
    vm: MainViewModel,
    darkTheme: Boolean,
    onToggleTheme: () -> Unit,
    onSwitchToItPro: () -> Unit
) {
    val p = LocalHyperPalette.current
    val localNet by vm.repo.localNetwork.collectAsStateWithLifecycle()
    val profiles by vm.repo.networkProfiles.collectAsStateWithLifecycle()
    val activeProfileId by vm.repo.activeProfileId.collectAsStateWithLifecycle()
    val wan by vm.repo.wanTelemetry.collectAsStateWithLifecycle()
    val forensics by vm.repo.lastForensicsReport.collectAsStateWithLifecycle()

    var showProfileManager by remember { mutableStateOf(false) }
    var showCreateProfile by remember { mutableStateOf(false) }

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
                .defaultMinSize(minHeight = 48.dp)
                .clip(RoundedCornerShape(12.dp))
                .clickable { showProfileManager = true }
                .padding(vertical = 4.dp, horizontal = 4.dp),
            verticalArrangement = Arrangement.Center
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
                Icon(Icons.Rounded.KeyboardArrowDown, contentDescription = "Quản lý mạng & Profile", tint = p.textMuted, modifier = Modifier.size(16.dp))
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
                    .defaultMinSize(minWidth = 48.dp, minHeight = 48.dp)
                    .clip(RoundedCornerShape(50))
                    .clickable(onClick = onSwitchToItPro)
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    val indigoInk = p.accessibleInk(HyperColors.HyperIndigo)
                    Icon(Icons.Rounded.Terminal, contentDescription = null, tint = indigoInk, modifier = Modifier.size(15.dp))
                    Text("Kỹ sư IT", color = indigoInk, fontSize = 11.5.sp, fontWeight = FontWeight.Bold)
                }
            }
            IconButton(
                onClick = onToggleTheme,
                modifier = Modifier
                    .size(48.dp)
                    .clip(CircleShape)
                    .background(p.surface)
                    .border(1.dp, p.border, CircleShape)
            ) {
                Icon(
                    imageVector = if (darkTheme) Icons.Rounded.LightMode else Icons.Rounded.DarkMode,
                    contentDescription = "Đổi giao diện",
                    tint = p.textPrimary,
                    modifier = Modifier.size(19.dp)
                )
            }
        }
    }

    if (showProfileManager) {
        NetworkProfileManagerDialog(
            vm = vm,
            onDismiss = { showProfileManager = false },
            onRequestCreateNew = {
                showProfileManager = false
                showCreateProfile = true
            }
        )
    }

    if (showCreateProfile) {
        CreateNetworkProfileDialog(
            suggestedName = com.lanwan.sentinel.engine.lan.NetworkContextManager.suggestProfileName(localNet, wan, forensics?.gatewaySig),
            liveSummary = com.lanwan.sentinel.engine.lan.NetworkContextManager.describeNetworkLabel(localNet),
            isConnected = localNet.isConnected,
            onDismiss = { showCreateProfile = false },
            onCreate = { name, bindCurrent ->
                vm.createFreshNetworkProfile(name, bindCurrent)
                showCreateProfile = false
            }
        )
    }
}

@Composable
fun ConsumerBottomBar(
    selectedTab: ConsumerNavTab,
    unknownDevicesCount: Int,
    unackedAlertsCount: Int = 0,
    onSelect: (ConsumerNavTab) -> Unit
) {
    val p = LocalHyperPalette.current
    val bottomFade = remember(p.background) {
        Brush.verticalGradient(
            colors = listOf(
                Color.Transparent,
                p.background.copy(alpha = 0.88f),
                p.background.copy(alpha = 0.98f)
            )
        )
    }
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .background(bottomFade)
            .navigationBarsPadding()
            .padding(horizontal = 16.dp, vertical = 10.dp),
        contentAlignment = Alignment.Center
    ) {
        Surface(
            shape = RoundedCornerShape(30.dp),
            color = p.navCapsule,
            border = BorderStroke(1.dp, p.border),
            shadowElevation = if (p.isDark) 8.dp else 12.dp
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 6.dp, vertical = 6.dp),
                horizontalArrangement = Arrangement.SpaceEvenly,
                verticalAlignment = Alignment.CenterVertically
            ) {
                ConsumerNavTab.entries.forEach { tab ->
                    val selected = tab == selectedTab
                    val showRedDot = when (tab) {
                        ConsumerNavTab.DEVICES -> unknownDevicesCount > 0
                        ConsumerNavTab.PROTECTION -> unackedAlertsCount > 0
                        else -> false
                    }
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .defaultMinSize(minWidth = 48.dp, minHeight = 48.dp)
                            .clip(RoundedCornerShape(22.dp))
                            .background(if (selected) p.blueContainer else Color.Transparent)
                            .clickable { onSelect(tab) }
                            .padding(vertical = 7.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            Box {
                                Icon(
                                    imageVector = consumerTabIcon(tab),
                                    contentDescription = tab.labelVi,
                                    tint = if (selected) p.blueInk else p.textMuted,
                                    modifier = Modifier.size(22.dp)
                                )
                                if (showRedDot) {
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
                                text = tab.labelVi,
                                color = if (selected) p.blueInk else p.textMuted,
                                fontSize = 10.5.sp,
                                fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                                maxLines = 1,
                                softWrap = false,
                                overflow = TextOverflow.Ellipsis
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
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ConsumerHomeScreen(
    vm: MainViewModel,
    onRequestBiometricGate: (reason: String, onAuthenticated: () -> Unit) -> Unit,
    onInstallApk: (File) -> Unit,
    onOpenDevicesTab: () -> Unit,
    onOpenProtectionTab: () -> Unit = {},
    onOpenSettingsTab: () -> Unit,
    onOpenModemBrowser: () -> Unit,
    onToggleVpnRequest: (VpnInspectionMode) -> Unit = {},
    openAiSheetSignal: Int = 0
) {
    val p = LocalHyperPalette.current
    val localNet by vm.repo.localNetwork.collectAsStateWithLifecycle()
    val wan by vm.repo.wanTelemetry.collectAsStateWithLifecycle()
    val devices by vm.repo.devices.collectAsStateWithLifecycle()
    val alerts by vm.repo.alerts.collectAsStateWithLifecycle()
    val rules by vm.repo.rules.collectAsStateWithLifecycle()
    val vpnRunning by vm.repo.vpnRunning.collectAsStateWithLifecycle()
    val vpnMode by vm.repo.vpnMode.collectAsStateWithLifecycle()
    val lastActiveVpnMode by vm.repo.lastActiveVpnMode.collectAsStateWithLifecycle()
    val wifiScan by vm.repo.wifiScan.collectAsStateWithLifecycle()
    val meshReport by vm.repo.lastMeshReport.collectAsStateWithLifecycle()
    val correlation by vm.repo.correlationReport.collectAsStateWithLifecycle()
    val forensics by vm.repo.lastForensicsReport.collectAsStateWithLifecycle()
    val finalReport by vm.repo.lastFinalUserReport.collectAsStateWithLifecycle()
    val aiConfig by vm.repo.aiConfig.collectAsStateWithLifecycle()
    val aiHubConfig by vm.aiHubConfig.collectAsStateWithLifecycle()
    val aiReady = aiHubConfig.isConfigured || aiConfig.isConfigured
    val networkSwitchNotice by vm.repo.lastNetworkSwitch.collectAsStateWithLifecycle()
    val bioLock by vm.repo.biometricLockEnabled.collectAsStateWithLifecycle()
    val pendingHighRiskCommands by vm.repo.pendingHighRiskCommands.collectAsStateWithLifecycle()
    val appCommandBusy by vm.appCommandBusy.collectAsStateWithLifecycle()
    val aiBusy by vm.aiBusy.collectAsStateWithLifecycle()
    val streamingAiText by vm.streamingAiText.collectAsStateWithLifecycle()
    val fullSweepBusy by vm.fullSweepBusy.collectAsStateWithLifecycle()
    val autopilotProgress by vm.autopilotProgress.collectAsStateWithLifecycle()
    val routerActionBusy by vm.routerActionBusy.collectAsStateWithLifecycle()
    val speedTestBusy by vm.speedTestBusy.collectAsStateWithLifecycle()
    val meshBusy by vm.meshBusy.collectAsStateWithLifecycle()
    val otaUpdate by vm.otaUpdateInfo.collectAsStateWithLifecycle()
    val otaBusy by vm.otaBusy.collectAsStateWithLifecycle()
    val otaDownloading by vm.otaDownloading.collectAsStateWithLifecycle()
    val otaProgress by vm.otaDownloadProgress.collectAsStateWithLifecycle()
    val routers by vm.repo.routers.collectAsStateWithLifecycle()
    val activeProfileId by vm.repo.activeProfileId.collectAsStateWithLifecycle()

    var userQuestion by remember(activeProfileId) { mutableStateOf("") }
    var showTechDetails by remember(activeProfileId) { mutableStateOf(false) }
    var showWifiSheet by remember(activeProfileId) { mutableStateOf(false) }
    var showSpeedSheet by remember(activeProfileId) { mutableStateOf(false) }
    var showConsumerAiSheet by remember(activeProfileId) { mutableStateOf(false) }
    var pendingHighRiskRouterAction by remember(activeProfileId) { mutableStateOf<AiRouterAction?>(null) }
    var pendingShieldEnablePrompt by remember(activeProfileId) {
        mutableStateOf<Pair<String, ConsumerTextFormatter.FirewallRuleFeedback>?>(null)
    }

    LaunchedEffect(openAiSheetSignal) {
        if (openAiSheetSignal > 0) {
            showConsumerAiSheet = true
        }
    }

    val (onlineCount, strangerCount) = remember(devices) {
        devices.count { it.isOnline } to devices.count { it.isOnline && !it.isTrusted }
    }
    val unackedHighAlerts = remember(alerts) {
        alerts.count { !it.acknowledged && (it.severity == AlertSeverity.HIGH || it.severity == AlertSeverity.CRITICAL) }
    }
    val activeRuleCount = remember(rules) { rules.count { it.enabled } }
    val healthScore = remember(devices, wifiScan, alerts, vpnRunning, correlation, finalReport) {
        finalReport?.overallScore ?: minOf(vm.repo.computeSecurityScore(), correlation.healthScore).coerceIn(0, 100)
    }
    val heroState = remember(localNet, healthScore, strangerCount, finalReport, unackedHighAlerts) {
        ConsumerHeroStateMapper.resolve(
            localNet = localNet,
            healthScore = healthScore,
            strangerCount = strangerCount,
            finalReport = finalReport,
            unackedHighAlerts = unackedHighAlerts
        )
    }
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
        !localNet.isConnected -> "Chưa kết nối"
        forensics?.bottleneckOrigin == BottleneckOrigin.WAN_OFFLINE -> "Mất mạng"
        forensics?.bottleneckOrigin == BottleneckOrigin.HEALTHY -> "Ổn định"
        else -> "Đo tốc độ"
    }
    val speedShortColor = when {
        !localNet.isConnected -> p.textMuted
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

        // BLOCK 1: UNIFIED CONSUMER HERO STATE CARD + 1-TAP DEEP CHECK
        item {
            val heroBrush = when (heroState.tone) {
                ConsumerHeroTone.DISCONNECTED_SLATE -> Brush.linearGradient(listOf(Color(0xFF475569), Color(0xFF334155)))
                ConsumerHeroTone.CRITICAL_RED -> Brush.linearGradient(listOf(Color(0xFFDC2626), Color(0xFF991B1B)))
                ConsumerHeroTone.CAUTION_AMBER -> Brush.linearGradient(listOf(Color(0xFFD97706), Color(0xFFB45309)))
                ConsumerHeroTone.SAFE_EMERALD -> Brush.linearGradient(listOf(Color(0xFF059669), Color(0xFF047857)))
                ConsumerHeroTone.HEALTHY_BLUE -> Brush.linearGradient(listOf(Color(0xFF0A66FF), Color(0xFF2563EB)))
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
                    ConsumerScoreArcGauge(score = heroState.score, sizeDp = 96.dp)

                    Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(
                            text = heroState.title,
                            color = Color.White,
                            fontWeight = FontWeight.ExtraBold,
                            fontSize = 19.sp,
                            maxLines = 2
                        )
                        Text(
                            text = heroState.subtitle,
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
                        HyperAnimatedScanIcon(
                            scanning = fullSweepBusy,
                            icon = if (fullSweepBusy) Icons.Rounded.Sync else Icons.Rounded.AutoAwesome,
                            tint = Color(0xFF0A3D91),
                            size = 21.dp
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

        // BLOCK 2: COMPACT 3-COLUMN STATUS ROW (Wi-Fi Sheet / Devices Tab / Speed Sheet)
        item {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                CompactEverydayPill(
                    title = "Wi-Fi",
                    value = if (meshBusy) "Đang đo..." else wifiShortLabel,
                    icon = if (localNet.transportType.equals("CELLULAR", true)) Icons.Rounded.CellTower else Icons.Rounded.Wifi,
                    color = wifiShortColor,
                    modifier = Modifier.weight(1f),
                    onClick = { showWifiSheet = true }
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
                    onClick = { showSpeedSheet = true }
                )
            }
        }

        // BLOCK 2B: 1-TAP SHIELD TOGGLE (Remembers lastActiveVpnMode FULL_DPI vs DNS_GUARD!)
        item {
            HyperCard(padding = 14.dp, cornerRadius = 22.dp, onClick = onOpenProtectionTab) {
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
                                    "Đang bật Lá chắn Toàn phần (Full DPI) & áp dụng $activeRuleCount mục chặn. Chạm để xem tab Bảo vệ."
                                } else if (vpnRunning) {
                                    "Đang bật Lá chắn DNS (siêu nhẹ) & $activeRuleCount mục đã lưu. Chạm để xem tab Bảo vệ."
                                } else if (activeRuleCount > 0) {
                                    "Bạn có $activeRuleCount mục chặn đã lưu — bật công tắc để kích hoạt (${lastActiveVpnMode.labelVi})."
                                } else {
                                    "Chặn trang web độc hại và các mục bạn bấm chặn (${lastActiveVpnMode.labelVi})."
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
                            onToggleVpnRequest(if (vpnRunning) vpnMode else lastActiveVpnMode)
                        }
                    )
                }
            }
        }

        // Live SSE Streaming Preview Bubble when AI is responding
        if (streamingAiText.isNotBlank() && (aiBusy || fullSweepBusy)) {
            item {
                HyperCard(padding = 14.dp, cornerRadius = 22.dp) {
                    val indigoInk = p.accessibleInk(HyperColors.HyperIndigo)
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        HyperAnimatedScanIcon(scanning = true, icon = Icons.Rounded.AutoAwesome, tint = indigoInk, size = 16.dp)
                        Text("AI đang phân tích trực tiếp...", color = indigoInk, fontWeight = FontWeight.Bold, fontSize = 12.5.sp)
                    }
                    Spacer(Modifier.height(6.dp))
                    HyperRichMarkdownView(markdown = streamingAiText)
                }
            }
        }

        // HIGH-RISK APPROVAL GATE CARD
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
                                onRequestBiometricGate("Xác thực để AI sửa giúp: ${AiUserReportParser.toPlainVietnameseActionLabel(act)}", run)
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
                            if (!aiReady) onOpenSettingsTab()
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
                if (!aiReady) {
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
                        when (ConsumerTextFormatter.resolveShieldActivationAction(vpnRunning, vpnMode, targetMode)) {
                            ConsumerTextFormatter.ShieldActionKind.UPGRADE_MODE -> vm.setVpnModeAndNotify(targetMode)
                            ConsumerTextFormatter.ShieldActionKind.START_VPN -> onToggleVpnRequest(targetMode)
                            ConsumerTextFormatter.ShieldActionKind.NONE -> Unit
                        }
                    }
                )
            },
            dismissButton = {
                TextButton(onClick = { pendingShieldEnablePrompt = null }) { Text("Để sau") }
            }
        )
    }

    if (showWifiSheet) {
        val isCell = localNet.transportType.equals("CELLULAR", ignoreCase = true)
        ModalBottomSheet(onDismissRequest = { showWifiSheet = false }) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 28.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = if (isCell) "Kết nối Di động 4G / 5G" else "Chi tiết Sóng Wi-Fi",
                        color = p.textPrimary,
                        fontWeight = FontWeight.ExtraBold,
                        fontSize = 18.sp
                    )
                    HyperBadge(
                        text = if (!localNet.isConnected) "Chưa bật" else if (isCell) "4G / 5G" else wifiShortLabel,
                        color = wifiShortColor
                    )
                }
                if (!localNet.isConnected) {
                    Text(
                        "Thiết bị hiện chưa kết nối mạng Wi-Fi hay 4G/5G.",
                        color = p.textSecondary,
                        fontSize = 13.sp
                    )
                } else if (isCell) {
                    Text(
                        "Điện thoại đang dùng dữ liệu di động 4G/5G (không kết nối Wi-Fi nội bộ).",
                        color = p.textSecondary,
                        fontSize = 13.sp
                    )
                    ConsumerDetailKeyValueRow("Kiểu mạng", localNet.transportType)
                    if (wan.isp.isNotBlank() && wan.isp != "—") {
                        ConsumerDetailKeyValueRow("Nhà mạng", wan.isp)
                    }
                } else {
                    ConsumerDetailKeyValueRow("Tên Wi-Fi", localNet.wifiSsid.ifBlank { "Đang ẩn (bật GPS để hiện SSID)" })
                    ConsumerDetailKeyValueRow("Cường độ sóng", if (localNet.rssiDbm != 0) "${localNet.rssiDbm} dBm" else "—")
                    ConsumerDetailKeyValueRow("Tốc độ liên kết", if (localNet.linkSpeedMbps > 0) "${localNet.linkSpeedMbps} Mbps" else "—")
                    ConsumerDetailKeyValueRow("Tần số", if (localNet.frequencyMhz > 0) "${localNet.frequencyMhz} MHz" else "—")
                    meshReport?.let { mr ->
                        if (mr.analyzedAtMs > 0L) {
                            ConsumerDetailKeyValueRow(
                                "Hệ thống Mesh",
                                if (mr.isMeshDetected) "${mr.nodeCount} cục Mesh (Điểm ${mr.meshHealthScore}/100)" else "1 cục phát đơn"
                            )
                        }
                    }
                    HyperPrimaryButton(
                        text = if (meshBusy) "Đang kiểm tra sóng Wi-Fi..." else "Đo lại Sóng & Wi-Fi Mesh",
                        icon = Icons.Rounded.WifiFind,
                        enabled = !meshBusy,
                        modifier = Modifier.fillMaxWidth(),
                        onClick = { vm.runStandaloneMeshAudit() }
                    )
                }
            }
        }
    }

    if (showSpeedSheet) {
        ModalBottomSheet(onDismissRequest = { showSpeedSheet = false }) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 28.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Tốc độ Mạng Thực tế", color = p.textPrimary, fontWeight = FontWeight.ExtraBold, fontSize = 18.sp)
                    HyperBadge(
                        text = if (localNet.transportType.equals("CELLULAR", true)) "Qua 4G / 5G" else if (localNet.isConnected) "Qua Wi-Fi" else "Chưa nối",
                        color = speedShortColor
                    )
                }
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    HyperCard(modifier = Modifier.weight(1f), padding = 12.dp, cornerRadius = 18.dp) {
                        Text("Tải xuống", color = p.textSecondary, fontSize = 11.5.sp)
                        Text(
                            text = if (wan.downloadMbps > 0.0) String.format(Locale.US, "%.1f Mbps", wan.downloadMbps) else "Chưa đo",
                            style = HyperType.metricCompact,
                            color = p.emeraldInk,
                            fontSize = 18.sp
                        )
                    }
                    HyperCard(modifier = Modifier.weight(1f), padding = 12.dp, cornerRadius = 18.dp) {
                        Text("Tải lên", color = p.textSecondary, fontSize = 11.5.sp)
                        Text(
                            text = if (wan.uploadMbps > 0.0) String.format(Locale.US, "%.1f Mbps", wan.uploadMbps) else "Chưa đo",
                            style = HyperType.metricCompact,
                            color = p.blueInk,
                            fontSize = 18.sp
                        )
                    }
                }
                Text(wan.speedTestStatus, color = p.textSecondary, fontSize = 12.5.sp)
                forensics?.let { f ->
                    if (f.capturedAtMs > 0L) {
                        ConsumerDetailKeyValueRow("Độ ổn định", f.bottleneckOrigin.labelVi)
                        if (f.bufferbloatGrade.isNotBlank()) {
                            ConsumerDetailKeyValueRow("Độ trễ khi tải nặng", "Hạng ${f.bufferbloatGrade}")
                        }
                    }
                }
                HyperPrimaryButton(
                    text = if (speedTestBusy) "Đang đo tốc độ..." else "Đo tốc độ mạng ngay",
                    icon = Icons.Rounded.Speed,
                    enabled = localNet.isConnected && !speedTestBusy,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = { vm.runWanSpeedTest() }
                )
                if (!localNet.isConnected) {
                    Text(
                        "Hãy bật Wi-Fi hoặc 4G/5G để đo tốc độ kết nối.",
                        color = p.amberInk,
                        fontSize = 12.sp
                    )
                }
            }
        }
    }

    if (showConsumerAiSheet) {
        ModalBottomSheet(onDismissRequest = { showConsumerAiSheet = false }) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 28.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text("Hỏi nhanh Trợ lý AI", color = p.textPrimary, fontWeight = FontWeight.ExtraBold, fontSize = 18.sp)
                Text("Nhập câu hỏi bất kỳ hoặc chọn nhanh bên dưới — AI tự kiểm tra & giải thích dễ hiểu.", color = p.textSecondary, fontSize = 12.5.sp)
                OutlinedTextField(
                    value = userQuestion,
                    onValueChange = { userQuestion = it },
                    modifier = Modifier.fillMaxWidth(),
                    placeholder = { Text("VD: Tại sao Wi-Fi phòng ngủ hay rớt?") },
                    singleLine = true,
                    shape = RoundedCornerShape(16.dp)
                )
                HyperPrimaryButton(
                    text = if (fullSweepBusy) "AI đang kiểm tra..." else "Gửi AI kiểm tra giúp tôi",
                    icon = Icons.AutoMirrored.Rounded.Send,
                    enabled = !fullSweepBusy && userQuestion.isNotBlank(),
                    modifier = Modifier.fillMaxWidth(),
                    onClick = {
                        val q = userQuestion
                        userQuestion = ""
                        showConsumerAiSheet = false
                        vm.runAiAutopilotRequest(q)
                    }
                )
            }
        }
    }
}

@Composable
private fun ConsumerDetailKeyValueRow(label: String, value: String) {
    val p = LocalHyperPalette.current
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(label, color = p.textMuted, fontSize = 12.5.sp)
        Spacer(Modifier.width(12.dp))
        Text(value, color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 12.5.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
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
 * TAB 2 (Consumer 4-Tab Architecture — "Bảo vệ"):
 * Plain-Vietnamese hub for Shield Packs, Top Domains blocking, Automation Playbooks + Undo, and Security Alerts.
 */
@Composable
fun ConsumerProtectionScreen(
    vm: MainViewModel,
    onToggleVpnRequest: (VpnInspectionMode) -> Unit,
    onAskAiExplainAlert: (SecurityAlert) -> Unit
) {
    val p = LocalHyperPalette.current
    val vpnRunning by vm.repo.vpnRunning.collectAsStateWithLifecycle()
    val vpnMode by vm.repo.vpnMode.collectAsStateWithLifecycle()
    val lastActiveVpnMode by vm.repo.lastActiveVpnMode.collectAsStateWithLifecycle()
    val activeShieldPacks by vm.activeShieldPacks.collectAsStateWithLifecycle()
    val domainStats by vm.domainStats.collectAsStateWithLifecycle()
    val playbooks by vm.playbooks.collectAsStateWithLifecycle()
    val playbookRuns by vm.playbookRuns.collectAsStateWithLifecycle()
    val alerts by vm.repo.alerts.collectAsStateWithLifecycle()
    val fleetIocs by vm.fleetIocs.collectAsStateWithLifecycle()
    val totalBlocked by vm.repo.totalPacketsBlocked.collectAsStateWithLifecycle()
    val totalInspected by vm.repo.totalPacketsInspected.collectAsStateWithLifecycle()

    var pendingShieldPrompt by remember { mutableStateOf<Pair<String, ConsumerTextFormatter.FirewallRuleFeedback>?>(null) }
    val unackedCount = remember(alerts) { alerts.count { !it.acknowledged } }
    val sortedDomains = remember(domainStats) { domainStats.sortedByDescending { it.queryCount }.take(10) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 6.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // 1. Shield Overview & Mode Switcher
        item {
            HyperCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("Lá chắn Bảo vệ Chủ động", color = p.textPrimary, fontWeight = FontWeight.ExtraBold, fontSize = 16.sp)
                        Text(
                            text = if (vpnRunning) "Đang bật (${vpnMode.labelVi})" else "Đang tắt — chạm công tắc để bật",
                            color = if (vpnRunning) p.emeraldInk else p.amberInk,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                    Switch(
                        checked = vpnRunning,
                        onCheckedChange = { onToggleVpnRequest(if (vpnRunning) vpnMode else lastActiveVpnMode) }
                    )
                }
                Spacer(Modifier.height(10.dp))
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = vpnMode == VpnInspectionMode.DNS_GUARD,
                        onClick = { vm.setVpnModeAndNotify(VpnInspectionMode.DNS_GUARD) },
                        label = { Text("Lá chắn DNS (Nhẹ)", fontSize = 12.sp) },
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp)
                    )
                    FilterChip(
                        selected = vpnMode == VpnInspectionMode.FULL_DPI,
                        onClick = { vm.setVpnModeAndNotify(VpnInspectionMode.FULL_DPI) },
                        label = { Text("Toàn phần (Full DPI)", fontSize = 12.sp) },
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp)
                    )
                }
                Spacer(Modifier.height(8.dp))
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    HyperBadge("Đã kiểm tra: $totalInspected", p.blueInk)
                    HyperBadge("Đã chặn: $totalBlocked", if (totalBlocked > 0) p.crimsonInk else p.emeraldInk)
                }
            }
        }

        // 2. 1-Tap Shield Packs
        item {
            HyperSectionTitle(title = "Gói Bảo vệ 1 Chạm (${activeShieldPacks.size}/${ShieldPackId.entries.size})")
        }
        items(ShieldPackId.entries, key = { it.name }) { pack ->
            val enabled = pack in activeShieldPacks
            HyperCard(padding = 13.dp, cornerRadius = 20.dp) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(pack.labelVi, color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                        Text(pack.subtitleVi, color = p.textSecondary, fontSize = 11.5.sp, lineHeight = 16.sp)
                    }
                    Spacer(Modifier.width(8.dp))
                    Switch(
                        checked = enabled,
                        onCheckedChange = { next -> vm.toggleShieldPack(pack, next) }
                    )
                }
            }
        }

        // 3. Automation Playbooks + 1-Tap Undo
        if (playbooks.isNotEmpty() || playbookRuns.isNotEmpty()) {
            item {
                HyperSectionTitle(title = "Tự động Bảo vệ (Playbooks)")
            }
            items(playbooks, key = { it.id }) { pb ->
                HyperCard(padding = 13.dp, cornerRadius = 20.dp) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(pb.name, color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
                            Text(pb.description, color = p.textSecondary, fontSize = 11.5.sp)
                        }
                        Spacer(Modifier.width(8.dp))
                        Switch(
                            checked = pb.enabled,
                            onCheckedChange = { next -> vm.togglePlaybook(pb.id, next) }
                        )
                    }
                }
            }
            items(playbookRuns.take(4), key = { it.id }) { run ->
                HyperCard(padding = 12.dp, cornerRadius = 18.dp) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(run.triggerSummary, color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 12.5.sp)
                            Text("${run.actionTaken} • ${formatTimestamp(run.timestampMs)}", color = p.textSecondary, fontSize = 11.sp)
                        }
                        if (!run.undone) {
                            HyperTonalButton(
                                text = "Hoàn tác",
                                icon = Icons.AutoMirrored.Rounded.Undo,
                                accentColor = HyperColors.HyperAmber,
                                compact = true,
                                onClick = { vm.undoPlaybookRun(run.id) }
                            )
                        } else {
                            HyperBadge("Đã hoàn tác", p.textMuted)
                        }
                    }
                }
            }
        }

        // 4. Top Domains Analytics + Quick Block
        item {
            HyperSectionTitle(title = "Tên miền truy cập gần đây (${sortedDomains.size})")
        }
        if (sortedDomains.isEmpty()) {
            item {
                HyperCard(padding = 14.dp) {
                    Text(
                        "Bật Lá chắn ở trên để xem các tên miền thiết bị đang truy cập và chặn nhanh mục đáng ngờ.",
                        color = p.textSecondary,
                        fontSize = 12.5.sp
                    )
                }
            }
        } else {
            items(sortedDomains, key = { it.domain }) { stat ->
                HyperCard(padding = 12.dp, cornerRadius = 18.dp) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(stat.domain, style = HyperType.codeMono, color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 12.5.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Text(
                                text = "${stat.queryCount} lượt • Chặn: ${stat.blockedCount}" +
                                    if (stat.categoryPackId.isNotBlank()) " • ${stat.categoryPackId}" else "",
                                color = if (stat.blockedCount > 0) p.crimsonInk else p.textSecondary,
                                fontSize = 11.sp
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        HyperTonalButton(
                            text = "Chặn",
                            icon = Icons.Rounded.Block,
                            accentColor = HyperColors.HyperCrimson,
                            compact = true,
                            onClick = {
                                val added = vm.repo.addFirewallRule(RuleType.BLOCK_DOMAIN, stat.domain, "Chặn từ tab Bảo vệ")
                                val fb = ConsumerTextFormatter.evaluateFirewallRuleFeedback(
                                    ruleType = RuleType.BLOCK_DOMAIN,
                                    ruleValue = stat.domain,
                                    added = added,
                                    vpnRunning = vpnRunning,
                                    vpnMode = vpnMode
                                )
                                vm.postToast(fb.message)
                                if (added && fb.needsShieldAction) {
                                    pendingShieldPrompt = stat.domain to fb
                                }
                            }
                        )
                    }
                }
            }
        }

        // 5. Threat Advisories & Alerts Feed
        if (fleetIocs.isNotEmpty()) {
            item { HyperSectionTitle(title = "Cảnh báo Cộng đồng từ VPS (${fleetIocs.size})") }
            items(fleetIocs.take(6), key = { it.id }) { ioc ->
                HyperCard(padding = 12.dp, cornerRadius = 18.dp) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(ioc.value, style = HyperType.codeMono, color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 12.5.sp)
                            Text("Phát hiện ở ${ioc.siteCount} mạng • ${ioc.severity.labelVi}", color = p.textSecondary, fontSize = 11.sp)
                        }
                        if (ioc.blockedLocally) {
                            HyperBadge("Đã chặn", p.emeraldInk)
                        } else {
                            HyperTonalButton(
                                text = "Chặn",
                                accentColor = HyperColors.HyperCrimson,
                                compact = true,
                                onClick = { vm.approveFleetIocBlock(ioc.id) }
                            )
                        }
                    }
                }
            }
        }

        item {
            HyperSectionTitle(
                title = if (unackedCount > 0) "Cảnh báo An ninh ($unackedCount mới)" else "Nhật ký Cảnh báo (${alerts.size})",
                actionText = if (alerts.isNotEmpty()) "Đã xem hết" else null,
                onAction = if (alerts.isNotEmpty()) ({ vm.repo.acknowledgeAllAlerts() }) else null
            )
        }
        if (alerts.isEmpty()) {
            item {
                HyperCard(padding = 14.dp) {
                    Text("Chưa có cảnh báo nguy hiểm nào — mạng của bạn đang yên tĩnh.", color = p.textSecondary, fontSize = 12.5.sp)
                }
            }
        } else {
            items(alerts.take(15), key = { it.id }) { alert ->
                val sevCol = severityColor(alert.severity)
                HyperCard(padding = 13.dp, cornerRadius = 18.dp) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        HyperBadge(alert.severity.labelVi, sevCol)
                        Text(formatTimestamp(alert.timestampMs), style = HyperType.codeMono, color = p.textMuted, fontSize = 10.5.sp)
                    }
                    Spacer(Modifier.height(5.dp))
                    Text(alert.title, color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
                    Text(alert.detail, color = p.textSecondary, fontSize = 12.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
                    Spacer(Modifier.height(8.dp))
                    HyperTonalButton(
                        text = "Hỏi AI giải thích đơn giản",
                        icon = Icons.Rounded.AutoAwesome,
                        accentColor = HyperColors.HyperIndigo,
                        compact = true,
                        modifier = Modifier.fillMaxWidth(),
                        onClick = { onAskAiExplainAlert(alert) }
                    )
                }
            }
        }
    }

    pendingShieldPrompt?.let { (valBlocked, fb) ->
        val modeTarget = fb.requiredShieldMode ?: VpnInspectionMode.DNS_GUARD
        AlertDialog(
            onDismissRequest = { pendingShieldPrompt = null },
            title = { Text("Bật Lá chắn để kích hoạt chặn '$valBlocked'?", fontWeight = FontWeight.Bold, fontSize = 16.sp) },
            text = { Text(fb.message, fontSize = 13.sp) },
            confirmButton = {
                HyperPrimaryButton(
                    text = if (modeTarget == VpnInspectionMode.FULL_DPI) "Bật Full DPI" else "Bật Lá chắn",
                    accentColor = HyperColors.HyperEmerald,
                    compact = true,
                    onClick = {
                        pendingShieldPrompt = null
                        when (ConsumerTextFormatter.resolveShieldActivationAction(vpnRunning, vpnMode, modeTarget)) {
                            ConsumerTextFormatter.ShieldActionKind.UPGRADE_MODE -> vm.setVpnModeAndNotify(modeTarget)
                            ConsumerTextFormatter.ShieldActionKind.START_VPN -> onToggleVpnRequest(modeTarget)
                            ConsumerTextFormatter.ShieldActionKind.NONE -> Unit
                        }
                    }
                )
            },
            dismissButton = {
                TextButton(onClick = { pendingShieldPrompt = null }) { Text("Để sau") }
            }
        )
    }
}

/**
 * TAB 3 (Consumer Simple Mode — "Thiết bị"):
 * Everyday "Who is on my Wi-Fi?" list — clearly dims offline devices with last-seen badge,
 * tap any device card for full fault & risk breakdown sheet, rename any device (trusted or untrusted),
 * mark trusted, block, or ask AI.
 */
@OptIn(ExperimentalMaterial3Api::class)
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
                val hasIssue = dev.detectedFaults.isNotEmpty() || dev.riskReasons.isNotEmpty() || dev.riskLevel == RiskLevel.HIGH || dev.riskLevel == RiskLevel.CRITICAL
                val friendlyType = when {
                    dev.isGateway -> "Cục phát Wi-Fi / Modem chính"
                    dev.isLocalDevice -> "Điện thoại này của bạn"
                    dev.category == DeviceCategory.SMART_TV_MEDIA -> "Smart TV / Đầu thu / Loa"
                    dev.category == DeviceCategory.MESH_NODE -> "Cục phát Wi-Fi Mesh"
                    else -> dev.category.labelVi
                }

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
                                        !dev.isOnline && dev.lastSeenEpochMs > 0L -> "Tắt • ${formatTimestamp(dev.lastSeenEpochMs)}"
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
                                val firstReason = dev.detectedFaults.firstOrNull() ?: dev.riskReasons.firstOrNull().orEmpty()
                                val friendlyFault = remember(dev.detectedFaults, dev.riskReasons) {
                                    ConsumerTextFormatter.formatDeviceFaultForConsumer(firstReason)
                                }
                                val totalIssues = dev.detectedFaults.size + dev.riskReasons.size
                                Text(
                                    text = "⚠ $friendlyFault" + if (totalIssues > 1) " (+${totalIssues - 1} mục nữa — chạm xem)" else "",
                                    color = p.amberInk,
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
                                text = "Đặt tên",
                                icon = Icons.Rounded.Edit,
                                compact = true,
                                modifier = Modifier.weight(0.85f),
                                onClick = { renamingDevice = dev }
                            )
                        }
                        if (!dev.isTrusted) {
                            IconButton(
                                onClick = { renamingDevice = dev },
                                modifier = Modifier.defaultMinSize(minWidth = 48.dp, minHeight = 48.dp)
                            ) {
                                Icon(Icons.Rounded.Edit, contentDescription = "Đặt tên gợi nhớ", tint = p.textSecondary)
                            }
                        }
                        HyperTonalButton(
                            text = if (fullSweepBusy) "AI đang xử lý..." else if (isStranger) "AI kiểm tra & chặn" else "AI kiểm tra",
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
        val friendlyFaults = remember(dev.detectedFaults) {
            dev.detectedFaults.map { ConsumerTextFormatter.formatDeviceFaultForConsumer(it) }
        }
        val friendlyRisks = remember(dev.riskReasons) {
            dev.riskReasons.map { ConsumerTextFormatter.formatDeviceFaultForConsumer(it) }
        }
        ModalBottomSheet(onDismissRequest = { inspectedDeviceIp = null }) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 28.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(dev.displayName, color = p.textPrimary, fontWeight = FontWeight.ExtraBold, fontSize = 18.sp)
                        Text(
                            text = "${dev.ip} • ${dev.vendor.ifBlank { dev.category.labelVi }}",
                            style = HyperType.codeMono,
                            color = p.textSecondary,
                            fontSize = 11.5.sp
                        )
                    }
                    HyperBadge(
                        text = when {
                            !dev.isOnline -> "Đang tắt"
                            dev.isTrusted -> "Quen thuộc"
                            else -> "Máy lạ"
                        },
                        color = when {
                            !dev.isOnline -> p.textMuted
                            dev.isTrusted -> p.emeraldInk
                            else -> p.crimsonInk
                        }
                    )
                }

                ConsumerDetailKeyValueRow(
                    "Trạng thái kết nối",
                    if (dev.isOnline) "Đang kết nối" else if (dev.lastSeenEpochMs > 0L) "Lần cuối: ${formatTimestamp(dev.lastSeenEpochMs)}" else "Đang tắt"
                )
                if (dev.mac.isNotBlank()) ConsumerDetailKeyValueRow("Địa chỉ MAC", dev.mac)
                if (dev.modelName.isNotBlank()) ConsumerDetailKeyValueRow("Model", dev.modelName)

                if (friendlyFaults.isNotEmpty() || friendlyRisks.isNotEmpty()) {
                    HorizontalDivider(color = p.border)
                    Text(
                        "Chi tiết Vấn đề & Rủi ro (${friendlyFaults.size + friendlyRisks.size})",
                        color = p.amberInk,
                        fontWeight = FontWeight.Bold,
                        fontSize = 13.5.sp
                    )
                    friendlyFaults.forEach { msg ->
                        Text("• $msg", color = p.textPrimary, fontSize = 12.5.sp, lineHeight = 18.sp)
                    }
                    friendlyRisks.forEach { r ->
                        Text("• $r", color = p.textSecondary, fontSize = 12.sp, lineHeight = 17.sp)
                    }
                } else {
                    Text("Không phát hiện lỗi bảo mật hay cảnh báo nào trên thiết bị này.", color = p.emeraldInk, fontSize = 12.5.sp)
                }

                HorizontalDivider(color = p.border)
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    HyperOutlineButton(
                        text = "Đặt tên gợi nhớ",
                        icon = Icons.Rounded.Edit,
                        compact = true,
                        modifier = Modifier.weight(1f),
                        onClick = {
                            inspectedDeviceIp = null
                            renamingDevice = dev
                        }
                    )
                    HyperTonalButton(
                        text = if (dev.isTrusted) "Đánh dấu Máy lạ" else "Là máy nhà mình",
                        icon = Icons.Rounded.Verified,
                        accentColor = if (dev.isTrusted) HyperColors.HyperAmber else HyperColors.HyperEmerald,
                        compact = true,
                        modifier = Modifier.weight(1f),
                        onClick = {
                            val next = !dev.isTrusted
                            vm.repo.setDeviceTrusted(dev.ip, next)
                            vm.postToast(if (next) "Đã đánh dấu quen thuộc" else "Đã đánh dấu máy lạ")
                        }
                    )
                }
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    HyperPrimaryButton(
                        text = "AI kiểm tra máy",
                        icon = Icons.Rounded.AutoAwesome,
                        compact = true,
                        modifier = Modifier.weight(1f),
                        onClick = {
                            inspectedDeviceIp = null
                            onAskAiCheckDevice(dev)
                        }
                    )
                    if (!dev.isLocalDevice && !dev.isGateway) {
                        HyperTonalButton(
                            text = "Chặn IP",
                            icon = Icons.Rounded.Block,
                            accentColor = HyperColors.HyperCrimson,
                            compact = true,
                            onClick = {
                                val added = vm.repo.addFirewallRule(RuleType.BLOCK_IP, dev.ip, "Chặn từ tab Thiết bị")
                                val fb = ConsumerTextFormatter.evaluateFirewallRuleFeedback(
                                    ruleType = RuleType.BLOCK_IP,
                                    ruleValue = dev.ip,
                                    added = added,
                                    vpnRunning = vpnRunning,
                                    vpnMode = vpnMode
                                )
                                vm.postToast(fb.message)
                                if (added && fb.needsShieldAction) {
                                    val reqMode = fb.requiredShieldMode ?: VpnInspectionMode.FULL_DPI
                                    when (ConsumerTextFormatter.resolveShieldActivationAction(vpnRunning, vpnMode, reqMode)) {
                                        ConsumerTextFormatter.ShieldActionKind.UPGRADE_MODE -> vm.setVpnModeAndNotify(reqMode)
                                        ConsumerTextFormatter.ShieldActionKind.START_VPN -> onToggleVpnRequest(reqMode)
                                        ConsumerTextFormatter.ShieldActionKind.NONE -> Unit
                                    }
                                }
                            }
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
 * TAB 4 (Consumer Simple Mode — "Cài đặt"):
 * Switch to IT Pro Mode, remembered Shield tier toggle, AI Key 1-card setup with AiDraftGuard, OTA Update.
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
    val aiConfig by vm.repo.aiConfig.collectAsStateWithLifecycle()
    val aiHubConfig by vm.aiHubConfig.collectAsStateWithLifecycle()
    val aiReady = aiHubConfig.isConfigured || aiConfig.isConfigured
    val activeHubSlot = remember(aiHubConfig) { aiHubConfig.effectiveActiveSlot() }
    val aiBusy by vm.aiBusy.collectAsStateWithLifecycle()
    val aiStatusNote by vm.aiStatusNote.collectAsStateWithLifecycle()
    val aiAutoObserver by vm.repo.aiAutoObserver.collectAsStateWithLifecycle()
    val advSettings by vm.repo.aiAdvancedSettings.collectAsStateWithLifecycle()
    val autoProfileSwitch by vm.repo.autoProfileSwitchEnabled.collectAsStateWithLifecycle()
    val vpnRunning by vm.repo.vpnRunning.collectAsStateWithLifecycle()
    val vpnMode by vm.repo.vpnMode.collectAsStateWithLifecycle()
    val lastActiveVpnMode by vm.repo.lastActiveVpnMode.collectAsStateWithLifecycle()
    val rules by vm.repo.rules.collectAsStateWithLifecycle()
    val activeProfileId by vm.repo.activeProfileId.collectAsStateWithLifecycle()
    val otaUpdate by vm.otaUpdateInfo.collectAsStateWithLifecycle()
    val otaStatus by vm.otaStatus.collectAsStateWithLifecycle()
    val otaBusy by vm.otaBusy.collectAsStateWithLifecycle()
    val otaChecking by vm.otaChecking.collectAsStateWithLifecycle()
    val otaDownloading by vm.otaDownloading.collectAsStateWithLifecycle()
    val otaProgress by vm.otaDownloadProgress.collectAsStateWithLifecycle()

    var providerDraft by remember {
        mutableStateOf(
            AiProviderDraft(
                baseUrl = aiConfig.baseUrl.ifBlank { AiProviderConfig.DEFAULT_AI_BASE_URL },
                apiKey = aiConfig.apiKey,
                selectedModel = aiConfig.selectedModel
            )
        )
    }
    var providerDirty by remember { mutableStateOf(false) }
    var lastObservedProfileId by remember { mutableStateOf(activeProfileId) }

    LaunchedEffect(aiConfig, activeProfileId) {
        val (nextDraft, nextDirty) = AiDraftGuard.reconcileProviderDraft(
            currentDraft = providerDraft,
            dirty = providerDirty,
            incomingConfig = aiConfig,
            incomingProfileId = activeProfileId,
            lastProfileId = lastObservedProfileId
        )
        providerDraft = nextDraft
        providerDirty = nextDirty
        lastObservedProfileId = activeProfileId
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

        // 1B. Plain-Vietnamese 1-Tap Shield Protection Card (Remembers lastActiveVpnMode!)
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
                                "Bật để tự động chặn tên miền độc hại và các mục bạn bấm chặn (${lastActiveVpnMode.labelVi})."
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
                            onToggleVpnRequest(if (vpnRunning) vpnMode else lastActiveVpnMode)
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

        // 3. Simple 1-Card AI Setup (protected by AiDraftGuard)
        item {
            HyperCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Cài đặt Trợ lý AI", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                    HyperBadge(
                        if (aiReady) "Đã sẵn sàng" else "Chưa nhập khóa",
                        if (aiReady) HyperColors.HyperEmerald else HyperColors.HyperAmber
                    )
                }
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = providerDraft.apiKey,
                    onValueChange = {
                        providerDraft = providerDraft.copy(apiKey = it)
                        providerDirty = true
                    },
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
                        enabled = !aiBusy && providerDraft.apiKey.isNotBlank(),
                        modifier = Modifier.weight(1f),
                        onClick = {
                            val ok = vm.saveAiProviderSettings(
                                providerDraft.baseUrl.ifBlank { AiProviderConfig.DEFAULT_AI_BASE_URL },
                                providerDraft.apiKey,
                                aiConfig.selectedModel
                            )
                            if (ok) {
                                val (cleanDraft, cleanDirty) = AiDraftGuard.markSavedProviderDraft(providerDraft)
                                providerDraft = cleanDraft
                                providerDirty = cleanDirty
                            }
                        }
                    )
                    HyperTonalButton(
                        text = if (aiBusy) "Đang dò..." else "Tự dò Model",
                        icon = Icons.Rounded.AutoAwesome,
                        compact = true,
                        enabled = !aiBusy && providerDraft.apiKey.isNotBlank(),
                        modifier = Modifier.weight(1f),
                        onClick = {
                            vm.scanAiModelsFromApi(
                                providerDraft.baseUrl.ifBlank { AiProviderConfig.DEFAULT_AI_BASE_URL },
                                providerDraft.apiKey
                            )
                        }
                    )
                }
                if (uniqueModels.isNotEmpty() || aiReady) {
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
                        if (aiReady) {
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
                val displayModel = activeHubSlot?.model?.takeIf { it.isNotBlank() } ?: aiConfig.selectedModel
                if (displayModel.isNotBlank() || aiReady) {
                    Spacer(Modifier.height(8.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(
                                "Model đang dùng: ${displayModel.ifBlank { "Chưa chọn" }}",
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
                        val nextUrl = providerDraft.baseUrl.ifBlank { AiProviderConfig.DEFAULT_AI_BASE_URL }
                        val cleared = vm.repo.updateAiConfig(AiProviderConfig(baseUrl = nextUrl))
                        if (cleared) {
                            providerDraft = AiProviderDraft(baseUrl = nextUrl, apiKey = "", selectedModel = "")
                            providerDirty = false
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
