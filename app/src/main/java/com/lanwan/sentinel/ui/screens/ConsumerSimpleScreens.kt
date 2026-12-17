package com.lanwan.sentinel.ui.screens

import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.lanwan.sentinel.engine.lan.NetworkContextManager
import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.MainViewModel
import com.lanwan.sentinel.ui.components.CreateNetworkProfileDialog
import com.lanwan.sentinel.ui.components.NetworkProfileManagerDialog
import com.lanwan.sentinel.ui.theme.HyperColors
import com.lanwan.sentinel.ui.theme.HyperType
import com.lanwan.sentinel.ui.theme.LocalHyperPalette
import java.util.Locale
import kotlin.math.round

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
            when (Regex("""mode=([^,\s]+)""").find(trimmed)?.groupValues?.get(1)?.uppercase(Locale.ROOT)) {
                "SIMPLE" -> parts += "Chế độ Phổ thông"
                "IT_PRO" -> parts += "Chế độ Kỹ sư IT"
            }
            Regex("""VPN=(true|false)""", RegexOption.IGNORE_CASE).find(trimmed)?.groupValues?.get(1)?.let {
                parts += if (it.equals("true", true)) "Lá chắn bảo vệ đang bật" else "Lá chắn bảo vệ đang tắt"
            }
            Regex("""Watchdog=(true|false)""", RegexOption.IGNORE_CASE).find(trimmed)?.groupValues?.get(1)?.let {
                parts += if (it.equals("true", true)) "Cảnh báo nền đang bật" else "Cảnh báo nền đang tắt"
            }
            Regex("""Profile=([^,\r\n]+)""").find(trimmed)?.groupValues?.get(1)?.trim()?.takeIf { it.isNotBlank() && it != "-" }?.let {
                parts += "Mạng '$it'"
            }
            return if (parts.isNotEmpty()) "Đã kiểm tra lại ứng dụng: ${parts.joinToString(" • ")}"
            else "Đã kiểm tra lại trạng thái ứng dụng."
        }
        val low = trimmed.lowercase(Locale.ROOT)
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
            return if (isFailed) "Cần lưu ý: Kiểm tra lại kết nối truy cập web chưa đạt như kỳ vọng."
            else "Đã kiểm tra lại kết nối truy cập web: Hoạt động thông suốt và ổn định."
        }
        if (low.contains("model ai")) {
            return if (isFailed) "Trợ lý AI gặp trục trặc khi kiểm tra kết nối, bạn hãy thử lại sau."
            else "Trợ lý AI đã kiểm tra lại kết nối: Hoạt động ổn định."
        }
        if (isFailed) return "Một thiết lập chưa đạt như kỳ vọng sau khi thay đổi — bạn hãy kiểm tra lại."
        return trimmed
            .replace(Regex("""\bDPI\b"""), "Lá chắn bảo vệ")
            .replace(Regex("""\bRouterOS\b""", RegexOption.IGNORE_CASE), "Modem/Router")
            .replace(Regex("""\b(SNMP|SSH|REST API|rollback)\b""", RegexOption.IGNORE_CASE), "cài đặt mạng")
    }

    fun formatDeviceFaultForConsumer(rawFault: String): String {
        val trimmed = rawFault.trim()
        if (trimmed.isEmpty()) return "Cần kiểm tra bảo mật thiết bị này."
        val low = trimmed.lowercase(Locale.ROOT)
        return when {
            low.contains("snmp") -> "Thiết bị đang mở chế độ đọc thông tin mạng không có mật khẩu — nên tắt hoặc đổi mật khẩu bảo vệ."
            low.contains("adb") || low.contains("5555") || low.contains("cnxn") -> "TV/Box đang bật cổng gỡ lỗi từ xa — người lạ có thể điều khiển thiết bị, nên tắt trong Cài đặt."
            low.contains("basic auth") || low.contains("cleartext") || low.contains("telnet") || PORT23_REGEX.containsMatchIn(low) -> "Trang quản trị đang dùng kết nối chưa mã hóa — nên tắt để tránh lộ mật khẩu."
            low.contains("rtsp") || low.contains("onvif") || low.contains("554") -> "Camera đang mở luồng xem chưa khóa chặt — hãy đặt mật khẩu bảo vệ ngay."
            low.contains("smb") || low.contains("445") -> "Thiết bị đang mở chia sẻ tệp mạng nội bộ kém an toàn — nên tắt nếu không sử dụng."
            low.contains("upnp") || low.contains("tr-069") || low.contains("7547") -> "Cục phát Wi-Fi đang mở cổng tự động ra Internet — nên kiểm tra lại trong trang cài đặt Modem."
            low.contains("redis") || low.contains("mqtt") || low.contains("docker") || low.contains("vnc") || low.contains("ftp") || low.contains("rdp") -> "Thiết bị đang mở dịch vụ điều khiển từ xa chưa khóa chặt — nên tắt hoặc đặt mật khẩu mạnh."
            low.contains("dns") && (low.contains("hijack") || low.contains("sinkhole") || low.contains("lỗi")) -> "Kết nối truy cập web có dấu hiệu bất thường — hãy bật Lá chắn bảo vệ."
            low.contains("tls") || low.contains("ssl") || low.contains("self-signed") || low.contains("chứng chỉ") -> "Chứng chỉ bảo mật kết nối của thiết bị cần được kiểm tra lại."
            TECH_ACRONYM_REGEX.containsMatchIn(trimmed) -> "Thiết bị có mục cài đặt mạng kém an toàn — bấm 'AI kiểm tra' để xem hướng dẫn đơn giản."
            else -> trimmed
        }
    }

    fun resolveConsumerHeaderDisplay(activeProfile: NetworkProfile?, localNet: LocalNetworkSnapshot): Pair<String, String?> {
        val physicalSsid = localNet.wifiSsid.trim().takeIf { it.isNotBlank() && !it.equals("<unknown ssid>", ignoreCase = true) }
        val profileName = activeProfile?.name?.trim().orEmpty()
        if (profileName.isNotBlank()) {
            val primary = "Mạng đang xem: $profileName"
            val isDifferentWifi = localNet.isConnected && physicalSsid != null &&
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

    enum class ShieldActionKind { NONE, START_VPN, UPGRADE_MODE }

    fun resolveShieldActivationAction(vpnRunning: Boolean, currentMode: VpnInspectionMode, requiredMode: VpnInspectionMode): ShieldActionKind = when {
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
        if (!added) return FirewallRuleFeedback("Không thể thêm luật chặn $v (không hợp lệ hoặc đã tồn tại)")
        val requiresFullDpi = ruleType == RuleType.BLOCK_IP || ruleType == RuleType.BLOCK_PORT
        return when {
            vpnRunning && (vpnMode == VpnInspectionMode.FULL_DPI || ruleType == RuleType.BLOCK_DOMAIN) ->
                FirewallRuleFeedback("Đã bật chặn $v thành công!")
            vpnRunning && vpnMode == VpnInspectionMode.DNS_GUARD && requiresFullDpi ->
                FirewallRuleFeedback(
                    "Đã lưu luật chặn $v — chế độ Lá chắn DNS hiện chỉ chặn tên miền; hãy bật Lá chắn Toàn phần (Full DPI) để chặn IP/Cổng này",
                    requiredShieldMode = VpnInspectionMode.FULL_DPI,
                    isUpgradeFromDnsGuard = true
                )
            !vpnRunning && requiresFullDpi ->
                FirewallRuleFeedback(
                    "Đã lưu luật chặn $v — hãy bật Lá chắn Toàn phần (Full DPI) để chặn IP/Cổng này ngay",
                    requiredShieldMode = VpnInspectionMode.FULL_DPI
                )
            else ->
                FirewallRuleFeedback(
                    "Đã lưu luật chặn $v — chạm 'Bật Lá chắn' để kích hoạt ngay",
                    requiredShieldMode = VpnInspectionMode.DNS_GUARD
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

object ConsumerUiCompactLabels {
    private val PLAYBOOK_AUTO_REGEX = Regex("""\bPlaybooks?\s+tự\s+động\b""", RegexOption.IGNORE_CASE)
    private val PLAYBOOKS_REGEX = Regex("""\bPlaybooks?\b""", RegexOption.IGNORE_CASE)
    private val ENABLE_PACK_REGEX = Regex("""\bENABLE_PACK\b""", RegexOption.IGNORE_CASE)
    private val DISABLE_PACK_REGEX = Regex("""\bDISABLE_PACK\b""", RegexOption.IGNORE_CASE)
    private val SHIELD_PACK_TOKEN_REGEX = Regex("""\bSHIELD_PACK\b""", RegexOption.IGNORE_CASE)
    private val SHIELD_PACK_ID_REPLACEMENTS = ShieldPackId.entries.map { pack ->
        Regex("""\b${Regex.escape(pack.name)}\b""", RegexOption.IGNORE_CASE) to pack.labelVi
    }
    private val FULL_DPI_REGEX = Regex("""\bFull\s+DPI\b""", RegexOption.IGNORE_CASE)
    private val DPI_REGEX = Regex("""\bDPI\b""", RegexOption.IGNORE_CASE)
    private val VPS_REGEX = Regex("""\bVPS\b""", RegexOption.IGNORE_CASE)
    private val MODEL_AI_REGEX = Regex("""\bModel\s+AI\b""", RegexOption.IGNORE_CASE)
    private val SNMP_REGEX = Regex("""\bSNMPv?\d*c?\b""", RegexOption.IGNORE_CASE)
    private val CIDR_REGEX = Regex("""\bCIDR\b""", RegexOption.IGNORE_CASE)

    fun wifiBadge(localNet: LocalNetworkSnapshot, meshReport: MeshTopologyReport?, forensics: DeepForensicsReport?, busy: Boolean): String =
        clampLabel(
            when {
                busy -> "Đang đo..."
                !localNet.isConnected -> "Chưa bật"
                localNet.transportType.equals("CELLULAR", ignoreCase = true) -> "4G / 5G"
                meshReport?.isMeshDetected == true -> "Mesh ${meshReport.nodeCount} cục"
                (forensics?.wifiCongestionScore ?: 0) >= 60 -> "Hơi nhiễu"
                localNet.rssiDbm in -120..-76 -> "Sóng yếu"
                else -> "Khỏe"
            },
            12
        )

    fun devicesBadge(onlineCount: Int, strangerCount: Int): String =
        clampLabel(if (strangerCount > 0) "${strangerCount.coerceAtLeast(0)} máy lạ!" else "${onlineCount.coerceAtLeast(0)} máy", 12)

    fun speedBadge(wan: WanTelemetry, localNet: LocalNetworkSnapshot, forensics: DeepForensicsReport?, busy: Boolean): String =
        clampLabel(
            when {
                busy -> "Đang đo..."
                wan.downloadMbps > 0.0 -> {
                    val dl = round(wan.downloadMbps).toLong()
                    when {
                        dl >= 1000L -> "${dl}M"
                        dl >= 1L -> "$dl Mbps"
                        else -> String.format(Locale.US, "%.1f Mbps", wan.downloadMbps)
                    }
                }
                !localNet.isConnected -> "Chưa nối"
                forensics?.bottleneckOrigin == BottleneckOrigin.WAN_OFFLINE -> "Mất mạng"
                forensics?.bottleneckOrigin == BottleneckOrigin.HEALTHY -> "Ổn định"
                else -> "Đo tốc độ"
            },
            12
        )

    fun devicePrimaryButtons(isTrusted: Boolean): Pair<String, String> =
        if (!isTrusted) "Tin cậy" to "AI kiểm tra" else "Đổi tên" to "AI kiểm tra"

    fun sanitizeConsumerCopy(raw: String): String {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return ""
        var out = trimmed
            .replace(PLAYBOOK_AUTO_REGEX, "Tự động bảo vệ")
            .replace(PLAYBOOKS_REGEX, "Tự động bảo vệ")
            .replace(ENABLE_PACK_REGEX, "Bật lá chắn")
            .replace(DISABLE_PACK_REGEX, "Tắt lá chắn")
            .replace(SHIELD_PACK_TOKEN_REGEX, "Gói lá chắn")
        for ((regex, label) in SHIELD_PACK_ID_REPLACEMENTS) {
            out = out.replace(regex, label)
        }
        return out
            .replace(FULL_DPI_REGEX, "Bảo vệ toàn diện")
            .replace(DPI_REGEX, "Lá chắn")
            .replace(VPS_REGEX, "Máy chủ")
            .replace(MODEL_AI_REGEX, "Trí tuệ AI")
            .replace(SNMP_REGEX, "quản trị mạng")
            .replace(CIDR_REGEX, "dải mạng")
    }

    private fun clampLabel(value: String, maxLen: Int): String =
        if (value.length <= maxLen) value else value.take((maxLen - 1).coerceAtLeast(1)) + "…"
}

enum class ConsumerHeroTone { DISCONNECTED_SLATE, CRITICAL_RED, CAUTION_AMBER, SAFE_EMERALD, HEALTHY_BLUE }

internal object ConsumerHeroPalette {
    val cautionStops = listOf(Color(0xFFB45309), Color(0xFF92400E))
    val safeStops = listOf(Color(0xFF047857), Color(0xFF065F46))
    fun statusPillText(isChecking: Boolean, autonomyEnabled: Boolean): String = when {
        isChecking -> "Đang kiểm tra..."
        !autonomyEnabled -> "Tự động đang tắt"
        else -> "AI Tự động 24/7"
    }
}

data class ConsumerHeroUiState(val tone: ConsumerHeroTone, val title: String, val subtitle: String, val score: Int)

/** Unified Consumer Hero card color/title/status state machine. */
object ConsumerHeroStateMapper {
    fun resolve(
        localNet: LocalNetworkSnapshot,
        healthScore: Int,
        strangerCount: Int,
        finalReport: AiFinalUserReport?,
        unackedHighAlerts: Int = 0,
        criticalAlerts: Int = 0
    ): ConsumerHeroUiState {
        val safeScore = healthScore.coerceIn(0, 100)
        if (!localNet.isConnected) {
            return ConsumerHeroUiState(ConsumerHeroTone.DISCONNECTED_SLATE, "Chưa kết nối mạng", "Hãy bật Wi-Fi hoặc 4G/5G để AI kiểm tra bảo mật mạng giúp bạn.", safeScore)
        }
        val reportStatus = finalReport?.status
        val isCritical = reportStatus == SimpleHealthStatus.NGUY_HIEM || safeScore < 55 || criticalAlerts > 0 || (strangerCount > 0 && (safeScore < 70 || unackedHighAlerts >= 2))
        if (isCritical) {
            val title = when {
                strangerCount > 0 -> "Cảnh báo: Có $strangerCount thiết bị lạ"
                reportStatus == SimpleHealthStatus.NGUY_HIEM -> SimpleHealthStatus.NGUY_HIEM.labelVi
                else -> "Cần kiểm tra & xử lý ngay"
            }
            val sub = finalReport?.headline?.ifBlank { null } ?: "Phát hiện rủi ro cần xử lý — bấm nút bên dưới để AI kiểm tra & khóa an toàn."
            return ConsumerHeroUiState(ConsumerHeroTone.CRITICAL_RED, title, sub, safeScore)
        }
        val isCaution = strangerCount > 0 || reportStatus == SimpleHealthStatus.CAN_CHU_Y || safeScore < 80 || unackedHighAlerts > 0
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
            return ConsumerHeroUiState(ConsumerHeroTone.CAUTION_AMBER, title, sub, safeScore)
        }
        if (reportStatus == SimpleHealthStatus.AN_TOAN) {
            return ConsumerHeroUiState(ConsumerHeroTone.SAFE_EMERALD, SimpleHealthStatus.AN_TOAN.labelVi, finalReport.headline.ifBlank { "Mạng nhà bạn đang hoạt động an toàn và ổn định." }, safeScore)
        }
        val isCellular = localNet.transportType.equals("CELLULAR", ignoreCase = true)
        return ConsumerHeroUiState(
            tone = ConsumerHeroTone.HEALTHY_BLUE,
            title = if (isCellular) "Đang dùng 4G / 5G" else "Mạng nhà bạn ổn định",
            subtitle = "AI tự động bảo vệ Wi-Fi, TV, Camera và giữ kết nối luôn an toàn.",
            score = safeScore
        )
    }
}

data class ConsumerNavigationTarget(
    val tab: ConsumerNavTab,
    val openModemBrowser: Boolean = false,
    val openAiAssistant: Boolean = false,
    val openAlertsSheet: Boolean = false,
    val openBlockedRulesSheet: Boolean = false,
    val openAiKeySheet: Boolean = false,
    val focusShield: Boolean = false
)

object ConsumerDeepLinkRouter {
    fun resolve(rawTarget: String?): ConsumerNavigationTarget = when (rawTarget.orEmpty().trim().uppercase(Locale.US)) {
        "HOME", "DASHBOARD", "NOC", "AUTOPILOT", "PROPOSALS", "" -> ConsumerNavigationTarget(ConsumerNavTab.HOME)
        "AI_SOC", "AI_SIMPLE", "AI_ASK", "AI_CONSOLE", "CONSOLE", "AI" -> ConsumerNavigationTarget(ConsumerNavTab.HOME, openAiAssistant = true)
        "ALERTS", "IDS" -> ConsumerNavigationTarget(ConsumerNavTab.HOME, openAlertsSheet = true)
        "DEVICES", "LAN", "WIFI", "MESH" -> ConsumerNavigationTarget(ConsumerNavTab.DEVICES)
        "SETTINGS", "WAN_TOOLS", "WAN", "SPEED", "TOOLBOX", "TOOLS", "OTA" -> ConsumerNavigationTarget(ConsumerNavTab.SETTINGS)
        "PROTECTION", "SHIELD", "PLAYBOOKS", "DPI" -> ConsumerNavigationTarget(ConsumerNavTab.SETTINGS, focusShield = true)
        "FIREWALL", "PACKETS" -> ConsumerNavigationTarget(ConsumerNavTab.SETTINGS, openBlockedRulesSheet = true, focusShield = true)
        "AI_HUB", "AI_SETTINGS" -> ConsumerNavigationTarget(ConsumerNavTab.SETTINGS, openAiKeySheet = true)
        "MODEM_BROWSER", "BROWSER" -> ConsumerNavigationTarget(ConsumerNavTab.HOME, openModemBrowser = true)
        else -> ConsumerNavigationTarget(ConsumerNavTab.HOME)
    }
}

object ConsumerHomeQaState {
    fun shouldShowInteractiveQaCard(report: AiFinalUserReport?, dismissedTimestampMs: Long): Boolean =
        report != null && report.generatedAtMs > dismissedTimestampMs && (report.headline.isNotBlank() || report.plainSummary.isNotBlank())

    fun actionButtonLabel(baseLabel: String, identityValid: Boolean): String =
        if (identityValid) baseLabel else "Phiên cũ — quét lại để chạy"
}

object ConsumerDeepLinkSignalGate {
    inline fun consumeIfPending(signalValue: Int, onConsume: () -> Unit): Boolean {
        if (signalValue <= 0) return false
        onConsume()
        return true
    }
}

private fun consumerTabIcon(tab: ConsumerNavTab): ImageVector = when (tab) {
    ConsumerNavTab.HOME -> Icons.Rounded.Home
    ConsumerNavTab.DEVICES -> Icons.Rounded.Devices
    ConsumerNavTab.SETTINGS -> Icons.Rounded.Tune
}

/** Draw-phase isolated Hero Score Arc Gauge. */
@Composable
internal fun ConsumerScoreArcGauge(score: Int, sizeDp: Dp = 80.dp) {
    val sweepState = animateFloatAsState(targetValue = 270f * (score.coerceIn(0, 100) / 100f), animationSpec = tween(700), label = "consumerScoreArc")
    Box(modifier = Modifier.size(sizeDp), contentAlignment = Alignment.Center) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            drawArc(Color.White.copy(alpha = 0.24f), 135f, 270f, false, style = Stroke(width = 14f, cap = StrokeCap.Round))
            drawArc(Color.White, 135f, sweepState.value, false, style = Stroke(width = 14f, cap = StrokeCap.Round))
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text("$score", style = HyperType.displayScore, color = Color.White, fontSize = 26.sp, lineHeight = 28.sp)
            Text("ĐIỂM", style = HyperType.labelBadge, color = Color.White.copy(alpha = 0.85f), fontSize = 9.5.sp)
        }
    }
}

/** Slim single-row Consumer header leaving >= 200dp for network name. */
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
    val (friendlyNetName, _) = remember(activeProfile, localNet) { ConsumerTextFormatter.resolveConsumerHeaderDisplay(activeProfile, localNet) }

    Row(
        modifier = Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 6.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(
            modifier = Modifier
                .weight(1f)
                .defaultMinSize(minHeight = 48.dp)
                .clip(RoundedCornerShape(12.dp))
                .clickable { showProfileManager = true }
                .padding(vertical = 2.dp, horizontal = 4.dp),
            verticalArrangement = Arrangement.Center
        ) {
            Text("NetSentinel", color = p.textPrimary, fontWeight = FontWeight.ExtraBold, fontSize = 18.sp, maxLines = 1)
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                Box(Modifier.size(7.dp).clip(CircleShape).background(if (localNet.isConnected) HyperColors.HyperEmerald else p.textMuted))
                Text(friendlyNetName, color = p.textSecondary, fontSize = 12.sp, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false))
                Icon(Icons.Rounded.KeyboardArrowDown, contentDescription = "Quản lý mạng & Profile", tint = p.textMuted, modifier = Modifier.size(16.dp))
            }
        }
        Spacer(Modifier.width(6.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
            val indigoInk = p.accessibleInk(HyperColors.HyperIndigo)
            Surface(
                shape = RoundedCornerShape(50),
                color = HyperColors.HyperIndigo.copy(alpha = if (p.isDark) 0.24f else 0.12f),
                border = BorderStroke(1.dp, HyperColors.HyperIndigo.copy(alpha = 0.30f)),
                modifier = Modifier.defaultMinSize(minWidth = 48.dp, minHeight = 48.dp).clip(RoundedCornerShape(50)).clickable(onClick = onSwitchToItPro)
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Icon(Icons.Rounded.Terminal, contentDescription = "Chuyển chế độ Kỹ sư IT", tint = indigoInk, modifier = Modifier.size(15.dp))
                    Text("IT", color = indigoInk, fontSize = 12.sp, fontWeight = FontWeight.Bold, maxLines = 1, softWrap = false)
                }
            }
            IconButton(
                onClick = onToggleTheme,
                modifier = Modifier.size(48.dp).clip(CircleShape).background(p.surface).border(1.dp, p.border, CircleShape)
            ) {
                Icon(if (darkTheme) Icons.Rounded.LightMode else Icons.Rounded.DarkMode, contentDescription = "Đổi giao diện", tint = p.textPrimary, modifier = Modifier.size(19.dp))
            }
        }
    }

    if (showProfileManager) {
        NetworkProfileManagerDialog(vm = vm, onDismiss = { showProfileManager = false }, onRequestCreateNew = { showProfileManager = false; showCreateProfile = true })
    }
    if (showCreateProfile) {
        CreateNetworkProfileDialog(
            suggestedName = NetworkContextManager.suggestProfileName(localNet, wan, forensics?.gatewaySig),
            liveSummary = NetworkContextManager.describeNetworkLabel(localNet),
            isConnected = localNet.isConnected,
            onDismiss = { showCreateProfile = false },
            onCreate = { name, bindCurrent -> vm.createFreshNetworkProfile(name, bindCurrent); showCreateProfile = false }
        )
    }
}

/** Clean 3-tab bottom bar docked inside `Scaffold(bottomBar = ...)`. */
@Composable
fun ConsumerBottomBar(
    selectedTab: ConsumerNavTab,
    unknownDevicesCount: Int,
    pendingProposalsCount: Int = 0,
    hasOtaUpdate: Boolean = false,
    onSelect: (ConsumerNavTab) -> Unit
) {
    val p = LocalHyperPalette.current
    Surface(modifier = Modifier.fillMaxWidth(), color = p.navCapsule) {
        Column(modifier = Modifier.fillMaxWidth().navigationBarsPadding()) {
            HorizontalDivider(thickness = 1.dp, color = p.border)
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 6.dp),
                horizontalArrangement = Arrangement.SpaceEvenly,
                verticalAlignment = Alignment.CenterVertically
            ) {
                ConsumerNavTab.entries.forEach { tab ->
                    val selected = tab == selectedTab
                    val dotColor = when (tab) {
                        ConsumerNavTab.HOME -> if (pendingProposalsCount > 0) HyperColors.HyperAmber else null
                        ConsumerNavTab.DEVICES -> if (unknownDevicesCount > 0) HyperColors.HyperCrimson else null
                        ConsumerNavTab.SETTINGS -> if (hasOtaUpdate) p.blueInk else null
                    }
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .defaultMinSize(minWidth = 48.dp, minHeight = 48.dp)
                            .clip(RoundedCornerShape(16.dp))
                            .background(if (selected) p.blueContainer else Color.Transparent)
                            .clickable { onSelect(tab) }
                            .padding(vertical = 6.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            Box {
                                Icon(consumerTabIcon(tab), contentDescription = tab.labelVi, tint = if (selected) p.blueInk else p.textMuted, modifier = Modifier.size(22.dp))
                                if (dotColor != null) {
                                    Box(Modifier.align(Alignment.TopEnd).offset(x = 4.dp, y = (-2).dp).size(8.dp).clip(CircleShape).background(dotColor))
                                }
                            }
                            Spacer(Modifier.height(2.dp))
                            Text(
                                text = tab.labelVi,
                                color = if (selected) p.blueInk else p.textMuted,
                                fontSize = 11.sp,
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
