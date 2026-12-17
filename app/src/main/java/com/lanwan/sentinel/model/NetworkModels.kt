package com.lanwan.sentinel.model

import kotlinx.serialization.Serializable

@Serializable
enum class DeviceCategory(val labelVi: String) {
    ROUTER("Router / Gateway"),
    MODEM("Modem / ONT"),
    MESH_NODE("Node Wi-Fi Mesh"),
    SWITCH_AP("Switch / Access Point"),
    SMART_TV_MEDIA("Smart TV / Box / Loa"),
    CAMERA_NVR("Camera / NVR"),
    PC_WORKSTATION("Máy tính / PC"),
    SERVER_NAS("Server / NAS"),
    PRINTER("Máy in / Scanner"),
    MOBILE("Di động / Tablet"),
    IOT("IoT / Smart Device"),
    UNKNOWN("Thiết bị lạ")
}

@Serializable
enum class RiskLevel(val labelVi: String, val weight: Int) {
    SAFE("An toàn", 0),
    LOW("Thấp", 1),
    MEDIUM("Trung bình", 2),
    HIGH("Cao", 3),
    CRITICAL("Nghiêm trọng", 4)
}

@Serializable
data class PortFinding(
    val port: Int,
    val protocol: String = "TCP",
    val service: String,
    val banner: String = "",
    val risk: RiskLevel = RiskLevel.SAFE,
    val note: String = ""
)

@Serializable
data class DeviceCredentials(
    val ip: String,
    val sshPort: Int = 22,
    val sshUser: String = "admin",
    val sshPassword: String = "",
    val mikrotikApiPort: Int = 8728,
    val mikrotikUser: String = "admin",
    val mikrotikPassword: String = "",
    val mikrotikUseTls: Boolean = false,
    val snmpPort: Int = 161,
    val snmpCommunity: String = "public",
    val onvifPort: Int = 80,
    val onvifUser: String = "admin",
    val onvifPassword: String = "",
    val webAdminUrl: String = "",
    val networkProfileId: String = ""
) {
    override fun toString(): String =
        "DeviceCredentials(ip=$ip, sshPort=$sshPort, sshUser=$sshUser, sshPassword=${if (sshPassword.isNotBlank()) "***REDACTED***" else ""}, mikrotikApiPort=$mikrotikApiPort, mikrotikUser=$mikrotikUser, mikrotikPassword=${if (mikrotikPassword.isNotBlank()) "***REDACTED***" else ""}, mikrotikUseTls=$mikrotikUseTls, snmpPort=$snmpPort, snmpCommunity=${if (snmpCommunity.isNotBlank()) "***REDACTED***" else ""}, onvifPort=$onvifPort, onvifUser=$onvifUser, onvifPassword=${if (onvifPassword.isNotBlank()) "***REDACTED***" else ""}, webAdminUrl=$webAdminUrl, networkProfileId=$networkProfileId)"
}

@Serializable
data class NetworkDevice(
    val ip: String,
    val mac: String = "",
    val hostname: String = "",
    val customLabel: String = "",
    val vendor: String = "Không xác định",
    val category: DeviceCategory = DeviceCategory.UNKNOWN,
    val isOnline: Boolean = true,
    val isTrusted: Boolean = false,
    val isGateway: Boolean = false,
    val isLocalDevice: Boolean = false,
    val rttMs: Long = -1,
    val openPorts: List<PortFinding> = emptyList(),
    val discoveredServices: List<String> = emptyList(),
    val modelName: String = "",
    val osHint: String = "",
    val fingerprintSource: String = "",
    val detectedFaults: List<String> = emptyList(),
    val riskLevel: RiskLevel = RiskLevel.SAFE,
    val riskReasons: List<String> = emptyList(),
    val firstSeenEpochMs: Long = System.currentTimeMillis(),
    val lastSeenEpochMs: Long = System.currentTimeMillis(),
    val webAdminPort: Int? = null,
    val rtspUrl: String = "",
    val onvifEndpoint: String = "",
    val categoryConfidence: Int = 0,
    val identityEvidence: List<String> = emptyList(),
    val stableFingerprintKey: String = ""
) {
    val displayName: String
        get() = customLabel.ifBlank {
            hostname.ifBlank {
                modelName.ifBlank { "$vendor ($ip)" }
            }
        }

    val uniqueKey: String
        get() {
            val normalizedMac = mac.trim().uppercase().replace('-', ':')
            return if (
                normalizedMac.isNotBlank() &&
                normalizedMac != "00:00:00:00:00:00" &&
                normalizedMac != "02:00:00:00:00:00" &&
                normalizedMac != "FF:FF:FF:FF:FF:FF"
            ) normalizedMac else ip
        }
}

@Serializable
enum class PacketProtocol {
    TCP, UDP, DNS, TLS, HTTP, ICMP, SYSLOG, NETFLOW, OTHER
}

@Serializable
enum class TrafficDirection {
    OUTBOUND, INBOUND, LAN_INTERNAL
}

@Serializable
enum class PacketAction {
    ALLOWED, FLAGGED, BLOCKED
}

@Serializable
data class PacketRecord(
    val id: Long,
    val timestampMs: Long = System.currentTimeMillis(),
    val protocol: PacketProtocol = PacketProtocol.OTHER,
    val direction: TrafficDirection = TrafficDirection.OUTBOUND,
    val srcIp: String,
    val srcPort: Int,
    val dstIp: String,
    val dstPort: Int,
    val sizeBytes: Int,
    val ttl: Int = 64,
    val tcpFlags: String = "",
    val hostOrSni: String = "",
    val l7Summary: String = "",
    val action: PacketAction = PacketAction.ALLOWED,
    val risk: RiskLevel = RiskLevel.SAFE,
    val threatReason: String = "",
    val sourceEngine: String = "VPN-DPI",
    val hexPreview: String = "",
    val ja4Fingerprint: String = ""
)

@Serializable
enum class RuleType(val labelVi: String) {
    BLOCK_DOMAIN("Chặn Domain / SNI"),
    BLOCK_IP("Chặn IP / CIDR"),
    BLOCK_PORT("Chặn Cổng Đích"),
    ALLOW_DOMAIN("Cho phép Domain (Whitelist)"),
    ALLOW_IP("Cho phép IP / CIDR (Whitelist)")
}

@Serializable
data class FirewallRule(
    val id: String,
    val type: RuleType = RuleType.BLOCK_IP,
    val value: String,
    val enabled: Boolean = true,
    val description: String = "",
    val hitCount: Long = 0,
    val createdAtMs: Long = System.currentTimeMillis(),
    val profileId: String = "",
    val origin: String = "LOCAL",
    val remotePolicyId: String = "",
    val expiresAtEpochMs: Long? = null
)

@Serializable
enum class AlertSeverity(val labelVi: String) {
    INFO("Thông tin"),
    WARNING("Cảnh báo"),
    HIGH("Nguy hiểm"),
    CRITICAL("Khẩn cấp")
}

@Serializable
enum class AlertCategory(val labelVi: String) {
    ROGUE_DEVICE("Thiết bị lạ"),
    ARP_SPOOF("Giả mạo ARP"),
    EXFILTRATION_DLP("Rò rỉ dữ liệu DLP"),
    DNS_TUNNEL("DNS Tunneling"),
    ATTACK_INTRUSION("Tấn công / Xâm nhập"),
    FIREWALL_BLOCK("Chặn tường lửa"),
    VULNERABILITY("Lỗ hổng dịch vụ"),
    WAN_OUTAGE("Sự cố WAN"),
    SYSLOG_SECURITY("Cảnh báo Router/Syslog")
}

@Serializable
data class SecurityAlert(
    val id: String,
    val timestampMs: Long = System.currentTimeMillis(),
    val severity: AlertSeverity = AlertSeverity.INFO,
    val category: AlertCategory = AlertCategory.VULNERABILITY,
    val title: String,
    val detail: String,
    val sourceIp: String = "",
    val targetIp: String = "",
    val acknowledged: Boolean = false,
    val profileId: String = ""
)

@Serializable
data class DlpDestinationStat(
    val destination: String,
    val ip: String,
    val bytesOut: Long,
    val bytesIn: Long,
    val packetCount: Long,
    val flaggedExfil: Boolean = false,
    val lastSeenMs: Long = System.currentTimeMillis()
)

@Serializable
data class LocalNetworkSnapshot(
    val isConnected: Boolean = false,
    val interfaceName: String = "",
    val localIp: String = "",
    val prefixLength: Int = 24,
    val subnetMask: String = "255.255.255.0",
    val subnetCidr: String = "",
    val gatewayIp: String = "",
    val gatewayMac: String = "",
    val dnsServers: List<String> = emptyList(),
    val wifiSsid: String = "",
    val wifiBssid: String = "",
    val rssiDbm: Int = 0,
    val linkSpeedMbps: Int = 0,
    val frequencyMhz: Int = 0,
    val transportType: String = "NONE"
)

@Serializable
data class WanTelemetry(
    val publicIp: String = "Đang kiểm tra...",
    val isp: String = "—",
    val asn: String = "—",
    val country: String = "—",
    val city: String = "—",
    val lastUpdatedMs: Long = 0L,
    val dnsIntegrityOk: Boolean = true,
    val dnsIntegrityNote: String = "Chưa kiểm tra",
    val downloadMbps: Double = 0.0,
    val uploadMbps: Double = 0.0,
    val speedTestStatus: String = "Sẵn sàng"
)

@Serializable
data class PingTargetStats(
    val label: String,
    val host: String,
    val lastRttMs: Long = -1,
    val minRttMs: Long = -1,
    val avgRttMs: Double = -1.0,
    val maxRttMs: Long = -1,
    val jitterMs: Double = 0.0,
    val sent: Int = 0,
    val lost: Int = 0,
    val historyMs: List<Long> = emptyList()
) {
    val lossPercent: Double
        get() = if (sent == 0) 0.0 else (lost.toDouble() / sent.toDouble()) * 100.0
}

@Serializable
enum class VpnInspectionMode(val labelVi: String, val subtitleVi: String) {
    FULL_DPI("Full DPI Firewall", "Kiểm tra & lọc toàn bộ TCP/UDP/DNS/TLS/HTTP + DLP + PCAP"),
    DNS_GUARD("DNS Guard (Siêu nhẹ)", "Chặn tên miền độc hại & phát hiện DNS Tunneling")
}

@Serializable
data class TrafficSample(
    val timestampMs: Long,
    val rxBytesPerSec: Long,
    val txBytesPerSec: Long,
    val packetsPerSec: Int
)

data class SslCertAuditResult(
    val host: String,
    val port: Int,
    val protocol: String,
    val cipherSuite: String,
    val subject: String,
    val issuer: String,
    val validFrom: String,
    val validUntil: String,
    val daysRemaining: Long,
    val sans: List<String>,
    val isSelfSigned: Boolean,
    val error: String? = null,
    val caTrusted: Boolean = false,
    val caError: String = ""
)

data class MikroTikResourceInfo(
    val identity: String = "",
    val boardName: String = "",
    val version: String = "",
    val uptime: String = "",
    val cpuLoadPercent: Int = 0,
    val freeMemoryBytes: Long = 0,
    val totalMemoryBytes: Long = 0,
    val interfaces: List<Map<String, String>> = emptyList(),
    val dhcpLeases: List<Map<String, String>> = emptyList(),
    val activeConnections: List<Map<String, String>> = emptyList(),
    val firewallRules: List<Map<String, String>> = emptyList(),
    val error: String? = null
)

data class SnmpVarBind(
    val oid: String,
    val name: String,
    val type: String,
    val value: String
)

data class OnvifProbeResult(
    val ip: String,
    val port: Int,
    val manufacturer: String = "",
    val model: String = "",
    val firmware: String = "",
    val serialNumber: String = "",
    val xAddr: String = "",
    val rtspCandidates: List<String> = emptyList(),
    val rtspStatus: String = "",
    val snapshotBytes: ByteArray? = null,
    val securityFindings: List<String> = emptyList(),
    val error: String? = null
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is OnvifProbeResult) return false
        if (ip != other.ip) return false
        if (port != other.port) return false
        if (manufacturer != other.manufacturer) return false
        if (model != other.model) return false
        if (firmware != other.firmware) return false
        if (serialNumber != other.serialNumber) return false
        if (xAddr != other.xAddr) return false
        if (rtspCandidates != other.rtspCandidates) return false
        if (rtspStatus != other.rtspStatus) return false
        if (snapshotBytes != null) {
            if (other.snapshotBytes == null) return false
            if (!snapshotBytes.contentEquals(other.snapshotBytes)) return false
        } else if (other.snapshotBytes != null) return false
        if (securityFindings != other.securityFindings) return false
        if (error != other.error) return false
        return true
    }

    override fun hashCode(): Int {
        var result = ip.hashCode()
        result = 31 * result + port
        result = 31 * result + manufacturer.hashCode()
        result = 31 * result + model.hashCode()
        result = 31 * result + firmware.hashCode()
        result = 31 * result + serialNumber.hashCode()
        result = 31 * result + xAddr.hashCode()
        result = 31 * result + rtspCandidates.hashCode()
        result = 31 * result + rtspStatus.hashCode()
        result = 31 * result + (snapshotBytes?.contentHashCode() ?: 0)
        result = 31 * result + securityFindings.hashCode()
        result = 31 * result + (error?.hashCode() ?: 0)
        return result
    }
}

// ==================== AI & KEYSTORE CREDENTIALS ====================

@Serializable
data class AiProviderConfig(
    val baseUrl: String = DEFAULT_AI_BASE_URL,
    val apiKey: String = "",
    val selectedModel: String = "",
    val availableModels: List<String> = emptyList(),
    val lastTestedMs: Long = 0L,
    val lastTestStatus: String = "Chưa kiểm tra"
) {
    val isConfigured: Boolean
        get() = baseUrl.isNotBlank() && apiKey.isNotBlank()

    override fun toString(): String =
        "AiProviderConfig(baseUrl=$baseUrl, apiKey=${if (apiKey.isNotBlank()) "***REDACTED***" else ""}, selectedModel=$selectedModel, availableModelsCount=${availableModels.size}, lastTestedMs=$lastTestedMs, lastTestStatus=$lastTestStatus)"

    companion object {
        const val DEFAULT_AI_BASE_URL = "https://9r.nobihome.vn/v1"
    }
}

@Serializable
enum class AiAnalysisMode(val labelVi: String, val subtitleVi: String) {
    USER_FRIENDLY_AUTOPILOT("AI Tự xử lý (Đơn giản)", "AI tự quét, tự tìm lỗi, tự sửa lỗi an toàn và trả kết quả dễ hiểu nhất"),
    DEEP_ROOT_CAUSE_FIX("Chẩn đoán & Fix sâu", "Xác định đúng tên thiết bị, đúng lỗi gốc, lời khuyên tối ưu & hướng dẫn fix từng bước"),
    AI_ROUTER_AUTOPILOT("AI Cấu hình Router", "Sinh & thực thi 1 chạm lệnh vá lỗi, siết bảo mật trực tiếp lên MikroTik/OpenWrt/SSH"),
    SOC_DIAGNOSIS("SOC 360°", "Chẩn đoán tổng thể, tương quan đa tầng & các bước xác minh an toàn"),
    THREAT_HUNT("Săn tấn công", "Truy tìm Evil Twin, MITM, C2, Port Scan & rò rỉ dữ liệu DLP"),
    ROUTER_LOG_ANALYSIS("Router / DPI", "Đọc log RouterOS/UniFi/OpenWrt, dịch vụ rủi ro & gói tin bị chặn"),
    WIFI_RF_OPTIMIZATION("Wi-Fi / Roaming", "Phân tích chồng kênh 2.4/5/6GHz, nhiễu RF & tối ưu Roaming"),
    CONFIG_DIFF_ADVISOR("Config Diff", "Sinh bản vá cấu hình MikroTik/OpenWrt/Cisco kèm Backup & Rollback"),
    FIREWALL_RULE_GEN("Sinh luật chặn", "Đề xuất luật chặn IP/Domain/Port để duyệt áp dụng 1 chạm")
}

@Serializable
data class AiSuggestedRule(
    val type: RuleType = RuleType.BLOCK_IP,
    val value: String,
    val reason: String
)

@Serializable
enum class RouterCommandTarget(val labelVi: String) {
    MIKROTIK_BLOCK_IP("MikroTik Chặn IP"),
    MIKROTIK_DISABLE_SERVICE("MikroTik Tắt Dịch vụ"),
    MIKROTIK_DNS_HARDEN("MikroTik Bảo mật DNS"),
    MIKROTIK_FIREWALL_DROP_PORT("MikroTik Chặn Port"),
    MIKROTIK_ISOLATE_WAN("MikroTik Cô lập Internet"),
    MIKROTIK_QOS_LIMIT("MikroTik Giới hạn Băng thông"),
    MIKROTIK_NAT_PORT_FORWARD("MikroTik Mở Port NAT"),
    MIKROTIK_WIFI_CONFIG("MikroTik Cấu hình Wi-Fi"),
    MIKROTIK_DHCP_STATIC("MikroTik Cố định IP DHCP"),
    MIKROTIK_REST("MikroTik REST API"),
    SSH_CLI("Router/Server SSH CLI"),
    LOCAL_DPI_RULE("DPI Firewall cục bộ")
}

@Serializable
enum class AiAuthorityLevel(val labelVi: String, val subtitleVi: String) {
    ADVISORY_ONLY(
        "Chỉ tư vấn",
        "AI chỉ phân tích và hướng dẫn; không tự thay đổi cấu hình mạng hay Router"
    ),
    SAFE_AUTO(
        "Tự sửa lỗi an toàn",
        "AI tự chặn kết nối độc hại và tắt cổng cleartext nguy hiểm; hỏi xác nhận với thay đổi lớn"
    ),
    FULL_AUTOPILOT(
        "Toàn quyền tối đa",
        "AI tự sao lưu và thực thi mọi lệnh cấu hình Router/Mạng/Trình duyệt đã sinh ra (vẫn chặn lệnh reset/xóa sạch trừ khi mở khóa)"
    )
}

@Serializable
enum class AiReasoningDepth(val labelVi: String) {
    FAST("Nhanh gọn"),
    DEEP("Chuyên sâu"),
    ARCHITECT("Toàn diện (Tối đa)")
}

@Serializable
enum class AiPersona(val labelVi: String, val subtitleVi: String) {
    AUTOPILOT_COMMANDER(
        "Chỉ huy Toàn quyền",
        "Chủ động gọi công cụ dò sâu Mesh/TV/LAN/WAN, tự sửa lỗi an toàn và kiểm chứng khép kín"
    ),
    NOC_ARCHITECT(
        "Kỹ sư NOC",
        "Chuyên sâu kiến trúc mạng, Mesh Backhaul, Bufferbloat/QoS, VLAN, MikroTik/OpenWrt/Cisco"
    ),
    SOC_HUNTER(
        "Thợ săn SOC",
        "Ưu tiên săn Evil Twin, máy lạ, lỗ hổng Camera/TV/ADB, DPI/DLP và khóa cứng tường lửa"
    ),
    GUARDIAN_HOME(
        "Bảo vệ Gia đình",
        "Giải thích cực kỳ dễ hiểu, ưu tiên Wi-Fi mượt, Smart TV/Camera ổn định và chống dùng chùa"
    )
}

@Serializable
data class AiToolCall(
    val toolName: String,
    val arg1: String = "",
    val arg2: String = "",
    val arg3: String = ""
)

@Serializable
data class AiToolExecutionRecord(
    val step: Int,
    val toolName: String,
    val target: String = "",
    val summary: String = "",
    val success: Boolean = true,
    val durationMs: Long = 0L
)

@Serializable
data class AiAdvancedSettings(
    val authorityLevel: AiAuthorityLevel = AiAuthorityLevel.SAFE_AUTO,
    val reasoningDepth: AiReasoningDepth = AiReasoningDepth.ARCHITECT,
    val persona: AiPersona = AiPersona.AUTOPILOT_COMMANDER,
    val enableLiveToolCalling: Boolean = true,
    val maxToolRounds: Int = 5,
    val enableAggressiveAudit: Boolean = false,
    val autoRenameDiscoveredDevices: Boolean = false,
    val temperature: Float = 0.15f,
    val maxTokens: Int = 4096,
    val historyTurns: Int = 8,
    val customSystemPrompt: String = "",
    val browserDesktopMode: Boolean = true,
    val browserAllowSelfSignedLan: Boolean = false,
    val browserAiAutoDrive: Boolean = false,
    val autoBackupBeforeRouterWrite: Boolean = true,
    val autoFallbackEnabled: Boolean = true
)

@Serializable
enum class WebDomActionType(val labelVi: String) {
    FILL("Điền ô nhập"),
    CLICK("Bấm nút / mục"),
    SELECT("Chọn danh sách"),
    TOGGLE("Bật/Tắt công tắc"),
    NAVIGATE("Mở đường dẫn")
}

@Serializable
data class WebDomAction(
    val id: String = "",
    val type: WebDomActionType = WebDomActionType.CLICK,
    val selectorOrTarget: String,
    val value: String = "",
    val description: String = ""
)

@Serializable
data class WebPageSnapshot(
    val url: String = "",
    val title: String = "",
    val headings: List<String> = emptyList(),
    val inputs: List<String> = emptyList(),
    val buttons: List<String> = emptyList(),
    val visibleText: String = "",
    val capturedAtMs: Long = System.currentTimeMillis()
)

@Serializable
enum class CommandRiskLevel(val labelVi: String) {
    SAFE("An toàn"),
    MODERATE("Trung bình"),
    HIGH_IMPACT("Tác động cao"),
    BLOCKED("Bị chặn bảo vệ")
}

@Serializable
data class AiRouterAction(
    val id: String = "",
    val target: RouterCommandTarget = RouterCommandTarget.LOCAL_DPI_RULE,
    val action: String,
    val payload: String,
    val description: String,
    val rollbackHint: String = "",
    val riskLevel: CommandRiskLevel = CommandRiskLevel.MODERATE,
    val safetyReason: String = "",
    val sessionId: String = "",
    val profileId: String = "",
    val profileEpoch: Long = 0L
)

@Serializable
data class RouterExecutionLog(
    val id: String,
    val timestampMs: Long = System.currentTimeMillis(),
    val routerName: String,
    val commandSummary: String,
    val success: Boolean,
    val output: String,
    val rollbackHint: String = ""
)

@Serializable
data class AiMessage(
    val id: String,
    val timestampMs: Long = System.currentTimeMillis(),
    val role: String, // "user" | "assistant" | "system"
    val modeLabel: String = "",
    val modelUsed: String = "",
    val content: String,
    val suggestedRules: List<AiSuggestedRule> = emptyList(),
    val suggestedRouterActions: List<AiRouterAction> = emptyList(),
    val suggestedAppCommands: List<AiAppCommand> = emptyList()
)

// ==================== WI-FI RF & CHANNEL OVERLAP ====================

@Serializable
data class WifiApRecord(
    val ssid: String,
    val bssid: String,
    val vendor: String,
    val rssiDbm: Int,
    val frequencyMhz: Int,
    val channel: Int,
    val band: String, // "2.4 GHz" | "5 GHz" | "6 GHz"
    val channelWidthMhz: Int,
    val capabilities: String,
    val securitySummary: String,
    val isInsecure: Boolean,
    val isCurrentAp: Boolean = false,
    val centerFreq0Mhz: Int = 0,
    val centerFreq1Mhz: Int = 0,
    val qbssUtilizationPct: Int? = null,
    val qbssStationCount: Int? = null,
    val mleMldMac: String = ""
)

@Serializable
data class ChannelCongestionInfo(
    val band: String,
    val channel: Int,
    val apCount: Int,
    val overlappingCount: Int,
    val strongestRssi: Int
)

@Serializable
data class WifiScanSnapshot(
    val scannedAtMs: Long = 0L,
    val isStaleWarning: Boolean = false,
    val permissionGranted: Boolean = true,
    val statusNote: String = "Chưa quét Wi-Fi",
    val accessPoints: List<WifiApRecord> = emptyList(),
    val congestion: List<ChannelCongestionInfo> = emptyList(),
    val recommended24Channel: Int = 1,
    val recommended5Channel: Int = 36,
    val recommended6GhzChannel: Int = 0
)

// ==================== MULTI-COMPANY SITE & ROUTER PROFILES ====================

@Serializable
enum class RouterConnectorType(val labelVi: String) {
    MIKROTIK_REST_HTTPS("MikroTik REST HTTPS"),
    MIKROTIK_BINARY_API("MikroTik Binary API (8728/8729)"),
    UNIFI_REST_HTTPS("UniFi OS / Controller HTTPS"),
    OPENWRT_SSH("OpenWrt (ubus / uci SSH)"),
    SSH_CLI("SSHv2 CLI (Cisco/Aruba/Ruijie/Linux)"),
    WEB_ADMIN("Web Admin (Omada/DrayTek/pfSense)")
}

@Serializable
data class RouterProfile(
    val id: String,
    val name: String,
    val vendor: String = "MikroTik",
    val connectorType: RouterConnectorType = RouterConnectorType.MIKROTIK_REST_HTTPS,
    val urlOrHost: String,
    val port: Int = 443,
    val mac: String = "",
    val username: String = "admin",
    val password: String = "",
    val allowSelfSignedLan: Boolean = false,
    val siteId: String = "",
    val networkProfileId: String = "",
    val notes: String = "",
    val pinnedCertSha256: String = ""
) {
    override fun toString(): String =
        "RouterProfile(id=$id, name=$name, vendor=$vendor, connectorType=$connectorType, urlOrHost=$urlOrHost, port=$port, mac=$mac, username=$username, password=${if (password.isNotBlank()) "***REDACTED***" else ""}, allowSelfSignedLan=$allowSelfSignedLan, siteId=$siteId, networkProfileId=$networkProfileId, pinnedCertSha256=${if (pinnedCertSha256.isNotBlank()) pinnedCertSha256.take(12) + "..." else ""})"
}

@Serializable
data class CompanySiteProfile(
    val id: String,
    val name: String,
    val expectedSsid: String = "",
    val expectedBssid: String = "",
    val expectedGatewayIp: String = "",
    val expectedSubnetCidr: String = "",
    val notes: String = "",
    val createdAtMs: Long = System.currentTimeMillis(),
    val expectedBssids: List<String> = emptyList()
)

@Serializable
data class ConfigBackupRecord(
    val id: String,
    val deviceIp: String,
    val deviceName: String,
    val source: String, // "SSH /export" | "MikroTik REST" | "Manual"
    val createdAtMs: Long = System.currentTimeMillis(),
    val content: String
)

data class MikroTikRestSnapshot(
    val url: String,
    val identity: String = "",
    val version: String = "",
    val boardName: String = "",
    val uptime: String = "",
    val cpuLoad: String = "",
    val freeMemory: String = "",
    val totalMemory: String = "",
    val interfacesCount: Int = 0,
    val interfacesSummary: List<String> = emptyList(),
    val dhcpLeasesCount: Int = 0,
    val dhcpLeasesSummary: List<String> = emptyList(),
    val dhcpLeaseEntries: List<DhcpLeaseEntry> = emptyList(),
    val wifiClientsSummary: List<String> = emptyList(),
    val ipServicesSummary: List<String> = emptyList(),
    val enabledInsecureServices: List<String> = emptyList(),
    val firewallFilterCount: Int = 0,
    val recentLogs: List<String> = emptyList(),
    val error: String? = null
)

@Serializable
data class DhcpLeaseEntry(
    val ip: String,
    val mac: String,
    val hostname: String = "",
    val status: String = ""
)

@Serializable
data class RoamingEvent(
    val timestampMs: Long = System.currentTimeMillis(),
    val ssid: String,
    val fromBssid: String,
    val toBssid: String,
    val rssiDbm: Int,
    val frequencyMhz: Int,
    val linkSpeedMbps: Int
)

@Serializable
data class CorrelatedFinding(
    val id: String,
    val severity: AlertSeverity = AlertSeverity.INFO,
    val title: String,
    val detail: String,
    val affectedIps: List<String> = emptyList(),
    val recommendedAction: String = ""
)

@Serializable
data class CorrelationReport(
    val generatedAtMs: Long = System.currentTimeMillis(),
    val healthScore: Int = 100,
    val threatLevelLabel: String = "Ổn định",
    val findings: List<CorrelatedFinding> = emptyList(),
    val evilTwinCount: Int = 0,
    val exposedOutboundCount: Int = 0,
    val fusedFromRouterCount: Int = 0
)

@Serializable
data class VpsSyncConfig(
    val baseUrl: String = DEFAULT_VPS_URL,
    val apiToken: String = "",
    val agentName: String = "Android-SOC-Admin",
    val autoSyncOnWatchdog: Boolean = false,
    val lastSyncMs: Long = 0L,
    val lastSyncStatus: String = "Chưa đồng bộ"
) {
    val isConfigured: Boolean get() = baseUrl.isNotBlank() && apiToken.isNotBlank()

    override fun toString(): String =
        "VpsSyncConfig(baseUrl=$baseUrl, apiToken=${if (apiToken.isNotBlank()) "***REDACTED***" else ""}, agentName=$agentName, autoSyncOnWatchdog=$autoSyncOnWatchdog, lastSyncMs=$lastSyncMs, lastSyncStatus=$lastSyncStatus)"

    companion object {
        const val DEFAULT_VPS_URL = "https://soc.tuannguyenminh.com"
    }
}

@Serializable
data class OtaUpdateInfo(
    val versionCode: Int,
    val versionName: String,
    val apkUrl: String,
    val sha256: String = "",
    val releaseNotes: String = "",
    val mandatory: Boolean = false
)

// ==================== AI AUTO-SENTINEL & SENSOR COVERAGE ====================

@Serializable
data class AiAutoObserverConfig(
    val enabled: Boolean = true,
    val cooldownMinutes: Int = 10,
    val notifyOnHighRisk: Boolean = true,
    val aiAutoFixSafeEnabled: Boolean = true,
    val autonomousStartupSweepEnabled: Boolean = true,
    val userCustomizedAutonomy: Boolean = false,
    val lastObservedFingerprint: String = "",
    val lastRunEpochMs: Long = 0L,
    val lastAttemptEpochMs: Long = 0L,
    val consecutiveFailures: Int = 0
)

@Serializable
enum class AiProposalKind {
    HIGH_RISK_APP_COMMAND,
    HIGH_RISK_ROUTER_ACTION,
    ENABLE_VPN_SHIELD,
    OPEN_MODEM_BROWSER,
    QUARANTINE_STRANGER,
    SUGGESTED_FIREWALL_RULE
}

@Serializable
enum class AiProposalStatus { PENDING, APPROVED, DISMISSED, EXPIRED }

@Serializable
data class AiRepairProposal(
    val id: String,
    val dedupKey: String,
    val profileId: String,
    val kind: AiProposalKind,
    val severity: AlertSeverity = AlertSeverity.WARNING,
    val titleVi: String,
    val reasonVi: String,
    val impactVi: String = "",
    val actionLabelVi: String,
    val secondaryLabelVi: String = "",
    val dismissLabelVi: String = "Bỏ qua",
    val requiresBiometric: Boolean = false,
    val isHighImpact: Boolean = false,
    val targetMode: VpnInspectionMode? = null,
    val targetUrl: String = "",
    val targetDeviceIp: String = "",
    val suggestedRule: AiSuggestedRule? = null,
    val routerAction: AiRouterAction? = null,
    val appCommand: AiAppCommand? = null,
    val status: AiProposalStatus = AiProposalStatus.PENDING,
    val createdAtMs: Long = System.currentTimeMillis(),
    val expiresAtMs: Long = 0L,
    val sessionId: String = "",
    val profileEpoch: Long = 0L
)

@Serializable
data class AiAutoActionRecord(
    val id: String,
    val profileId: String,
    val timestampMs: Long = System.currentTimeMillis(),
    val source: String = "AI_AUTONOMOUS",
    val titleVi: String,
    val detailVi: String = "",
    val verifiedOk: Boolean = true,
    val undoToken: String = "",
    val undoPayload: String = "",
    val undone: Boolean = false
)

data class AiAutonomyRuntimeStatus(
    val active: Boolean = true,
    val runningCycle: Boolean = false,
    val stageLabelVi: String = "AI đang tự bảo vệ 24/7",
    val engineMode: String = "OFFLINE_BRAIN",
    val lastCycleAtMs: Long = 0L,
    val lastSummaryVi: String = "",
    val autoFixedCount24h: Int = 0,
    val pendingProposalCount: Int = 0
)

@Serializable
enum class SimpleHealthStatus(val labelVi: String) {
    AN_TOAN("Mạng khỏe & An toàn"),
    CAN_CHU_Y("Có vấn đề cần xử lý"),
    NGUY_HIEM("Cảnh báo lỗi nghiêm trọng")
}

@Serializable
data class SimpleIssueItem(
    val title: String,
    val severity: AlertSeverity = AlertSeverity.WARNING,
    val explanation: String,
    val howToFix: String
)

@Serializable
data class AiFinalUserReport(
    val generatedAtMs: Long = System.currentTimeMillis(),
    val userRequest: String = "",
    val status: SimpleHealthStatus = SimpleHealthStatus.AN_TOAN,
    val headline: String = "",
    val plainSummary: String = "",
    val foundIssues: List<SimpleIssueItem> = emptyList(),
    val autoFixedItems: List<String> = emptyList(),
    val bestAdvice: List<String> = emptyList(),
    val pendingActions: List<AiRouterAction> = emptyList(),
    val pendingRules: List<AiSuggestedRule> = emptyList(),
    val technicalReport: String = "",
    val modelUsed: String = "",
    val devicesChecked: Int = 0,
    val wifiApsChecked: Int = 0,
    val verifiedAfterFixItems: List<String> = emptyList(),
    val aiToolHistory: List<AiToolExecutionRecord> = emptyList(),
    val rootCauseConfidencePct: Int = 0,
    val overallScore: Int = 100,
    val pendingAppCommands: List<AiAppCommand> = emptyList(),
    val modelUsedStatus: String = ""
)

@Serializable
data class AiExecutiveVerdict(
    val generatedAtMs: Long = 0L,
    val severity: AlertSeverity = AlertSeverity.INFO,
    val headline: String = "",
    val summary: String = "",
    val immediateAction: String = "",
    val modelUsed: String = "",
    val suggestedRules: List<AiSuggestedRule> = emptyList(),
    val suggestedRouterActions: List<AiRouterAction> = emptyList(),
    val suggestedAppCommands: List<AiAppCommand> = emptyList()
)

data class SensorCoverageItem(
    val key: String,
    val label: String,
    val active: Boolean,
    val detail: String
)

data class EnterpriseConnectorSnapshot(
    val vendorLabel: String,
    val host: String,
    val summary: String,
    val metrics: List<Pair<String, String>> = emptyList(),
    val devicesOrClients: List<String> = emptyList(),
    val rawOutput: String = "",
    val error: String? = null
)

/**
 * Legacy v1.9 per-network workspace cache (kept for seamless automatic migration into NetworkProfile).
 */
@Serializable
data class NetworkWorkspaceSnapshot(
    val networkKey: String,
    val networkLabel: String = "",
    val savedAtMs: Long = System.currentTimeMillis(),
    val devices: List<NetworkDevice> = emptyList(),
    val alerts: List<SecurityAlert> = emptyList(),
    val knownGatewayMac: String = "",
    val roamingHistory: List<RoamingEvent> = emptyList(),
    val aiExecutiveVerdict: AiExecutiveVerdict? = null,
    val lastFinalUserReport: AiFinalUserReport? = null
)

@Serializable
enum class AppExperienceMode(val labelVi: String, val subtitleVi: String) {
    SIMPLE("Phổ thông", "Đơn giản, dễ hiểu, không thuật ngữ kỹ thuật — AI tự làm hết"),
    IT_PRO("Kỹ sư IT", "Đầy đủ 5 tab NOC/SOC, DPI Firewall, RouterOS/SSH/SNMP & Công cụ mạng")
}

@Serializable
data class GatewayHardwareSignature(
    val gatewayIp: String = "",
    val vendor: String = "",
    val modelHint: String = "",
    val httpTitle: String = "",
    val httpServer: String = "",
    val tlsCertThumbprint: String = "",
    val tlsSubjectCn: String = "",
    val tlsSelfSigned: Boolean = false,
    val sshBanner: String = "",
    val snmpSysDescr: String = "",
    val openMgmtPorts: List<Int> = emptyList(),
    val tr069Exposed: Boolean = false,
    val httpCleartextBasicAuth: Boolean = false,
    val upnpExposed: Boolean = false,
    val probedAtMs: Long = 0L
) {
    val compositeHardwareId: String
        get() = listOf(vendor, modelHint, httpTitle, httpServer, sshBanner, snmpSysDescr)
            .map { it.trim().lowercase() }
            .filter { it.isNotBlank() }
            .distinct()
            .joinToString("|")
            .take(180)

    val friendlyRouterLabel: String
        get() = modelHint.ifBlank {
            when {
                vendor.isNotBlank() && httpTitle.isNotBlank() -> "$vendor (${httpTitle.take(22)})"
                vendor.isNotBlank() -> vendor
                httpTitle.isNotBlank() -> httpTitle.take(26)
                else -> ""
            }
        }
}

@Serializable
enum class BottleneckOrigin(val labelVi: String, val plainUserVi: String) {
    HEALTHY("Đường truyền ổn định", "Wi-Fi và đường truyền nhà mạng đều đang ổn định"),
    WIFI_LOCAL_BOTTLENECK("Nghẽn Wi-Fi / LAN nội bộ", "Mạng chậm do sóng Wi-Fi hoặc cục phát trong nhà bị nhiễu/quá tải"),
    ISP_WAN_BOTTLENECK("Nghẽn đường truyền nhà mạng (ISP)", "Wi-Fi trong nhà tốt nhưng đường truyền ra ngoài của nhà mạng đang chậm hoặc mất gói"),
    DNS_BOTTLENECK("Máy chủ DNS chậm / lỗi", "Đường truyền nhanh nhưng khâu tra địa chỉ web (DNS) bị chậm hoặc gặp trục trặc"),
    WAN_OFFLINE("Mất kết nối Internet", "Đã nối vào cục phát Wi-Fi nhưng không có tín hiệu Internet ra ngoài")
}

@Serializable
data class LayerLatencyMetric(
    val label: String,
    val host: String,
    val sent: Int = 0,
    val lost: Int = 0,
    val avgMs: Double = -1.0,
    val minMs: Long = -1L,
    val maxMs: Long = -1L,
    val jitterMs: Double = 0.0
) {
    val lossPercent: Double
        get() = if (sent <= 0) 0.0 else (lost.toDouble() / sent.toDouble()) * 100.0
}

@Serializable
data class DeepForensicsReport(
    val capturedAtMs: Long = 0L,
    val gatewaySig: GatewayHardwareSignature = GatewayHardwareSignature(),
    val gatewayLatency: LayerLatencyMetric = LayerLatencyMetric("Cục phát Wi-Fi", ""),
    val ispDnsLatency: LayerLatencyMetric = LayerLatencyMetric("DNS Nhà mạng", ""),
    val cloudflareLatency: LayerLatencyMetric = LayerLatencyMetric("Internet 1.1.1.1", "1.1.1.1"),
    val googleLatency: LayerLatencyMetric = LayerLatencyMetric("Internet 8.8.8.8", "8.8.8.8"),
    val bottleneckOrigin: BottleneckOrigin = BottleneckOrigin.HEALTHY,
    val bottleneckExplanationVi: String = "",
    val localDnsLookupMs: Long = -1L,
    val cloudflareDnsLookupMs: Long = -1L,
    val dnsHijackSuspected: Boolean = false,
    val dnsHijackDetail: String = "",
    val doubleNatDetected: Boolean = false,
    val cgnatDetected: Boolean = false,
    val natPathSummary: String = "",
    val captivePortalDetected: Boolean = false,
    val httpsHandshakeMs: Long = -1L,
    val wifiCongestionScore: Int = 0, // 0..100 (higher = more congested)
    val wifiInterferenceSummary: String = "",
    val deepAuditedHostsCount: Int = 0,
    val bufferbloatIdleMs: Double = -1.0,
    val bufferbloatLoadedMs: Double = -1.0,
    val bufferbloatDeltaMs: Double = 0.0,
    val bufferbloatGrade: String = "",
    val mtuProbeOk: Boolean = true,
    val mtuNote: String = "",
    val ipv6Active: Boolean = false,
    val ipv6LeakWarning: String = "",
    val hiddenFaults: List<String> = emptyList(),
    val forensicSummaryLines: List<String> = emptyList()
)

@Serializable
data class MeshNodeInfo(
    val nodeId: String,
    val label: String,
    val vendor: String = "",
    val role: String = "Node Vệ tinh (Satellite)",
    val primaryBssid: String = "",
    val radios: List<WifiApRecord> = emptyList(),
    val matchedLanIp: String = "",
    val matchedLanMac: String = "",
    val bestRssiDbm: Int = -100,
    val bands: List<String> = emptyList(),
    val channels: List<Int> = emptyList(),
    val supports80211r: Boolean = false,
    val supports80211k: Boolean = false,
    val supports80211v: Boolean = false,
    val wifiStandardLabel: String = "",
    val isCurrentConnected: Boolean = false,
    val suspectedRogue: Boolean = false
)

@Serializable
data class MeshTopologyReport(
    val analyzedAtMs: Long = 0L,
    val ssid: String = "",
    val isMeshDetected: Boolean = false,
    val nodeCount: Int = 0,
    val radioCount: Int = 0,
    val nodes: List<MeshNodeInfo> = emptyList(),
    val connectedNodeId: String = "",
    val connectedRssiDbm: Int = 0,
    val strongestNodeId: String = "",
    val strongestRssiDbm: Int = 0,
    val stickyClientDetected: Boolean = false,
    val stickyClientDeltaDbm: Int = 0,
    val backhaulOverlapCount: Int = 0,
    val rogueMeshCount: Int = 0,
    val roamingScore: Int = 100,
    val meshHealthScore: Int = 100,
    val fastRoamingSummary: String = "",
    val issues: List<String> = emptyList(),
    val recommendations: List<String> = emptyList()
)

// ==================== DEEP ACTIVE AUDIT, UPNP IGD, UPSTREAM ONT & KERNEL TELEMETRY (v2.5) ====================

@Serializable
data class ExploitFinding(
    val id: String,
    val targetIp: String,
    val targetName: String = "",
    val port: Int = 0,
    val protocol: String = "TCP",
    val title: String,
    val severity: RiskLevel = RiskLevel.HIGH,
    val cvssScore: Double = 7.5,
    val category: String = "",
    val wireProof: String = "",
    val remediation: String = "",
    val verifiedAtMs: Long = System.currentTimeMillis()
)

@Serializable
data class UpnpPortMapping(
    val externalPort: Int,
    val protocol: String,
    val internalClient: String,
    val internalPort: Int,
    val enabled: Boolean = true,
    val description: String = "",
    val leaseDurationSec: Long = 0L
)

@Serializable
data class UpnpIgdAuditReport(
    val gatewayIp: String = "",
    val locationUrl: String = "",
    val controlUrl: String = "",
    val serviceType: String = "",
    val externalIp: String = "",
    val connectionStatus: String = "",
    val uptimeSeconds: Long = 0L,
    val maxUpstreamBps: Long = 0L,
    val maxDownstreamBps: Long = 0L,
    val portMappings: List<UpnpPortMapping> = emptyList(),
    val riskyMappingsCount: Int = 0,
    val auditedAtMs: Long = 0L,
    val errorNote: String = ""
)

@Serializable
data class UpstreamModemFinding(
    val ip: String,
    val hopNumber: Int = 2,
    val reachableVia: String = "",
    val signature: GatewayHardwareSignature = GatewayHardwareSignature(),
    val notes: String = ""
)

@Serializable
data class KernelSocketEntry(
    val protocol: String,
    val localAddr: String,
    val localPort: Int,
    val remoteAddr: String = "",
    val remotePort: Int = 0,
    val state: String = "",
    val uid: Int = -1,
    val processName: String = ""
)

@Serializable
data class PrivilegedKernelReport(
    val rootAvailable: Boolean = false,
    val privilegeLevel: String = "Android App Sandbox",
    val arpNeighbors: Map<String, String> = emptyMap(),
    val ipv6Neighbors: List<String> = emptyList(),
    val routeTables: List<String> = emptyList(),
    val listeningSockets: List<KernelSocketEntry> = emptyList(),
    val establishedSocketsCount: Int = 0,
    val wifiPhySummary: String = "",
    val activeAndroidNetworks: List<String> = emptyList(),
    val privateDnsMode: String = "",
    val systemHttpProxy: String = "",
    val rawDiagnostics: String = "",
    val probedAtMs: Long = 0L
)

@Serializable
data class DeepSystemAuditReport(
    val auditedAtMs: Long = 0L,
    val targetsAuditedCount: Int = 0,
    val exploitFindings: List<ExploitFinding> = emptyList(),
    val upnpIgdReport: UpnpIgdAuditReport? = null,
    val snmpHarvestedMacs: Map<String, String> = emptyMap(),
    val snmpRouterSystemInfo: String = "",
    val snmpRoutes: List<String> = emptyList(),
    val upstreamModems: List<UpstreamModemFinding> = emptyList(),
    val kernelReport: PrivilegedKernelReport? = null,
    val auditDurationMs: Long = 0L,
    val summaryLine: String = ""
) {
    val criticalCount: Int get() = exploitFindings.count { it.severity == RiskLevel.CRITICAL }
    val highCount: Int get() = exploitFindings.count { it.severity == RiskLevel.HIGH }
}

/**
 * First-class isolated Network Profile (v2.1+).
 * Auto-created & auto-recalled via multi-signal hardware/modem/ISP fingerprinting
 * (Wi-Fi SSID/BSSID, Gateway MAC, Router TLS Cert SHA-256, Modem Model/Title/SSH, ISP ASN, DNS & WAN IP).
 */
@Serializable
data class NetworkProfile(
    val id: String,
    val name: String,
    val transportType: String = "WI-FI",
    val networkKey: String = "",
    val ssid: String = "",
    val bssid: String = "",
    val subnetCidr: String = "",
    val gatewayIp: String = "",
    val gatewayMac: String = "",
    val dnsSignature: String = "",
    val lastPublicIp: String = "",
    val wanIpPrefix: String = "",
    val ispName: String = "",
    val ispAsn: String = "",
    val gatewayVendor: String = "",
    val gatewayModel: String = "",
    val gatewayHardwareSig: String = "",
    val gatewayCertThumbprint: String = "",
    val autoMatched: Boolean = true,
    val createdAtMs: Long = System.currentTimeMillis(),
    val lastActiveAtMs: Long = System.currentTimeMillis(),
    val devices: List<NetworkDevice> = emptyList(),
    val alerts: List<SecurityAlert> = emptyList(),
    val knownGatewayMac: String = "",
    val roamingHistory: List<RoamingEvent> = emptyList(),
    val aiMessages: List<AiMessage> = emptyList(),
    val aiExecutiveVerdict: AiExecutiveVerdict? = null,
    val lastFinalUserReport: AiFinalUserReport? = null,
    val lastForensicsReport: DeepForensicsReport? = null,
    val lastMeshReport: MeshTopologyReport? = null,
    val lastDeepAuditReport: DeepSystemAuditReport? = null,
    val routerExecLogs: List<RouterExecutionLog> = emptyList(),
    val configBackups: List<ConfigBackupRecord> = emptyList(),
    val customBookmarks: List<String> = emptyList(),
    val localFirewallRules: List<FirewallRule> = emptyList(),
    val customSlaTargets: List<PingTargetStats> = emptyList(),
    val aiCommandAuditLogs: List<AiCommandAuditEntry> = emptyList(),
    val pendingHighRiskCommands: List<AiAppCommand> = emptyList(),
    val lastAutonomousCycleMs: Long = 0L,
    val lastAutonomousMode: String = "",
    val lastAutonomousSummaryVi: String = "",
    val lastObservedFingerprint: String = "",
    val aiAutoActions: List<AiAutoActionRecord> = emptyList(),
    val aiProposals: List<AiRepairProposal> = emptyList()
)

data class NetworkSwitchNotice(
    val previousLabel: String,
    val currentLabel: String,
    val currentKey: String,
    val restoredFromCache: Boolean,
    val restoredDeviceCount: Int,
    val switchedAtMs: Long = System.currentTimeMillis(),
    val profileId: String = "",
    val profileName: String = "",
    val isManualSwitch: Boolean = false,
    val disambiguatedByWanIp: Boolean = false
)

// ==================== AI COMMAND OS MODELS (v2.6.0) ====================

@Serializable
enum class AiCommandSubsystem(val labelVi: String) {
    AI_MODEL("AI Model & Provider"),
    APP_CONTROL("Điều khiển Ứng dụng"),
    PROFILE_SITE("Hồ sơ & Site Công ty"),
    SECURITY_VPN("VPN, Firewall & Bảo mật"),
    NETWORK_AUDIT("Kiểm toán & Sửa lỗi Mạng"),
    MODEM_ROUTER("Modem Web & Router CLI/API")
}

@Serializable
enum class AiAppCommandTarget(val labelVi: String, val subsystem: AiCommandSubsystem) {
    // AI Model Management
    AI_MODEL_SCAN("Quét danh sách Model AI", AiCommandSubsystem.AI_MODEL),
    AI_MODEL_SELECT("Chuyển Model AI", AiCommandSubsystem.AI_MODEL),
    AI_MODEL_TEST("Kiểm tra kết nối AI API", AiCommandSubsystem.AI_MODEL),
    AI_MODEL_CONFIGURE("Cài đặt thông số/Provider AI", AiCommandSubsystem.AI_MODEL),
    AI_MODEL_AUTO_FALLBACK("Tự động dò & dự phòng Model AI", AiCommandSubsystem.AI_MODEL),

    // App Modules & Settings Control
    APP_SET_EXPERIENCE_MODE("Chuyển chế độ Phổ thông / Kỹ sư IT", AiCommandSubsystem.APP_CONTROL),
    APP_NAVIGATE("Điều hướng màn hình ứng dụng", AiCommandSubsystem.APP_CONTROL),
    APP_OPEN_MODEM_BROWSER("Mở Trình duyệt Quản trị Modem/Router", AiCommandSubsystem.MODEM_ROUTER),
    APP_VPN_CONTROL("Điều khiển DPI Firewall VPN", AiCommandSubsystem.SECURITY_VPN),
    APP_WATCHDOG_CONTROL("Bật/Tắt Watchdog 24/7", AiCommandSubsystem.APP_CONTROL),
    APP_COLLECTOR_CONTROL("Bật/Tắt Syslog/NetFlow Collector", AiCommandSubsystem.APP_CONTROL),
    APP_AI_OBSERVER_CONTROL("Bật/Tắt AI Tự động quan sát nền", AiCommandSubsystem.APP_CONTROL),
    APP_SLA_MONITOR_CONTROL("Điều khiển SLA Ping Monitor", AiCommandSubsystem.APP_CONTROL),
    APP_THEME_CONTROL("Đổi giao diện Sáng / Tối", AiCommandSubsystem.APP_CONTROL),
    APP_AUTO_PROFILE_SWITCH("Bật/Tắt Tự động chuyển Profile mạng", AiCommandSubsystem.PROFILE_SITE),
    APP_DLP_THRESHOLD("Cài đặt ngưỡng cảnh báo DLP (MB)", AiCommandSubsystem.SECURITY_VPN),
    APP_FIREWALL_RULE("Thêm/Bật/Tắt luật DPI Firewall", AiCommandSubsystem.SECURITY_VPN),
    APP_SLA_TARGET("Thêm/Xóa mục tiêu đo SLA", AiCommandSubsystem.APP_CONTROL),
    APP_VPS_SYNC("Đồng bộ / Kiểm tra VPS SOC & OTA", AiCommandSubsystem.APP_CONTROL),
    PLAYBOOK_LIST("Xem danh sách Playbook tự động", AiCommandSubsystem.SECURITY_VPN),
    PLAYBOOK_MANAGE("Bật/Tắt Playbook phòng thủ an toàn", AiCommandSubsystem.SECURITY_VPN),

    // Network Profile & Company Site Control
    PROFILE_SWITCH("Chuyển Network Profile", AiCommandSubsystem.PROFILE_SITE),
    PROFILE_CREATE("Tạo Network Profile mới", AiCommandSubsystem.PROFILE_SITE),
    PROFILE_RENAME("Đổi tên Network Profile", AiCommandSubsystem.PROFILE_SITE),
    SITE_MANAGE("Tạo / Chọn Company Site", AiCommandSubsystem.PROFILE_SITE),

    // High-Risk / Destructive Operations (ALWAYS Confirmation-Gated)
    ROUTER_REBOOT("Khởi động lại Router / Modem", AiCommandSubsystem.MODEM_ROUTER),
    ROUTER_FACTORY_RESET("Khôi phục cài đặt gốc Router", AiCommandSubsystem.MODEM_ROUTER),
    ROUTER_WIFI_PASSWORD_CHANGE("Đổi mật khẩu Wi-Fi / Admin Router", AiCommandSubsystem.MODEM_ROUTER),
    PROFILE_DELETE("Xóa Network Profile", AiCommandSubsystem.PROFILE_SITE),
    PROFILE_RESET_DATA("Xóa sạch dữ liệu mạng của Profile", AiCommandSubsystem.PROFILE_SITE),
    WIPE_CREDENTIALS("Xóa sạch API Key & mật khẩu Keystore", AiCommandSubsystem.SECURITY_VPN),
    DISABLE_SECURITY_SHIELD("Tắt FLAG_SECURE hoặc Khóa sinh trắc học", AiCommandSubsystem.SECURITY_VPN)
}

@Serializable
data class AiAppCommand(
    val id: String = "",
    val target: AiAppCommandTarget = AiAppCommandTarget.APP_NAVIGATE,
    val action: String,
    val payload: String,
    val description: String,
    val rollbackHint: String = "",
    val undoPayload: String = "",
    val riskLevel: CommandRiskLevel = CommandRiskLevel.SAFE,
    val requiresExplicitConfirm: Boolean = false,
    val safetyReason: String = "",
    val sessionId: String = "",
    val profileId: String = "",
    val profileEpoch: Long = 0L,
    val targetRouterId: String = ""
)

@Serializable
data class AiCommandAuditEntry(
    val id: String,
    val timestampMs: Long = System.currentTimeMillis(),
    val profileId: String = "",
    val subsystem: AiCommandSubsystem = AiCommandSubsystem.APP_CONTROL,
    val commandName: String,
    val targetLabel: String,
    val summary: String,
    val success: Boolean,
    val riskLevel: CommandRiskLevel = CommandRiskLevel.SAFE,
    val autoExecuted: Boolean = false,
    val requiresConfirm: Boolean = false,
    val rollbackHint: String = "",
    val undoToken: String = "",
    val undone: Boolean = false,
    val durationMs: Long = 0L
)

data class AiUiEvent(
    val tabName: String = "",
    val subTab: Int? = null,
    val browserUrl: String? = null,
    val experienceMode: AppExperienceMode? = null,
    val requestVpnConsent: Boolean = false,
    val desiredVpnMode: VpnInspectionMode? = null,
    val nonce: Long = System.nanoTime()
)

data class AiModelProbeCandidate(
    val modelId: String,
    val ok: Boolean,
    val latencyMs: Long,
    val error: String = ""
)

data class AiModelFallbackResult(
    val success: Boolean,
    val selectedModel: String = "",
    val testedCandidates: List<AiModelProbeCandidate> = emptyList(),
    val latencyMs: Long = 0L,
    val error: String = ""
)

// ==================== v3.0.0 ("2027 FLAGSHIP") MODELS ====================

@Serializable
enum class ShieldPackId(val assetFileName: String, val labelVi: String, val subtitleVi: String) {
    MALWARE_C2(
        assetFileName = "malware_c2.txt.gz",
        labelVi = "Chặn Mã độc & C2",
        subtitleVi = "Chặn tên miền mã độc, ransomware, botnet & máy chủ điều khiển C2"
    ),
    PHISHING_VN(
        assetFileName = "phishing_vn.txt.gz",
        labelVi = "Chống Lừa đảo VN",
        subtitleVi = "Chặn giả mạo ngân hàng, ví điện tử & trang lừa đảo tại Việt Nam"
    ),
    ADS_TRACKERS(
        assetFileName = "ads_trackers.txt.gz",
        labelVi = "Chặn Quảng cáo & Theo dõi",
        subtitleVi = "Giảm theo dõi hành vi chéo ứng dụng và telemetry quảng cáo"
    ),
    IOT_TELEMETRY(
        assetFileName = "iot_telemetry.txt.gz",
        labelVi = "Chặn Telemetry IoT / TV",
        subtitleVi = "Hạn chế Smart TV, Camera & thiết bị IoT gửi dữ liệu về hãng"
    ),
    FAMILY_SAFE(
        assetFileName = "family_safe.txt.gz",
        labelVi = "An toàn Gia đình",
        subtitleVi = "Chặn nội dung người lớn, cờ bạc và website không an toàn"
    )
}

@Serializable
data class DomainTrafficStat(
    val domain: String,
    val queryCount: Long = 0L,
    val bytesOut: Long = 0L,
    val bytesIn: Long = 0L,
    val blockedCount: Long = 0L,
    val categoryPackId: String = "",
    val lastSeenMs: Long = 0L
)

@Serializable
data class RunningStat(
    val count: Long = 0L,
    val mean: Double = 0.0,
    val m2: Double = 0.0,
    val ewma: Double = 0.0
)

@Serializable
data class DeviceBehaviorRecord(
    val mac: String,
    val hourlyPresenceBitmask: Int = 0,
    val dayOfWeekBitmask: Int = 0,
    val seenCount: Long = 0L,
    val typicalPorts: List<Int> = emptyList(),
    val lastSeenMs: Long = 0L
)

@Serializable
data class HourlyTrendBucket(
    val hourEpoch: Long,
    val avgHealthScore: Int = 100,
    val avgWanRttMs: Double = 0.0,
    val blockedCount: Long = 0L
)

@Serializable
data class ProfileBaseline(
    val profileId: String,
    val wanGatewayRtt: RunningStat = RunningStat(),
    val internetRtt: RunningStat = RunningStat(),
    val packetLossPct: RunningStat = RunningStat(),
    val onlineDeviceCount: RunningStat = RunningStat(),
    val wifiUtilPct: RunningStat = RunningStat(),
    val consecutiveAnomalyTicks: Map<String, Int> = emptyMap(),
    val deviceBehaviors: Map<String, DeviceBehaviorRecord> = emptyMap(),
    val trendBuckets: List<HourlyTrendBucket> = emptyList(),
    val updatedAtMs: Long = 0L
)

@Serializable
enum class PlaybookTriggerType {
    ROGUE_DEVICE_OFF_HOURS,
    DNS_OR_PROXY_HIJACK,
    C2_OR_SCAN_BURST,
    WAN_LATENCY_DRIFT,
    MESH_OR_AUDIT_CRITICAL
}

/**
 * Strictly SAFE/MODERATE reversible automated Playbook actions.
 * Destructive / HIGH_IMPACT mutations are structurally unrepresentable here (Fail-Closed).
 */
@Serializable
enum class PlaybookActionType {
    TEMP_DPI_QUARANTINE_TTL,
    TIMED_PCAP_60S,
    TARGETED_DEEP_AUDIT,
    SHIELD_PACK_ENABLE,
    NOTIFY_HIGH_PRIORITY
}

@Serializable
data class AutomationPlaybook(
    val id: String,
    val profileId: String,
    val name: String,
    val description: String,
    val enabled: Boolean,
    val triggerType: PlaybookTriggerType,
    val thresholdParams: Map<String, String> = emptyMap(),
    val actionType: PlaybookActionType,
    val actionParams: Map<String, String> = emptyMap(),
    val ttlMinutes: Int = 60,
    val cooldownMinutes: Int = 15,
    val lastTriggeredMs: Long = 0L
)

@Serializable
data class PlaybookRunRecord(
    val id: String,
    val playbookId: String,
    val profileId: String,
    val timestampMs: Long,
    val triggerSummary: String,
    val actionTaken: String,
    val undoPayload: String = "",
    val undone: Boolean = false
)

@Serializable
enum class AiDialect(val labelVi: String) {
    OPENAI_COMPAT("OpenAI Compatible"),
    GEMINI_NATIVE("Google Gemini"),
    ANTHROPIC_NATIVE("Anthropic Claude")
}

@Serializable
data class AiProviderSlot(
    val id: String,
    val displayName: String,
    val dialect: AiDialect = AiDialect.OPENAI_COMPAT,
    val baseUrl: String,
    val apiKey: String = "",
    val model: String = "",
    val enabled: Boolean = true,
    val priority: Int = 0
) {
    val isConfigured: Boolean
        get() = enabled && baseUrl.isNotBlank() && apiKey.isNotBlank()

    override fun toString(): String =
        "AiProviderSlot(id=$id, displayName=$displayName, dialect=$dialect, baseUrl=$baseUrl, apiKey=${if (apiKey.isNotBlank()) "***REDACTED***" else ""}, model=$model, enabled=$enabled, priority=$priority)"
}

@Serializable
data class AiHubConfig(
    val slots: List<AiProviderSlot> = emptyList(),
    val activeSlotId: String = "",
    val autoFailoverEnabled: Boolean = true
) {
    val enabledConfiguredSlots: List<AiProviderSlot>
        get() = slots.filter { it.isConfigured }

    val isConfigured: Boolean
        get() = enabledConfiguredSlots.isNotEmpty()

    fun effectiveActiveSlot(): AiProviderSlot? {
        val configured = enabledConfiguredSlots
        return configured.firstOrNull { it.id == activeSlotId }
            ?: configured.minByOrNull { it.priority }
    }

    override fun toString(): String =
        "AiHubConfig(slotsCount=${slots.size}, activeSlotId=$activeSlotId, autoFailoverEnabled=$autoFailoverEnabled, slots=$slots)"
}

@Serializable
data class SshKnownHostPin(
    val networkProfileId: String,
    val targetKey: String,
    val keyType: String = "",
    val sha256Fingerprint: String,
    val firstSeenMs: Long = 0L,
    val lastVerifiedMs: Long = 0L
)

@Serializable
data class LanTlsCertPin(
    val networkProfileId: String,
    val targetKey: String,
    val sha256Fingerprint: String,
    val subjectCn: String = "",
    val issuerCn: String = "",
    val firstSeenMs: Long = 0L
)

@Serializable
data class FleetIocNotice(
    val id: String,
    val type: RuleType = RuleType.BLOCK_DOMAIN,
    val value: String,
    val siteCount: Int = 0,
    val sites: List<String> = emptyList(),
    val severity: AlertSeverity = AlertSeverity.HIGH,
    val lastSeenMs: Long = 0L,
    val blockedLocally: Boolean = false
)

@Serializable
enum class ConsumerNavTab(val labelVi: String) {
    HOME("Trang chủ"),
    DEVICES("Thiết bị"),
    SETTINGS("Cài đặt")
}
