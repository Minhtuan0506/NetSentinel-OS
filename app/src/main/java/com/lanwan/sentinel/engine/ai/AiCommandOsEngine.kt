package com.lanwan.sentinel.engine.ai

import com.lanwan.sentinel.model.*
import java.util.UUID

/**
 * NetSentinel OS v3.0.0 — AI Command OS Master Orchestrator Engine.
 *
 * Centralizes:
 * 1. Unified 40-tool ReAct catalog across all 6 subsystems (`AI_COMMAND_TOOLS`).
 * 2. `[APP_CMD:TARGET|ACTION|PAYLOAD|DESCRIPTION|ROLLBACK]` directive parser (with nested bracket support).
 * 3. Strict safety & autonomy classifier (`classifyAppCommand`, `splitAppCommandsByAuthority`):
 *    - Rejects raw shell-injection payloads and destructive playbook mutations as `BLOCKED`.
 *    - Enforces `requiresExplicitConfirm = true` + `HIGH_IMPACT` on destructive/high-risk operations
 *      even under `FULL_AUTOPILOT`.
 *    - Allows autonomous execution of all safe/moderate inspection, model management, app service,
 *      profile/site, firewall, safe playbook, and modem browser navigation commands.
 * 4. Plain-Vietnamese user-friendly command labels for Consumer & IT Pro UIs.
 */
object AiCommandOsEngine {

    data class AiCommandToolSpec(
        val name: String,
        val subsystem: AiCommandSubsystem,
        val signature: String,
        val descriptionVi: String
    )

    data class AppCommandClassification(
        val riskLevel: CommandRiskLevel,
        val requiresExplicitConfirm: Boolean,
        val safetyReason: String,
        val defaultRollbackHint: String
    )

    /**
     * Exact 40 unified tools across 6 subsystems:
     * - AI_MODEL (6)
     * - APP_CONTROL (7)
     * - PROFILE_SITE (2)
     * - MODEM_ROUTER (7)
     * - NETWORK_AUDIT (12)
     * - SECURITY_VPN (6: RENAME_DEVICE, TRUST_DEVICE, WAKE_LAN, BLOCK_FIREWALL, PLAYBOOK_LIST, PLAYBOOK_MANAGE)
     */
    val AI_COMMAND_TOOLS: List<AiCommandToolSpec> = listOf(
        // 1. AI_MODEL (6 tools)
        AiCommandToolSpec(
            name = "AI_MODEL_INSPECT",
            subsystem = AiCommandSubsystem.AI_MODEL,
            signature = "[AI_TOOL:AI_MODEL_INSPECT|full]",
            descriptionVi = "Đọc cấu hình AI Provider hiện tại (baseUrl, model đang chọn, danh sách model, trạng thái auto-fallback, ẩn API key)."
        ),
        AiCommandToolSpec(
            name = "AI_MODEL_SCAN",
            subsystem = AiCommandSubsystem.AI_MODEL,
            signature = "[AI_TOOL:AI_MODEL_SCAN|refresh]",
            descriptionVi = "Quét trực tiếp endpoint /models từ nhà cung cấp AI để cập nhật danh sách model khả dụng."
        ),
        AiCommandToolSpec(
            name = "AI_MODEL_SELECT",
            subsystem = AiCommandSubsystem.AI_MODEL,
            signature = "[AI_TOOL:AI_MODEL_SELECT|<model_id>]",
            descriptionVi = "Chuyển ngay sang Model AI được chỉ định trong cấu hình đang dùng."
        ),
        AiCommandToolSpec(
            name = "AI_MODEL_TEST",
            subsystem = AiCommandSubsystem.AI_MODEL,
            signature = "[AI_TOOL:AI_MODEL_TEST|<model_id_hoac_current>]",
            descriptionVi = "Kiểm tra kết nối thực tế và độ trễ của Model AI qua /chat/completions."
        ),
        AiCommandToolSpec(
            name = "AI_MODEL_AUTO_FALLBACK",
            subsystem = AiCommandSubsystem.AI_MODEL,
            signature = "[AI_TOOL:AI_MODEL_AUTO_FALLBACK|probe]",
            descriptionVi = "Tự động dò nhiều Model ứng viên và chuyển sang Model khỏe nhất phản hồi thành công."
        ),
        AiCommandToolSpec(
            name = "AI_MODEL_CONFIGURE",
            subsystem = AiCommandSubsystem.AI_MODEL,
            signature = "[AI_TOOL:AI_MODEL_CONFIGURE|<key=value,key2=value2>]",
            descriptionVi = "Cài đặt thông số AI (baseUrl, selectedModel, temperature, maxTokens, autoFallback, reasoningDepth, persona)."
        ),

        // 2. APP_CONTROL (7 tools)
        AiCommandToolSpec(
            name = "APP_GET_STATE",
            subsystem = AiCommandSubsystem.APP_CONTROL,
            signature = "[AI_TOOL:APP_GET_STATE|full]",
            descriptionVi = "Đọc toàn bộ trạng thái ứng dụng (chế độ Phổ thông/IT Pro, VPN, Watchdog, Collector, AI Observer, Profile/Site, VPS, Theme)."
        ),
        AiCommandToolSpec(
            name = "APP_SET_MODE",
            subsystem = AiCommandSubsystem.APP_CONTROL,
            signature = "[AI_TOOL:APP_SET_MODE|<SIMPLE|IT_PRO>]",
            descriptionVi = "Chuyển giao diện ứng dụng giữa chế độ Phổ thông (SIMPLE) và Kỹ sư IT (IT_PRO)."
        ),
        AiCommandToolSpec(
            name = "APP_NAVIGATE",
            subsystem = AiCommandSubsystem.APP_CONTROL,
            signature = "[AI_TOOL:APP_NAVIGATE|<HOME|AI_SOC|BROWSER|DEVICES|DASHBOARD|WAN_TOOLS|SETTINGS>|<subTab_optional>]",
            descriptionVi = "Điều hướng trực tiếp màn hình ứng dụng tới tab hoặc phân hệ cần thiết."
        ),
        AiCommandToolSpec(
            name = "APP_CONTROL_VPN",
            subsystem = AiCommandSubsystem.APP_CONTROL,
            signature = "[AI_TOOL:APP_CONTROL_VPN|<START|STOP|MODE:FULL_DPI|MODE:DNS_GUARD|PCAP:ON|PCAP:OFF>]",
            descriptionVi = "Điều khiển tường lửa DPI VPN cục bộ, chuyển chế độ lọc hoặc bật/tắt ghi gói tin PCAP."
        ),
        AiCommandToolSpec(
            name = "APP_CONTROL_SERVICE",
            subsystem = AiCommandSubsystem.APP_CONTROL,
            signature = "[AI_TOOL:APP_CONTROL_SERVICE|<WATCHDOG|COLLECTOR|AI_OBSERVER|SLA_MONITOR|AUTO_PROFILE_SWITCH|DARK_THEME|DLP_THRESHOLD>|<ON|OFF|so_MB>]",
            descriptionVi = "Bật/tắt có kiểm soát các dịch vụ nền, giao diện Sáng/Tối, hoặc chỉnh ngưỡng cảnh báo rò rỉ DLP (MB)."
        ),
        AiCommandToolSpec(
            name = "APP_SLA_TARGET",
            subsystem = AiCommandSubsystem.APP_CONTROL,
            signature = "[AI_TOOL:APP_SLA_TARGET|<ADD:Nhan:host|REMOVE:host>]",
            descriptionVi = "Thêm hoặc xóa mục tiêu đo SLA Ping liên tục."
        ),
        AiCommandToolSpec(
            name = "APP_VPS_SYNC",
            subsystem = AiCommandSubsystem.APP_CONTROL,
            signature = "[AI_TOOL:APP_VPS_SYNC|<TEST_HEALTH|PUSH_SNAPSHOT|PULL_POLICY|CHECK_OTA>]",
            descriptionVi = "Kiểm tra kết nối VPS SOC Hub, đẩy snapshot, kéo chính sách tường lửa hoặc kiểm tra bản cập nhật OTA."
        ),

        // 3. PROFILE_SITE (2 tools)
        AiCommandToolSpec(
            name = "APP_PROFILE_MANAGE",
            subsystem = AiCommandSubsystem.PROFILE_SITE,
            signature = "[AI_TOOL:APP_PROFILE_MANAGE|<LIST|SWITCH:id_hoac_ten|CREATE:ten|RENAME:ten|BIND_CURRENT>]",
            descriptionVi = "Quản lý Network Profile biệt lập theo từng mạng (liệt kê, chuyển, tạo mới, đổi tên, gắn với mạng hiện tại)."
        ),
        AiCommandToolSpec(
            name = "APP_SITE_MANAGE",
            subsystem = AiCommandSubsystem.PROFILE_SITE,
            signature = "[AI_TOOL:APP_SITE_MANAGE|<LIST|CREATE:ten::ssid::gw|SELECT:id_hoac_ten>]",
            descriptionVi = "Quản lý hồ sơ Site/Chi nhánh Công ty (liệt kê, tạo mới, chọn Site chuẩn để đối chiếu Evil Twin)."
        ),

        // 4. MODEM_ROUTER (7 tools)
        AiCommandToolSpec(
            name = "APP_OPEN_MODEM_BROWSER",
            subsystem = AiCommandSubsystem.MODEM_ROUTER,
            signature = "[AI_TOOL:APP_OPEN_MODEM_BROWSER|<url_hoac_gateway>]",
            descriptionVi = "Mở Trình duyệt Quản trị Modem/Router nội bộ tới đúng URL hoặc Gateway hiện tại."
        ),
        AiCommandToolSpec(
            name = "MODEM_WEB_INSPECT",
            subsystem = AiCommandSubsystem.MODEM_ROUTER,
            signature = "[AI_TOOL:MODEM_WEB_INSPECT|current]",
            descriptionVi = "Đọc DOM trang Web Modem đang mở (đã ẩn mật khẩu) hoặc dò HTTP identity của Gateway nếu trình duyệt chưa mở."
        ),
        AiCommandToolSpec(
            name = "ROUTER_READ",
            subsystem = AiCommandSubsystem.MODEM_ROUTER,
            signature = "[AI_TOOL:ROUTER_READ|<lenh_xem_chi_doc>]",
            descriptionVi = "Đọc thêm trạng thái thực tế từ Router đã lưu (MikroTik REST/API/SSH/OpenWrt — chỉ đọc, không thay đổi cấu hình)."
        ),
        AiCommandToolSpec(
            name = "UPSTREAM_MODEM_PROBE",
            subsystem = AiCommandSubsystem.MODEM_ROUTER,
            signature = "[AI_TOOL:UPSTREAM_MODEM_PROBE|auto]",
            descriptionVi = "Săn Modem nhà mạng GPON/ONT ẩn phía trước (Double-NAT hop 2, 192.168.100.1/1.1/0.1) và kiểm toán cổng TR-069/Telnet/Web."
        ),
        AiCommandToolSpec(
            name = "AUDIT_GATEWAY",
            subsystem = AiCommandSubsystem.MODEM_ROUTER,
            signature = "[AI_TOOL:AUDIT_GATEWAY|<ip>]",
            descriptionVi = "Dò dấu vân tay TLS SHA-256, HTTP Title, SSH, SNMP, TR-069, UPnP của Gateway hoặc Node Mesh."
        ),
        AiCommandToolSpec(
            name = "UPNP_NAT_DUMP",
            subsystem = AiCommandSubsystem.MODEM_ROUTER,
            signature = "[AI_TOOL:UPNP_NAT_DUMP|gateway]",
            descriptionVi = "Truy vấn SOAP UPnP IGD để liệt kê toàn bộ cổng NAT đang mở từ Internet vào LAN + IP WAN."
        ),
        AiCommandToolSpec(
            name = "SNMP_ARP_HARVEST",
            subsystem = AiCommandSubsystem.MODEM_ROUTER,
            signature = "[AI_TOOL:SNMP_ARP_HARVEST|<ip_router_hoac_gateway>]",
            descriptionVi = "Dò SNMP & kéo toàn bộ bảng ARP (IP -> MAC thật) + bảng định tuyến từ Router/Switch."
        ),

        // 5. NETWORK_AUDIT (12 tools)
        AiCommandToolSpec(
            name = "DEFENSIVE_POSTURE_AUDIT",
            subsystem = AiCommandSubsystem.NETWORK_AUDIT,
            signature = "[AI_TOOL:DEFENSIVE_POSTURE_AUDIT|all]",
            descriptionVi = "Chạy Kiểm toán Tư thế Phòng thủ 10 tầng trên thiết bị thuộc sở hữu (Telemetry Kernel/OS + kiểm tra phơi nhiễm UPnP NAT + SNMP ARP + Gateway TLS/HTTP + quét cổng & nhận diện dịch vụ an toàn)."
        ),
        AiCommandToolSpec(
            name = "HOST_SERVICE_DIAGNOSTIC",
            subsystem = AiCommandSubsystem.NETWORK_AUDIT,
            signature = "[AI_TOOL:HOST_SERVICE_DIAGNOSTIC|<ip>]",
            descriptionVi = "Chẩn đoán phòng thủ chi tiết cổng mở, banner và cấu hình dịch vụ trên 1 thiết bị LAN thuộc sở hữu (ADB 5555, SMB, RTSP, HTTP, TLS, SNMP — chỉ kiểm tra thụ động/banner an toàn)."
        ),
        AiCommandToolSpec(
            name = "CUSTOM_PORT_SCAN",
            subsystem = AiCommandSubsystem.NETWORK_AUDIT,
            signature = "[AI_TOOL:CUSTOM_PORT_SCAN|<ip>|<1-1024|80,443,8000-8100|top|tv|cam>]",
            descriptionVi = "Quét dải cổng tùy chỉnh hoặc toàn bộ cổng chuẩn 1–1024 trên 1 máy."
        ),
        AiCommandToolSpec(
            name = "KERNEL_SYS_PROBE",
            subsystem = AiCommandSubsystem.NETWORK_AUDIT,
            signature = "[AI_TOOL:KERNEL_SYS_PROBE|full]",
            descriptionVi = "Khai thác tầng Kernel/OS Android (ip neigh, ip route, sockets, Wi-Fi PHY iw, Private DNS, System HTTP Proxy)."
        ),
        AiCommandToolSpec(
            name = "SCAN_LAN",
            subsystem = AiCommandSubsystem.NETWORK_AUDIT,
            signature = "[AI_TOOL:SCAN_LAN|full]",
            descriptionVi = "Quét lại toàn bộ mạng LAN (tối đa 512 IP + mDNS/SSDP/ONVIF/SNMP ARP)."
        ),
        AiCommandToolSpec(
            name = "SCAN_PORTS",
            subsystem = AiCommandSubsystem.NETWORK_AUDIT,
            signature = "[AI_TOOL:SCAN_PORTS|<ip>|<ENTERPRISE_TOP|SMART_TV_IOT_MESH|CAMERA_NVR|ROUTER_INFRA|FULL_WELL_KNOWN_1024>]",
            descriptionVi = "Quét sâu cổng & banner dịch vụ trên 1 thiết bị."
        ),
        AiCommandToolSpec(
            name = "INSPECT_MESH",
            subsystem = AiCommandSubsystem.NETWORK_AUDIT,
            signature = "[AI_TOOL:INSPECT_MESH|full]",
            descriptionVi = "Quét & phân tích cụm Wi-Fi Mesh (Node chính/vệ tinh, Sticky Client, trùng kênh backhaul, 802.11r/k/v, Rogue Mesh)."
        ),
        AiCommandToolSpec(
            name = "INSPECT_DEVICE_HTTP",
            subsystem = AiCommandSubsystem.NETWORK_AUDIT,
            signature = "[AI_TOOL:INSPECT_DEVICE_HTTP|<ip>|<port>]",
            descriptionVi = "Đọc trực tiếp API/HTTP của Smart TV (Samsung :8001, Chromecast :8008, Roku :8060, AirPlay :7000) hoặc Web Admin."
        ),
        AiCommandToolSpec(
            name = "RUN_FORENSICS",
            subsystem = AiCommandSubsystem.NETWORK_AUDIT,
            signature = "[AI_TOOL:RUN_FORENSICS|full]",
            descriptionVi = "Chạy lại đo đa tầng 5 nhịp, Bufferbloat, Path-MTU, IPv6 leak, DNS Hijack."
        ),
        AiCommandToolSpec(
            name = "DNS_DIG",
            subsystem = AiCommandSubsystem.NETWORK_AUDIT,
            signature = "[AI_TOOL:DNS_DIG|<domain>|<A|AAAA|TXT|MX>|<dns_server>]",
            descriptionVi = "Truy vấn DNS thực tế theo RFC 1035."
        ),
        AiCommandToolSpec(
            name = "PING_HOST",
            subsystem = AiCommandSubsystem.NETWORK_AUDIT,
            signature = "[AI_TOOL:PING_HOST|<ip_hoac_domain>]",
            descriptionVi = "Đo 4 nhịp độ trễ/jitter/mất gói tới 1 máy/server cụ thể."
        ),
        AiCommandToolSpec(
            name = "TRACEROUTE",
            subsystem = AiCommandSubsystem.NETWORK_AUDIT,
            signature = "[AI_TOOL:TRACEROUTE|<ip_hoac_domain>]",
            descriptionVi = "Theo vết đường định tuyến từng hop."
        ),

        // 6. SECURITY_VPN (4 tools)
        AiCommandToolSpec(
            name = "RENAME_DEVICE",
            subsystem = AiCommandSubsystem.SECURITY_VPN,
            signature = "[AI_TOOL:RENAME_DEVICE|<ip>|<Ten_gon_gang>]",
            descriptionVi = "Tự đặt tên hiển thị cho thiết bị đã nhận diện rõ."
        ),
        AiCommandToolSpec(
            name = "TRUST_DEVICE",
            subsystem = AiCommandSubsystem.SECURITY_VPN,
            signature = "[AI_TOOL:TRUST_DEVICE|<ip>|<true|false>]",
            descriptionVi = "Đánh dấu tin cậy / nghi ngờ thiết bị trong mạng."
        ),
        AiCommandToolSpec(
            name = "WAKE_LAN",
            subsystem = AiCommandSubsystem.SECURITY_VPN,
            signature = "[AI_TOOL:WAKE_LAN|<mac>]",
            descriptionVi = "Gửi gói Magic Packet Wake-on-LAN bật máy tính/NAS từ xa."
        ),
        AiCommandToolSpec(
            name = "BLOCK_FIREWALL",
            subsystem = AiCommandSubsystem.SECURITY_VPN,
            signature = "[AI_TOOL:BLOCK_FIREWALL|<BLOCK_IP|BLOCK_DOMAIN|BLOCK_PORT>|<gia_tri>|<ly_do>]",
            descriptionVi = "Áp dụng ngay luật chặn trên DPI Firewall cục bộ."
        ),
        AiCommandToolSpec(
            name = "PLAYBOOK_LIST",
            subsystem = AiCommandSubsystem.SECURITY_VPN,
            signature = "[AI_TOOL:PLAYBOOK_LIST|all]",
            descriptionVi = "Liệt kê danh sách Playbook phản ứng tự động của Profile hiện tại (trạng thái BẬT/TẮT, ngưỡng, lịch sử chạy)."
        ),
        AiCommandToolSpec(
            name = "PLAYBOOK_MANAGE",
            subsystem = AiCommandSubsystem.SECURITY_VPN,
            signature = "[AI_TOOL:PLAYBOOK_MANAGE|<ENABLE|DISABLE|TOGGLE|UNDO|ENABLE_PACK|CREATE_RULE>|<id_hoac_gia_tri>]",
            descriptionVi = "Bật/tắt Playbook phòng thủ an toàn có sẵn, bật Shield Pack, tạo luật chặn tạm thời hoặc hoàn tác 1 lần chạy Playbook (từ chối mọi lệnh phá hoại)."
        )
    )

    private val shellInjectionPatterns = listOf(
        Regex("""\brm\s+-[a-z]*r[a-z]*f""", RegexOption.IGNORE_CASE),
        Regex("""\bmkfs\b""", RegexOption.IGNORE_CASE),
        Regex("""\bdd\s+if=""", RegexOption.IGNORE_CASE),
        Regex(""";"""),
        Regex("""&&"""),
        Regex("""\|\|"""),
        Regex("""\|"""),
        Regex("""`"""),
        Regex("""\$\(""")
    )

    private val semicolonAllowedPayloadTargets = setOf(
        AiAppCommandTarget.ROUTER_WIFI_PASSWORD_CHANGE,
        AiAppCommandTarget.AI_MODEL_CONFIGURE
    )

    private val semicolonAllowedPayloadInjectionPatterns = listOf(
        Regex("""\brm\s+-[a-z]*r[a-z]*f""", RegexOption.IGNORE_CASE),
        Regex("""\bmkfs\b""", RegexOption.IGNORE_CASE),
        Regex("""\bdd\s+if=""", RegexOption.IGNORE_CASE),
        Regex("""&&"""),
        Regex("""\|\|"""),
        Regex("""\|"""),
        Regex("""`"""),
        Regex("""\$\("""),
        Regex("""\bcat\s+/etc/""", RegexOption.IGNORE_CASE),
        Regex("""/bin/(?:ba|a|da)?sh\b""", RegexOption.IGNORE_CASE),
        Regex("""(?:^|[\s;])(?:nc|netcat|chmod|chown|curl|wget|sh|bash|ash)\s+""", RegexOption.IGNORE_CASE),
        Regex(""";\s*(?:id|whoami|uname|reboot|poweroff|passwd)\b""", RegexOption.IGNORE_CASE)
    )

    private val highRiskTargets = setOf(
        AiAppCommandTarget.ROUTER_REBOOT,
        AiAppCommandTarget.ROUTER_FACTORY_RESET,
        AiAppCommandTarget.ROUTER_WIFI_PASSWORD_CHANGE,
        AiAppCommandTarget.PROFILE_DELETE,
        AiAppCommandTarget.PROFILE_RESET_DATA,
        AiAppCommandTarget.WIPE_CREDENTIALS,
        AiAppCommandTarget.DISABLE_SECURITY_SHIELD
    )

    private val moderateTargets = setOf(
        AiAppCommandTarget.AI_MODEL_CONFIGURE,
        AiAppCommandTarget.APP_VPN_CONTROL,
        AiAppCommandTarget.APP_DLP_THRESHOLD
    )

    private val STRICT_SHELL_PIPE_STAGE_REGEX = Regex(
        """(?i)(?:^\s*(?:nc|netcat|sh|bash|ash|dash|curl|wget|python[0-9.]*|perl|chmod|chown|mkfs(?:\.[a-z0-9_]+)?)\b(?:\s|$)|\brm\s+-[a-z]*r[a-z]*f|\bcat\s+/etc/|\bdd\s+if=|/bin/(?:ba|a|da)?sh\b|\b(?:curl|wget)\s+https?://|&&|\|\||`|\$\()"""
    )

    private val apiKeyClearRegex = Regex(
        """(?:^|[,;\s])api[_-]?key\s*=\s*(?:""|''|["']?(?:null|none|empty|clear)["']?|)(?=$|[,;\s\]])""",
        RegexOption.IGNORE_CASE
    )

    private val sensitiveProviderMutationRegex = Regex(
        """(?:^|[,;\s])(?:base[_-]?url|url|api[_-]?key|authority(?:_?level)?)\s*=""",
        RegexOption.IGNORE_CASE
    )

    private val vpnDisableRegex = Regex(
        """(?i)(?:^|[:_,\s])(?:stop|off|disable|false|no|0|pcap[_:]?off)(?:$|[:_,\s])"""
    )

    private val pcapEnableValues = setOf("PCAP:ON", "PCAP_ON", "PCAP:TRUE", "PCAP_TRUE")
    private val monitorEnableAllowlist = setOf("ON", "START", "TRUE", "1", "ENABLE")
    private val monitorDisableTokens = setOf("OFF", "FALSE", "0", "STOP", "DISABLE")
    private val firewallDegradeVerbs = setOf("DISABLE", "TOGGLE", "DELETE", "REMOVE", "OFF")
    private val dlpDisableTokens = setOf("OFF", "DISABLE", "FALSE", "NONE", "UNLIMITED")
    private val PLAYBOOK_SAFE_ID_REGEX = Regex("^[A-Za-z0-9_.:-]{1,64}$")
    private val PLAYBOOK_FORBIDDEN_TOKENS = setOf(
        "DELETE", "WIPE", "DROP", "CLEAR", "PURGE", "RESET", "EXEC", "SHELL",
        "ROUTER_REBOOT", "ROUTER_FACTORY_RESET", "FACTORY_RESET", "ROUTER_WIFI_PASSWORD_CHANGE",
        "WIPE_CREDENTIALS", "DISABLE_SECURITY_SHIELD", "SSH_CLI", "MIKROTIK_REST",
        "HIGH_IMPACT", "DESTRUCTIVE", "DISABLE_ALL", "REMOVE_ALL", "PROFILE_DELETE", "PROFILE_RESET_DATA"
    )
    private val PLAYBOOK_TOKEN_SPLIT_REGEX = Regex("[^A-Za-z0-9_]+")

    fun buildToolCatalogPrompt(): String = buildString {
        appendLine()
        appendLine("BẠN LÀ AI COMMAND OS — BỘ ĐIỀU KHIỂN TRUNG TÂM TOÀN ỨNG DỤNG (${AI_COMMAND_TOOLS.size} CÔNG CỤ HỢP NHẤT TRÊN 6 PHÂN HỆ):")
        appendLine("Đừng đoán mò hay dừng ở bề nổi! Bạn có toàn quyền kiểm tra & điều khiển Model AI, Module App, Profile/Site, Modem Web/Router và Kiểm toán Mạng thực tế bằng 1–4 thẻ [AI_TOOL:...] mỗi vòng:")
        AiCommandSubsystem.entries.forEach { sub ->
            val group = AI_COMMAND_TOOLS.filter { it.subsystem == sub }
            appendLine("[${sub.name} — ${sub.labelVi} (${group.size})]")
            group.forEach { tool ->
                appendLine("  ${tool.signature} — ${tool.descriptionVi}")
            }
        }
        append("Khi đã có đủ bằng chứng thực tế ở các tầng liên quan, KHÔNG xuất thêm [AI_TOOL:...] nữa mà viết thẳng kết luận kèm thẻ [READY_FOR_SYNTHESIS] ở cuối.")
    }.trimEnd()

    fun buildAppCommandPromptBlock(): String = """
        ĐỂ ĐIỀU KHIỂN TOÀN BỘ APP, MODEL AI, HỒ SƠ MẠNG & TÁC VỤ MODEM/ROUTER, xuất thẻ chuẩn:
          [APP_CMD:TARGET|ACTION|PAYLOAD|MÔ_TẢ_NGẮN|LỆNH_HOÀN_TÁC]
        Trong đó TARGET hợp lệ gồm:
          - Model AI: AI_MODEL_SCAN, AI_MODEL_SELECT, AI_MODEL_TEST, AI_MODEL_CONFIGURE, AI_MODEL_AUTO_FALLBACK
          - Điều khiển App: APP_SET_EXPERIENCE_MODE (SIMPLE|IT_PRO), APP_NAVIGATE (HOME|AI_SOC|BROWSER|DEVICES|DASHBOARD|WAN_TOOLS|SETTINGS), APP_OPEN_MODEM_BROWSER (<url>), APP_VPN_CONTROL (START|STOP|MODE:FULL_DPI|MODE:DNS_GUARD|PCAP:ON|PCAP:OFF), APP_WATCHDOG_CONTROL (ON|OFF), APP_COLLECTOR_CONTROL (ON|OFF), APP_AI_OBSERVER_CONTROL (ON|OFF), APP_SLA_MONITOR_CONTROL (ON|OFF), APP_THEME_CONTROL (DARK|LIGHT), APP_AUTO_PROFILE_SWITCH (ON|OFF), APP_DLP_THRESHOLD (<MB>), APP_FIREWALL_RULE (<BLOCK_IP|BLOCK_DOMAIN|BLOCK_PORT>::<val>), APP_SLA_TARGET (<ADD:label:host|REMOVE:host>), APP_VPS_SYNC (TEST_HEALTH|PUSH_SNAPSHOT|PULL_POLICY|CHECK_OTA), PLAYBOOK_LIST (all), PLAYBOOK_MANAGE (<ENABLE|DISABLE|TOGGLE|UNDO|ENABLE_PACK|CREATE_RULE>:<id_or_spec>)
          - Profile & Site: PROFILE_SWITCH (<id_or_name>), PROFILE_CREATE (<name>), PROFILE_RENAME (<name>), SITE_MANAGE (<CREATE:name::ssid::gw|SELECT:id_or_name>)
          - Rủi ro cao (LUÔN chờ người dùng bấm Xác nhận — chỉ xuất khi thật sự cần hoặc người dùng yêu cầu): ROUTER_REBOOT, ROUTER_FACTORY_RESET, ROUTER_WIFI_PASSWORD_CHANGE, PROFILE_DELETE, PROFILE_RESET_DATA, WIPE_CREDENTIALS, DISABLE_SECURITY_SHIELD
    """.trimIndent()

    /**
     * Parses `[APP_CMD:TARGET|ACTION|PAYLOAD|DESCRIPTION|ROLLBACK]` directives (supporting nested `[...]`
     * and capturing pipe-injected payloads so they are classified as `CommandRiskLevel.BLOCKED`).
     */
    fun extractAppCommands(aiText: String): List<AiAppCommand> {
        val out = mutableListOf<AiAppCommand>()
        val prefix = "[APP_CMD:"
        var idx = 0
        while (idx < aiText.length) {
            val start = aiText.indexOf(prefix, startIndex = idx, ignoreCase = true)
            if (start < 0) break
            var cursor = start + prefix.length
            var depth = 1
            var end = -1
            while (cursor < aiText.length) {
                val ch = aiText[cursor]
                if (ch == '\r' || ch == '\n') break
                if (ch == '[') {
                    depth++
                } else if (ch == ']') {
                    depth--
                    if (depth == 0) {
                        end = cursor
                        break
                    }
                }
                cursor++
            }
            if (end < 0) {
                idx = start + prefix.length
                continue
            }
            idx = end + 1

            val inner = aiText.substring(start + prefix.length, end)
            val segments = splitTopLevelPipe(inner)
            if (segments.size < 4) continue

            val targetName = segments[0].trim().uppercase()
            val target = AiAppCommandTarget.entries.firstOrNull { it.name == targetName } ?: continue

            val action = segments[1].trim()
            val payload: String
            val desc: String
            val rollback: String
            when (segments.size) {
                4 -> {
                    payload = segments[2].trim()
                    desc = segments[3].trim()
                    rollback = ""
                }
                5 -> {
                    val pipeInjectionInFiveSegments =
                        STRICT_SHELL_PIPE_STAGE_REGEX.containsMatchIn(segments[3])
                    if (pipeInjectionInFiveSegments) {
                        payload = "${segments[2]}|${segments[3]}".trim()
                        desc = segments[4].trim()
                        rollback = ""
                    } else {
                        payload = segments[2].trim()
                        desc = segments[3].trim()
                        rollback = segments[4].trim()
                    }
                }
                else -> {
                    desc = segments[segments.size - 2].trim()
                    rollback = segments[segments.size - 1].trim()
                    payload = segments.subList(2, segments.size - 2).joinToString("|").trim()
                }
            }
            if (action.isBlank() || desc.isBlank()) continue

            val cls = classifyAppCommand(target, action, payload)
            out += AiAppCommand(
                id = "cmd-${UUID.randomUUID().toString().take(8)}",
                target = target,
                action = action,
                payload = payload,
                description = desc,
                rollbackHint = rollback.ifBlank { cls.defaultRollbackHint },
                undoPayload = inferUndoPayload(target, action, payload),
                riskLevel = cls.riskLevel,
                requiresExplicitConfirm = cls.requiresExplicitConfirm,
                safetyReason = cls.safetyReason
            )
        }
        return out.distinctBy { "${it.target.name}:${it.action.uppercase()}:${it.payload.lowercase()}" }.take(12)
    }

    private fun splitTopLevelPipe(text: String): List<String> {
        val parts = mutableListOf<String>()
        val sb = StringBuilder()
        var depth = 0
        for (ch in text) {
            when (ch) {
                '[' -> {
                    depth++
                    sb.append(ch)
                }
                ']' -> {
                    if (depth > 0) depth--
                    sb.append(ch)
                }
                '|' -> {
                    if (depth == 0) {
                        parts += sb.toString()
                        sb.setLength(0)
                    } else {
                        sb.append(ch)
                    }
                }
                else -> sb.append(ch)
            }
        }
        parts += sb.toString()
        return parts
    }

    fun classifyAppCommand(
        target: AiAppCommandTarget,
        action: String,
        payload: String
    ): AppCommandClassification {
        for (pat in shellInjectionPatterns) {
            if (pat.containsMatchIn(action)) {
                return AppCommandClassification(
                    riskLevel = CommandRiskLevel.BLOCKED,
                    requiresExplicitConfirm = false,
                    safetyReason = "Chặn bảo vệ: phát hiện chuỗi có dấu hiệu shell injection ($pat)!",
                    defaultRollbackHint = "Không có (lệnh đã bị chặn)"
                )
            }
        }
        val payloadPatterns = if (target in semicolonAllowedPayloadTargets) {
            semicolonAllowedPayloadInjectionPatterns
        } else {
            shellInjectionPatterns
        }
        for (pat in payloadPatterns) {
            if (pat.containsMatchIn(payload)) {
                return AppCommandClassification(
                    riskLevel = CommandRiskLevel.BLOCKED,
                    requiresExplicitConfirm = false,
                    safetyReason = "Chặn bảo vệ: phát hiện chuỗi có dấu hiệu shell injection ($pat)!",
                    defaultRollbackHint = "Không có (lệnh đã bị chặn)"
                )
            }
        }

        if (target == AiAppCommandTarget.PLAYBOOK_MANAGE) {
            if (!isAllowedSafePlaybookMutation(action, payload)) {
                return AppCommandClassification(
                    riskLevel = CommandRiskLevel.BLOCKED,
                    requiresExplicitConfirm = false,
                    safetyReason = "Từ chối thao tác Playbook ngoài danh sách an toàn (chỉ cho phép ENABLE/DISABLE/TOGGLE/UNDO/ENABLE_PACK/CREATE_RULE hợp lệ, cấm mọi lệnh phá hoại/Router).",
                    defaultRollbackHint = "Không có (lệnh Playbook không hợp lệ đã bị chặn)"
                )
            }
        }

        if (target == AiAppCommandTarget.AI_MODEL_CONFIGURE) {
            if (isApiKeyWipeAttempt(action, payload)) {
                return AppCommandClassification(
                    riskLevel = CommandRiskLevel.HIGH_IMPACT,
                    requiresExplicitConfirm = true,
                    safetyReason = "Xóa trắng API Key AI trong Kho Mã hóa — bắt buộc người dùng xác nhận.",
                    defaultRollbackHint = "Nhập lại API Key AI trong Cài đặt -> Tùy chỉnh AI"
                )
            }
            if (isSensitiveAiProviderMutation(action, payload)) {
                return AppCommandClassification(
                    riskLevel = CommandRiskLevel.HIGH_IMPACT,
                    requiresExplicitConfirm = true,
                    safetyReason = "Thay đổi endpoint baseUrl, API Key hoặc quyền thực thi AI — bắt buộc người dùng xác nhận.",
                    defaultRollbackHint = defaultRollbackForTarget(target, payload)
                )
            }
        }

        // Security-degrading transitions MUST ALWAYS be promoted to HIGH_IMPACT + explicit confirm
        securityDegradingReason(target, action, payload)?.let { degradeReason ->
            return AppCommandClassification(
                riskLevel = CommandRiskLevel.HIGH_IMPACT,
                requiresExplicitConfirm = true,
                safetyReason = degradeReason,
                defaultRollbackHint = defaultRollbackForTarget(target, payload)
            )
        }

        if (target in highRiskTargets) {
            val reason = when (target) {
                AiAppCommandTarget.ROUTER_REBOOT ->
                    "Khởi động lại Router/Modem sẽ ngắt toàn bộ mạng LAN/Wi-Fi trong 1–3 phút — cần xác nhận."
                AiAppCommandTarget.ROUTER_FACTORY_RESET ->
                    "Khôi phục cài đặt gốc Router sẽ xóa toàn bộ cấu hình mạng & Wi-Fi — bắt buộc xác nhận!"
                AiAppCommandTarget.ROUTER_WIFI_PASSWORD_CHANGE ->
                    "Đổi mật khẩu Wi-Fi / Admin sẽ ngắt kết nối các thiết bị đang dùng mật khẩu cũ — cần xác nhận."
                AiAppCommandTarget.PROFILE_DELETE ->
                    "Xóa vĩnh viễn Network Profile và toàn bộ nhật ký thiết bị thuộc Profile đó — cần xác nhận."
                AiAppCommandTarget.PROFILE_RESET_DATA ->
                    "Xóa sạch dữ liệu quét, cảnh báo và log của Profile hiện tại — cần xác nhận."
                AiAppCommandTarget.WIPE_CREDENTIALS ->
                    "Xóa sạch toàn bộ API Key & mật khẩu Router khỏi Android Keystore — bắt buộc xác nhận!"
                AiAppCommandTarget.DISABLE_SECURITY_SHIELD ->
                    "Tắt lá chắn bảo mật ứng dụng (FLAG_SECURE hoặc Khóa sinh trắc học) — cần xác nhận."
                else -> "Thao tác tác động cao — bắt buộc người dùng xác nhận."
            }
            return AppCommandClassification(
                riskLevel = CommandRiskLevel.HIGH_IMPACT,
                requiresExplicitConfirm = true,
                safetyReason = reason,
                defaultRollbackHint = defaultRollbackForTarget(target, payload)
            )
        }

        if (target in moderateTargets) {
            val reason = when (target) {
                AiAppCommandTarget.AI_MODEL_CONFIGURE ->
                    "Cập nhật thông số cấu hình AI Provider / tham số suy luận."
                AiAppCommandTarget.APP_VPN_CONTROL ->
                    "Điều khiển dịch vụ DPI Firewall VPN cục bộ (có thể yêu cầu cấp quyền VPN OS lần đầu)."
                AiAppCommandTarget.APP_DLP_THRESHOLD ->
                    "Điều chỉnh ngưỡng cảnh báo rò rỉ dữ liệu DLP (MB)."
                else -> "Điều chỉnh cấu hình vận hành ứng dụng."
            }
            return AppCommandClassification(
                riskLevel = CommandRiskLevel.MODERATE,
                requiresExplicitConfirm = false,
                safetyReason = reason,
                defaultRollbackHint = defaultRollbackForTarget(target, payload)
            )
        }

        return AppCommandClassification(
            riskLevel = CommandRiskLevel.SAFE,
            requiresExplicitConfirm = false,
            safetyReason = "Thao tác an toàn, có thể tự động thực thi và hoàn tác nhanh.",
            defaultRollbackHint = defaultRollbackForTarget(target, payload)
        )
    }

    fun splitAppCommandsByAuthority(
        aiText: String,
        authority: AiAuthorityLevel
    ): Pair<List<AiAppCommand>, List<AiAppCommand>> {
        val all = extractAppCommands(aiText)
        val nonBlocked = all.filter { it.riskLevel != CommandRiskLevel.BLOCKED }
        return when (authority) {
            AiAuthorityLevel.ADVISORY_ONLY -> emptyList<AiAppCommand>() to nonBlocked
            AiAuthorityLevel.SAFE_AUTO -> {
                val auto = nonBlocked.filter { !it.requiresExplicitConfirm && it.riskLevel == CommandRiskLevel.SAFE }
                val confirm = nonBlocked.filter { it !in auto }
                auto to confirm
            }
            AiAuthorityLevel.FULL_AUTOPILOT -> {
                val auto = nonBlocked.filter { !it.requiresExplicitConfirm }
                val confirm = nonBlocked.filter { it.requiresExplicitConfirm }
                auto to confirm
            }
        }
    }

    private fun translateStateTokenVi(raw: String): String {
        val t = raw.trim()
        if (t.isBlank()) return ""
        ShieldPackId.entries.firstOrNull { it.name.equals(t, ignoreCase = true) }?.let {
            return it.labelVi
        }
        return when (t.uppercase()) {
            "FULL_DPI" -> "Lọc gói tin sâu (Full DPI)"
            "DNS_GUARD" -> "Bảo vệ DNS (DNS Guard)"
            "PCAP:ON", "PCAP_ON" -> "Bật ghi chứng cứ gói tin (PCAP)"
            "PCAP:OFF", "PCAP_OFF" -> "Tắt ghi chứng cứ gói tin (PCAP)"
            "ENABLE_PACK", "SHIELD_PACK" -> "Bật gói bảo vệ"
            "DISABLE_PACK" -> "Tắt gói bảo vệ"
            "ON", "START", "ENABLE", "TRUE", "1" -> "Bật"
            "OFF", "STOP", "DISABLE", "FALSE", "0" -> "Tắt"
            "SYNC", "SYNC_NOW" -> "Đồng bộ ngay"
            "CHECK", "STATUS", "CHECK_UPDATE" -> "Kiểm tra trạng thái"
            else -> if (t.contains(':')) {
                val left = translateStateTokenVi(t.substringBefore(':'))
                val right = translateStateTokenVi(t.substringAfter(':'))
                if (right.isNotBlank()) "$left: $right" else left
            } else {
                t.replace('_', ' ')
            }
        }
    }

    private fun humanizePlaybookTarget(arg: String, fallbackDesc: String): String {
        val cleanArg = arg.trim()
        ShieldPackId.entries.firstOrNull { it.name.equals(cleanArg, ignoreCase = true) }?.let {
            return it.labelVi
        }
        when (cleanArg.lowercase()) {
            "pb-dns-proxy-hijack" -> return "Chống chiếm quyền DNS / Proxy MITM"
            "pb-wan-latency-drift" -> return "Cảnh báo suy hao mạng WAN kéo dài"
            "pb-rogue-off-hours" -> return "Cách ly thiết bị lạ giờ khuya"
            "pb-c2-scan-pcap" -> return "Ghi PCAP chứng cứ khi có quét cổng / C2"
            "pb-audit-critical-shield" -> return "Bật Khiên Mã độc khi có lỗ hổng nghiêm trọng"
        }
        return fallbackDesc.trim().ifBlank { cleanArg.replace('_', ' ') }
    }

    fun toPlainVietnameseAppCommandLabel(
        target: AiAppCommandTarget,
        action: String,
        payload: String,
        description: String = ""
    ): String = toPlainVietnameseAppCommandLabel(
        AiAppCommand(
            target = target,
            action = action,
            payload = payload,
            description = description
        )
    )

    fun toPlainVietnameseAppCommandLabel(cmd: AiAppCommand): String = when (cmd.target) {
        AiAppCommandTarget.AI_MODEL_SCAN -> "Quét lại danh sách Model AI khả dụng"
        AiAppCommandTarget.AI_MODEL_SELECT -> "Chuyển sang Model AI ${cmd.payload.ifBlank { "mới" }}"
        AiAppCommandTarget.AI_MODEL_TEST -> "Kiểm tra kết nối & tốc độ Model AI"
        AiAppCommandTarget.AI_MODEL_CONFIGURE -> "Cập nhật cài đặt AI (${cmd.description})"
        AiAppCommandTarget.AI_MODEL_AUTO_FALLBACK -> "Tự động dò & chọn Model AI đang hoạt động tốt nhất"
        AiAppCommandTarget.APP_SET_EXPERIENCE_MODE ->
            if (cmd.payload.contains("SIMPLE", ignoreCase = true)) "Chuyển sang giao diện Phổ thông dễ dùng"
            else "Chuyển sang giao diện Kỹ sư IT"
        AiAppCommandTarget.APP_NAVIGATE -> "Mở màn hình ${cmd.payload.ifBlank { cmd.description }}"
        AiAppCommandTarget.APP_OPEN_MODEM_BROWSER -> "Mở trình duyệt quản trị Modem/Router (${cmd.payload.ifBlank { "Gateway" }})"
        AiAppCommandTarget.APP_VPN_CONTROL -> {
            val raw = cmd.payload.ifBlank { cmd.action }.trim()
            when (raw.uppercase()) {
                "FULL_DPI" -> "Chuyển lá chắn VPN sang lọc gói tin sâu (Full DPI)"
                "DNS_GUARD" -> "Chuyển lá chắn VPN sang bảo vệ DNS (DNS Guard)"
                "START", "ON", "ENABLE" -> "Bật lá chắn bảo vệ VPN"
                "STOP", "OFF", "DISABLE" -> "Tắt lá chắn bảo vệ VPN"
                "PCAP:ON", "PCAP_ON" -> "Bật ghi chứng cứ gói tin (PCAP)"
                "PCAP:OFF", "PCAP_OFF" -> "Tắt ghi chứng cứ gói tin (PCAP)"
                else -> "Điều khiển lá chắn VPN: ${translateStateTokenVi(raw)}"
            }
        }
        AiAppCommandTarget.APP_WATCHDOG_CONTROL -> {
            val st = translateStateTokenVi(cmd.payload.ifBlank { cmd.action })
            if (st in setOf("Bật", "Tắt")) "$st dịch vụ Watchdog bảo vệ nền 24/7"
            else "Watchdog bảo vệ nền 24/7: $st"
        }
        AiAppCommandTarget.APP_COLLECTOR_CONTROL -> {
            val st = translateStateTokenVi(cmd.payload.ifBlank { cmd.action })
            if (st in setOf("Bật", "Tắt")) "$st dịch vụ thu thập Syslog/NetFlow"
            else "Thu thập Syslog/NetFlow: $st"
        }
        AiAppCommandTarget.APP_AI_OBSERVER_CONTROL -> {
            val st = translateStateTokenVi(cmd.payload.ifBlank { cmd.action })
            if (st in setOf("Bật", "Tắt")) "$st AI quan sát & tự động bảo vệ nền"
            else "AI quan sát nền: $st"
        }
        AiAppCommandTarget.APP_SLA_MONITOR_CONTROL -> {
            val st = translateStateTokenVi(cmd.payload.ifBlank { cmd.action })
            if (st in setOf("Bật", "Tắt")) "$st đo kiểm SLA Ping liên tục"
            else "Đo SLA Ping liên tục: $st"
        }
        AiAppCommandTarget.APP_THEME_CONTROL -> {
            val p = cmd.payload.trim().uppercase()
            val isLight = p.contains("LIGHT") || p == "OFF" || p == "FALSE" || p == "0"
            "Đổi giao diện ${if (isLight) "Sáng" else "Tối"}"
        }
        AiAppCommandTarget.APP_AUTO_PROFILE_SWITCH -> {
            val st = translateStateTokenVi(cmd.payload.ifBlank { cmd.action })
            if (st in setOf("Bật", "Tắt")) "$st tự chuyển Hồ sơ mạng"
            else "Tự chuyển Hồ sơ mạng: $st"
        }
        AiAppCommandTarget.APP_DLP_THRESHOLD -> "Đặt ngưỡng cảnh báo rò rỉ dữ liệu: ${cmd.payload} MB"
        AiAppCommandTarget.APP_FIREWALL_RULE -> {
            val act = translateStateTokenVi(cmd.action)
            val ruleTarget = cmd.payload.substringAfter("::", cmd.payload)
            if (act in setOf("Bật", "Tắt")) "$act luật tường lửa ($ruleTarget)"
            else "Áp dụng luật tường lửa (${cmd.payload})"
        }
        AiAppCommandTarget.APP_SLA_TARGET -> "Cập nhật mục tiêu đo SLA (${translateStateTokenVi(cmd.payload.substringBefore(':'))}: ${cmd.payload.substringAfter(':', cmd.payload)})"
        AiAppCommandTarget.APP_VPS_SYNC -> {
            val st = translateStateTokenVi(cmd.payload.ifBlank { cmd.action })
            "Đồng bộ / Kiểm tra VPS SOC & OTA ($st)"
        }
        AiAppCommandTarget.PLAYBOOK_LIST -> "Xem danh sách kịch bản phản ứng tự động"
        AiAppCommandTarget.PLAYBOOK_MANAGE -> {
            val (op, arg) = parseSafePlaybookOpArg(cmd.action, cmd.payload)
            val packMatch = ShieldPackId.entries.firstOrNull { it.name.equals(arg.trim(), ignoreCase = true) }
            when (op) {
                "ENABLE_PACK", "SHIELD_PACK" ->
                    "Bật gói bảo vệ: ${packMatch?.labelVi ?: humanizePlaybookTarget(arg, cmd.description)}"
                "DISABLE_PACK" ->
                    "Tắt gói bảo vệ: ${packMatch?.labelVi ?: humanizePlaybookTarget(arg, cmd.description)}"
                "ENABLE", "ON" ->
                    if (packMatch != null) "Bật gói bảo vệ: ${packMatch.labelVi}"
                    else "Bật kịch bản bảo vệ: ${humanizePlaybookTarget(arg, cmd.description)}"
                "DISABLE", "OFF" ->
                    if (packMatch != null) "Tắt gói bảo vệ: ${packMatch.labelVi}"
                    else "Tắt kịch bản bảo vệ: ${humanizePlaybookTarget(arg, cmd.description)}"
                "TOGGLE" -> "Đổi trạng thái kịch bản bảo vệ: ${humanizePlaybookTarget(arg, cmd.description)}"
                "UNDO" -> "Hoàn tác kịch bản bảo vệ: ${humanizePlaybookTarget(arg, cmd.description)}"
                "CREATE_RULE" -> "Tạo luật chặn từ kịch bản (${arg.substringAfter("::", arg)})"
                else -> "Cập nhật kịch bản bảo vệ (${translateStateTokenVi(cmd.payload.ifBlank { cmd.action })})"
            }
        }
        AiAppCommandTarget.PROFILE_SWITCH -> "Chuyển sang Hồ sơ mạng '${cmd.payload}'"
        AiAppCommandTarget.PROFILE_CREATE -> "Tạo Hồ sơ mạng mới '${cmd.payload}'"
        AiAppCommandTarget.PROFILE_RENAME -> "Đổi tên Hồ sơ mạng thành '${cmd.payload}'"
        AiAppCommandTarget.SITE_MANAGE -> "Quản lý Site công ty (${cmd.payload})"
        AiAppCommandTarget.ROUTER_REBOOT -> "⚠️ Khởi động lại Router/Modem (ngắt mạng 1–3 phút)"
        AiAppCommandTarget.ROUTER_FACTORY_RESET -> "⚠️ Khôi phục cài đặt gốc Router/Modem (XÓA cấu hình)"
        AiAppCommandTarget.ROUTER_WIFI_PASSWORD_CHANGE -> "⚠️ Đổi mật khẩu Wi-Fi / Quản trị Router"
        AiAppCommandTarget.PROFILE_DELETE -> "⚠️ Xóa Hồ sơ mạng '${cmd.payload}'"
        AiAppCommandTarget.PROFILE_RESET_DATA -> "⚠️ Xóa sạch dữ liệu quét & log của Hồ sơ mạng"
        AiAppCommandTarget.WIPE_CREDENTIALS -> "⚠️ Xóa sạch toàn bộ API Key & Mật khẩu Keystore"
        AiAppCommandTarget.DISABLE_SECURITY_SHIELD -> "⚠️ Tắt lá chắn bảo mật (${cmd.payload.ifBlank { "FLAG_SECURE/Biometric" }})"
    }

    internal fun parseSafePlaybookOpArg(action: String, payload: String): Pair<String, String> {
        val actUp = action.trim().uppercase()
        val rawPay = payload.trim()
        return if (actUp in setOf("SET", "MANAGE", "EXEC") && rawPay.contains(':')) {
            rawPay.substringBefore(':').trim().uppercase() to rawPay.substringAfter(':').trim()
        } else {
            val arg = if (rawPay.uppercase().startsWith("$actUp:")) {
                rawPay.substringAfter(':').trim()
            } else {
                rawPay
            }
            actUp to arg
        }
    }

    private fun isAllowedSafePlaybookMutation(action: String, payload: String): Boolean {
        val actUp = action.trim().uppercase()
        val rawPay = payload.trim()
        val (normalizedOp, normalizedArg) = parseSafePlaybookOpArg(action, payload)
        if (normalizedOp == "CREATE_RULE") {
            if (actUp !in setOf("CREATE_RULE", "SET", "MANAGE", "ADD")) return false
            val rTypeStr = normalizedArg.substringBefore("::", "").trim().uppercase()
            val rVal = normalizedArg.substringAfter("::", "").trim()
            val rType = when (rTypeStr) {
                "BLOCK_IP" -> RuleType.BLOCK_IP
                "BLOCK_DOMAIN" -> RuleType.BLOCK_DOMAIN
                "BLOCK_PORT" -> RuleType.BLOCK_PORT
                else -> null
            }
            return rType != null && com.lanwan.sentinel.data.SentinelRepository.isValidFirewallRuleValue(rType, rVal)
        }

        val combinedTokens = "$actUp $rawPay".uppercase().split(PLAYBOOK_TOKEN_SPLIT_REGEX).filter { it.isNotBlank() }
        if (combinedTokens.any { it in PLAYBOOK_FORBIDDEN_TOKENS }) return false

        return when (normalizedOp) {
            "ENABLE", "DISABLE", "TOGGLE", "ON", "OFF", "UNDO" ->
                PLAYBOOK_SAFE_ID_REGEX.matches(normalizedArg)
            "ENABLE_PACK", "DISABLE_PACK", "SHIELD_PACK" ->
                ShieldPackId.entries.any { it.name.equals(normalizedArg.trim(), ignoreCase = true) }
            else -> false
        }
    }

    private fun isApiKeyWipeAttempt(action: String, payload: String): Boolean {
        val actUp = action.trim().uppercase()
        if (actUp in setOf("CLEAR_API_KEY", "WIPE_KEY", "RESET_KEY", "DELETE_API_KEY")) return true
        val combined = "$action,$payload"
        val low = combined.lowercase()
        if (low.contains("clear_key") || low.contains("wipe_key") || low.contains("remove_key")) return true
        return apiKeyClearRegex.containsMatchIn(action) || apiKeyClearRegex.containsMatchIn(payload)
    }

    private fun isSensitiveAiProviderMutation(action: String, payload: String): Boolean {
        val actUp = action.trim().uppercase()
        if (actUp in setOf("SET_BASE_URL", "SET_URL", "UPDATE_BASE_URL", "SET_API_KEY", "UPDATE_API_KEY", "SET_AUTHORITY")) {
            return true
        }
        return sensitiveProviderMutationRegex.containsMatchIn(action) ||
            sensitiveProviderMutationRegex.containsMatchIn(payload)
    }

    private fun securityDegradingReason(
        target: AiAppCommandTarget,
        action: String,
        payload: String
    ): String? {
        val actUp = action.trim().uppercase()
        val payUp = payload.trim().uppercase()
        val effectiveUp = payUp.ifBlank { actUp }
        val firstPayToken = payUp.split("::", ":", " ", "\t").firstOrNull().orEmpty()
        return when (target) {
            AiAppCommandTarget.APP_VPN_CONTROL -> {
                val pcapTokens = listOf(effectiveUp, actUp, payUp).filter {
                    it.startsWith("PCAP:") || it.startsWith("PCAP_")
                }
                val pcapNotExplicitEnable = pcapTokens.any { it !in pcapEnableValues }
                if (pcapNotExplicitEnable || vpnDisableRegex.containsMatchIn("$actUp $payUp")) {
                    "Tắt lá chắn DPI Firewall VPN hoặc ghi gói tin PCAP sẽ làm giảm khả năng giám sát — bắt buộc người dùng xác nhận."
                } else null
            }
            AiAppCommandTarget.APP_WATCHDOG_CONTROL,
            AiAppCommandTarget.APP_AI_OBSERVER_CONTROL -> {
                if (actUp in monitorDisableTokens || effectiveUp !in monitorEnableAllowlist) {
                    "Tắt hoặc thay đổi không rõ trạng thái bật dịch vụ giám sát an ninh nền (${target.labelVi}) — bắt buộc người dùng xác nhận."
                } else null
            }
            AiAppCommandTarget.APP_FIREWALL_RULE -> {
                if (actUp in firewallDegradeVerbs || firstPayToken in firewallDegradeVerbs) {
                    "Tắt, đảo trạng thái hoặc xóa luật chặn DPI Firewall — bắt buộc người dùng xác nhận."
                } else null
            }
            AiAppCommandTarget.APP_DLP_THRESHOLD -> {
                val actNum = actUp.removeSuffix("MB").trim().toDoubleOrNull()
                val payNum = payUp.removeSuffix("MB").trim().toDoubleOrNull()
                val effNum = effectiveUp.removeSuffix("MB").trim().toDoubleOrNull()
                val badNumeric = listOfNotNull(actNum, payNum, effNum).any { it > 256.0 || it <= 0.0 }
                if (actUp in dlpDisableTokens || payUp in dlpDisableTokens || badNumeric) {
                    "Ngưỡng DLP '${payload.ifBlank { action }}' có nguy cơ làm mù cảnh báo rò rỉ dữ liệu (>256MB hoặc <=0/tắt) — bắt buộc người dùng xác nhận."
                } else null
            }
            else -> null
        }
    }

    private fun inferUndoPayload(target: AiAppCommandTarget, action: String, payload: String): String {
        val upper = payload.trim().uppercase()
        return when (target) {
            AiAppCommandTarget.APP_WATCHDOG_CONTROL,
            AiAppCommandTarget.APP_COLLECTOR_CONTROL,
            AiAppCommandTarget.APP_AI_OBSERVER_CONTROL,
            AiAppCommandTarget.APP_SLA_MONITOR_CONTROL,
            AiAppCommandTarget.APP_AUTO_PROFILE_SWITCH ->
                if (upper in setOf("ON", "START", "TRUE", "1")) "OFF" else "ON"
            AiAppCommandTarget.APP_THEME_CONTROL ->
                if (upper == "LIGHT" || upper == "OFF" || upper == "FALSE" || upper == "0") "DARK" else "LIGHT"
            AiAppCommandTarget.APP_SET_EXPERIENCE_MODE ->
                if (upper == "SIMPLE") "IT_PRO" else "SIMPLE"
            AiAppCommandTarget.APP_VPN_CONTROL ->
                when {
                    upper == "START" -> "STOP"
                    upper == "STOP" -> "START"
                    upper == "PCAP:ON" -> "PCAP:OFF"
                    upper == "PCAP:OFF" -> "PCAP:ON"
                    else -> ""
                }
            AiAppCommandTarget.PLAYBOOK_MANAGE -> {
                val (op, arg) = parseSafePlaybookOpArg(action, payload)
                when (op) {
                    "ENABLE", "ON" -> "PLAYBOOK_MANAGE:DISABLE:$arg"
                    "DISABLE", "OFF" -> "PLAYBOOK_MANAGE:ENABLE:$arg"
                    "ENABLE_PACK" -> "PLAYBOOK_MANAGE:DISABLE_PACK:$arg"
                    else -> ""
                }
            }
            else -> ""
        }
    }

    private fun defaultRollbackForTarget(target: AiAppCommandTarget, payload: String): String = when (target) {
        AiAppCommandTarget.AI_MODEL_SELECT -> "Chọn lại Model AI trước đó trong Cài đặt -> Tùy chỉnh AI"
        AiAppCommandTarget.AI_MODEL_CONFIGURE -> "Khôi phục thông số AI cũ hoặc bấm Auto-Probe"
        AiAppCommandTarget.APP_SET_EXPERIENCE_MODE -> "Chuyển lại giữa Phổ thông / Kỹ sư IT ở thanh trên cùng"
        AiAppCommandTarget.APP_VPN_CONTROL -> "Bật/Tắt lại VPN Firewall hoặc đổi chế độ lọc"
        AiAppCommandTarget.APP_WATCHDOG_CONTROL,
        AiAppCommandTarget.APP_COLLECTOR_CONTROL,
        AiAppCommandTarget.APP_AI_OBSERVER_CONTROL,
        AiAppCommandTarget.APP_SLA_MONITOR_CONTROL,
        AiAppCommandTarget.APP_AUTO_PROFILE_SWITCH -> "Chuyển công tắc về trạng thái trước đó"
        AiAppCommandTarget.APP_THEME_CONTROL -> "Đổi lại giao diện Sáng/Tối"
        AiAppCommandTarget.APP_FIREWALL_RULE -> "Tắt hoặc xóa luật '${payload.substringAfter("::")}' trong Firewall & DLP"
        AiAppCommandTarget.PLAYBOOK_LIST -> "Không có (thao tác chỉ đọc)"
        AiAppCommandTarget.PLAYBOOK_MANAGE -> "Hoàn tác trạng thái Playbook / Shield Pack trong mục Bảo vệ"
        AiAppCommandTarget.PROFILE_SWITCH -> "Chuyển lại Hồ sơ mạng trước đó"
        AiAppCommandTarget.ROUTER_REBOOT -> "Chờ 1–3 phút để Router khởi động xong và tự kết nối lại"
        AiAppCommandTarget.ROUTER_FACTORY_RESET -> "Khôi phục file Backup cấu hình Router đã lưu trước khi reset"
        AiAppCommandTarget.ROUTER_WIFI_PASSWORD_CHANGE -> "Kết nối lại Wi-Fi bằng mật khẩu mới hoặc khôi phục từ Backup"
        AiAppCommandTarget.PROFILE_DELETE,
        AiAppCommandTarget.PROFILE_RESET_DATA -> "Không thể tự khôi phục sau khi xóa — hãy cân nhắc trước khi xác nhận"
        AiAppCommandTarget.WIPE_CREDENTIALS -> "Nhập lại API Key & mật khẩu Router vào Keystore"
        AiAppCommandTarget.DISABLE_SECURITY_SHIELD -> "Bật lại Bảo mật màn hình / Sinh trắc học trong Cài đặt"
        else -> "Có thể hoàn tác trực tiếp trong giao diện Cài đặt"
    }
}
