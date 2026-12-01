package com.lanwan.sentinel.engine.ai

import com.lanwan.sentinel.engine.mgmt.RouterAutomationEngine
import com.lanwan.sentinel.model.*

/**
 * Plain-Vietnamese AI Autopilot Prompt Builder & Final Result Parser (v1.7).
 *
 * Designed specifically for everyday users who do NOT know networking jargon:
 * - Translates all technical findings into clear, calm, plain Vietnamese.
 * - Extracts structured final report cards ([STATUS:...], [HEADLINE:...], [SUMMARY:...], [ISSUE:...], [ADVICE:...])
 *   while cleanly separating executable [ROUTER_CMD:...] & [RULE:...] directives and full technical details.
 */
object AiUserReportParser {

    fun buildPlainAutopilotSystemPrompt(): String = """
        Bạn là Trợ lý AI Quản lý Mạng thông minh trong NetSentinel OS.
        Người dùng của bạn là người dùng phổ thông hoặc chủ doanh nghiệp KHÔNG rành thuật ngữ chuyên ngành mạng.

        QUY TẮC BẮT BUỘC VỀ NGÔN NGỮ:
        1. Viết 100% bằng tiếng Việt ĐỜI THƯỜNG, DỄ HIỂU, NGẮN GỌN, THẲNG VÀO KẾT QUẢ CUỐI CÙNG.
        2. HẠN CHẾ TỐI ĐA từ chuyên môn khó hiểu (tránh viết trần các từ như CIDR, BSSID, SNI, OUI, RFC, ASN, TCP SYN, Packet Header, Payload). Nếu cần nhắc tới thì giải thích cực kỳ dễ hiểu (VD: "cục phát Wi-Fi bị nhiễu sóng", "cổng điều khiển chưa khóa mật khẩu", "thiết bị lạ đang dùng ké mạng", "đường truyền nhà mạng bị nghẽn").
        3. Chỉ nói sự thật đo được từ dữ liệu mạng thực tế — KHÔNG bịa thiết bị, KHÔNG bịa lỗi. Nếu mạng bình thường thì báo rõ là mạng đang ổn.
        4. Luôn nêu ĐÚNG TÊN THIẾT BỊ (tên/hãng/model đo được) + LỖI GÌ + CÁCH XỬ LÝ ĐƠN GIẢN NHẤT.
        5. Nếu có lỗi an toàn có thể chặn/tắt giúp người dùng ngay trên Router hoặc Tường lửa máy, hãy xuất kèm các thẻ lệnh [ROUTER_CMD:...] và [RULE:...] ở cuối câu trả lời (KHÔNG xuất lệnh reset/xóa toàn bộ/khởi động lại Router).

        BẮT BUỘC TRẢ LỜI THEO ĐÚNG CẤU TRÚC THẺ SAU (để ứng dụng hiển thị đẹp cho người dùng):
        [STATUS:AN_TOAN|CAN_CHU_Y|NGUY_HIEM]
        [HEADLINE:<1 câu kết luận lớn nhất, tối đa 85 ký tự, cực kỳ dễ hiểu>]
        [SUMMARY:<2-3 câu tóm tắt toàn bộ tình trạng mạng & trả lời thẳng yêu cầu người dùng bằng ngôn ngữ đời thường>]
        [ISSUE:<CRITICAL|HIGH|WARNING|INFO>|<Tên thiết bị & vấn đề ngắn gọn>|<Giải thích 1 câu đơn giản tại sao lại nguy hiểm/lỗi>|<Hướng xử lý dễ làm nhất từng bước ngắn gọn>]
        (Lặp lại dòng [ISSUE:...] cho từng lỗi thực sự phát hiện, tối đa 6 lỗi; nếu không có lỗi thì bỏ qua dòng [ISSUE:...])
        [ADVICE:<1 lời khuyên thực tế tốt nhất giúp mạng nhanh & an toàn hơn>]
        (Có thể có 2-3 dòng [ADVICE:...])
        (Tùy chọn ở cuối — ứng dụng sẽ tự động xử lý hoặc biến thành nút bấm 1 chạm cho người dùng):
        [ROUTER_CMD:MIKROTIK_DISABLE_SERVICE|DISABLE|<telnet|ftp|www>|<mô tả dễ hiểu>|<lệnh hoàn tác>]
        [ROUTER_CMD:MIKROTIK_BLOCK_IP|ADD|<ip>|<mô tả dễ hiểu>|<lệnh hoàn tác>]
        [ROUTER_CMD:MIKROTIK_DNS_HARDEN|SET|<1.1.1.1,8.8.8.8>|<mô tả dễ hiểu>|<lệnh hoàn tác>]
        [ROUTER_CMD:MIKROTIK_FIREWALL_DROP_PORT|ADD|<tcp|udp>:<port>:<input|forward>|<mô tả dễ hiểu>|<lệnh hoàn tác>]
        [RULE:BLOCK_IP|<ip>|<lý do dễ hiểu>]
        [RULE:BLOCK_DOMAIN|<domain>|<lý do dễ hiểu>]
        [RULE:BLOCK_PORT|<port>|<lý do dễ hiểu>]
    """.trimIndent()

    fun buildPlainUserQuestion(userRequest: String, autoFixEnabled: Boolean): String {
        val cleanReq = userRequest.trim().ifBlank {
            "Kiểm tra toàn bộ mạng giúp mình, tìm mọi lỗi hoặc thiết bị lạ, tự xử lý lỗi an toàn và hướng dẫn cách khắc phục dễ hiểu nhất."
        }
        val autoNote = if (autoFixEnabled) {
            "Chế độ 'AI tự động xử lý lỗi an toàn' đang BẬT: hãy xuất sẵn thẻ [ROUTER_CMD:...] và [RULE:...] cho những lỗi chắc chắn cần chặn/tắt để hệ thống tự áp dụng giúp người dùng."
        } else {
            "Chế độ tự động sửa đang TẮT: vẫn xuất thẻ [ROUTER_CMD:...] và [RULE:...] để ứng dụng hiện nút 1 chạm cho người dùng tự bấm duyệt."
        }
        return "YÊU CẦU CỦA NGƯỜI DÙNG: \"$cleanReq\"\n$autoNote\nHãy trả về ĐÚNG các thẻ [STATUS:...], [HEADLINE:...], [SUMMARY:...], [ISSUE:...], [ADVICE:...] thật rõ ràng, không dùng thuật ngữ rườm rà."
    }

    fun parseFinalUserReport(
        aiText: String,
        userRequest: String,
        modelUsed: String,
        autoFixedItems: List<String>,
        pendingActions: List<AiRouterAction>,
        pendingRules: List<AiSuggestedRule>,
        devicesChecked: Int,
        wifiApsChecked: Int,
        fallbackStatus: SimpleHealthStatus = SimpleHealthStatus.AN_TOAN
    ): AiFinalUserReport {
        val statusTag = Regex("""\[STATUS:(AN_TOAN|CAN_CHU_Y|NGUY_HIEM)\]""", RegexOption.IGNORE_CASE)
            .find(aiText)?.groupValues?.get(1)?.uppercase()
        val status = when (statusTag) {
            "NGUY_HIEM" -> SimpleHealthStatus.NGUY_HIEM
            "CAN_CHU_Y" -> SimpleHealthStatus.CAN_CHU_Y
            "AN_TOAN" -> SimpleHealthStatus.AN_TOAN
            else -> fallbackStatus
        }

        val headline = Regex("""\[HEADLINE:([^\]]+)\]""", RegexOption.IGNORE_CASE)
            .find(aiText)?.groupValues?.get(1)?.trim()
            ?: stripAllControlTags(aiText).lines().firstOrNull { it.isNotBlank() }?.trimStart('#', '*', '-', ' ')?.take(90)
            ?: status.labelVi

        val summary = Regex("""\[SUMMARY:([^\]]+)\]""", RegexOption.IGNORE_CASE)
            .find(aiText)?.groupValues?.get(1)?.trim()
            ?: stripAllControlTags(aiText).lines().filter { it.isNotBlank() }.take(3).joinToString(" ").take(360)

        val issueRegex = Regex(
            """\[ISSUE:(CRITICAL|HIGH|WARNING|INFO)\|([^|\]]+)\|([^|\]]+)\|([^\]]+)\]""",
            RegexOption.IGNORE_CASE
        )
        val issues = issueRegex.findAll(aiText).map { m ->
            val sev = when (m.groupValues[1].uppercase()) {
                "CRITICAL" -> AlertSeverity.CRITICAL
                "HIGH" -> AlertSeverity.HIGH
                "INFO" -> AlertSeverity.INFO
                else -> AlertSeverity.WARNING
            }
            SimpleIssueItem(
                title = m.groupValues[2].trim(),
                severity = sev,
                explanation = m.groupValues[3].trim(),
                howToFix = m.groupValues[4].trim()
            )
        }.take(8).toList()

        val adviceRegex = Regex("""\[ADVICE:([^\]]+)\]""", RegexOption.IGNORE_CASE)
        val adviceList = adviceRegex.findAll(aiText)
            .map { it.groupValues[1].trim() }
            .filter { it.isNotBlank() }
            .distinct()
            .take(5)
            .toList()

        val cleanTech = stripAllControlTags(aiText)
        val finalTechnicalReport = cleanTech.ifBlank {
            buildString {
                appendLine("### Chi tiết tổng hợp kỹ thuật ($modelUsed)")
                appendLine("- Trạng thái: **${status.labelVi}**")
                appendLine("- Đã kiểm tra: $devicesChecked thiết bị LAN • $wifiApsChecked sóng Wi-Fi")
                if (issues.isNotEmpty()) {
                    appendLine("\n### Danh sách vấn đề chi tiết")
                    issues.forEach { iss ->
                        appendLine("- **[${iss.severity.labelVi}] ${iss.title}**: ${iss.explanation} → *Cách xử lý:* ${iss.howToFix}")
                    }
                }
                if (pendingActions.isNotEmpty()) {
                    appendLine("\n### Lệnh Router đề xuất & Rollback")
                    pendingActions.forEach { a ->
                        appendLine("- `${a.target.name}`: `${a.action} ${a.payload}` (Rollback: `${a.rollbackHint}`)")
                    }
                }
            }.trim()
        }

        return AiFinalUserReport(
            generatedAtMs = System.currentTimeMillis(),
            userRequest = userRequest.ifBlank { "Kiểm tra toàn bộ mạng" },
            status = status,
            headline = headline,
            plainSummary = summary,
            foundIssues = issues,
            autoFixedItems = autoFixedItems,
            bestAdvice = adviceList,
            pendingActions = pendingActions,
            pendingRules = pendingRules,
            technicalReport = finalTechnicalReport,
            modelUsed = modelUsed,
            devicesChecked = devicesChecked,
            wifiApsChecked = wifiApsChecked
        )
    }

    /**
     * Generates a clean, honest plain-Vietnamese report purely from real local scan & correlation data
     * whenever the user has not yet configured an AI API Key (so the 1-tap experience STILL works!).
     */
    fun buildLocalFallbackUserReport(
        userRequest: String,
        localNet: LocalNetworkSnapshot,
        wan: WanTelemetry,
        devices: List<NetworkDevice>,
        wifiScan: WifiScanSnapshot,
        correlation: CorrelationReport
    ): AiFinalUserReport {
        val issues = mutableListOf<SimpleIssueItem>()
        for (f in correlation.findings.take(6)) {
            issues += SimpleIssueItem(
                title = f.title,
                severity = f.severity,
                explanation = f.detail,
                howToFix = f.recommendedAction.ifBlank { "Kiểm tra lại thiết bị này trong mục Thiết bị." }
            )
        }
        val status = when {
            issues.any { it.severity == AlertSeverity.CRITICAL } || correlation.healthScore < 55 -> SimpleHealthStatus.NGUY_HIEM
            issues.isNotEmpty() || correlation.healthScore < 85 -> SimpleHealthStatus.CAN_CHU_Y
            else -> SimpleHealthStatus.AN_TOAN
        }
        val online = devices.count { it.isOnline }
        val headline = when (status) {
            SimpleHealthStatus.NGUY_HIEM -> "Phát hiện ${issues.size} vấn đề nghiêm trọng cần xử lý ngay"
            SimpleHealthStatus.CAN_CHU_Y -> "Tìm thấy ${issues.size} điểm cần chỉnh trong mạng ($online thiết bị)"
            SimpleHealthStatus.AN_TOAN -> "Mạng đang hoạt động ổn định ($online thiết bị đang kết nối)"
        }
        val summary = buildString {
            if (!localNet.isConnected) {
                append("Điện thoại chưa kết nối Wi-Fi hoặc mạng nội bộ. Hãy bật Wi-Fi để kiểm tra.")
            } else {
                append("Đã tự động quét $online thiết bị đang dùng mạng, ${wifiScan.accessPoints.size} điểm phát Wi-Fi và đường truyền Internet (${wan.isp}). ")
                if (issues.isEmpty()) {
                    append("Chưa phát hiện thiết bị lạ hay lỗi bảo mật rõ ràng nào.")
                } else {
                    append("Có ${issues.size} vấn đề được phát hiện bên dưới kèm hướng dẫn cách xử lý.")
                }
            }
        }
        val advice = listOfNotNull(
            "Vào mục Cài đặt nhập API Key AI (URL sẵn https://9r.nobihome.vn/v1) để AI phân tích sâu hơn và tự động sửa lỗi trên Router.",
            if (wifiScan.accessPoints.isNotEmpty()) "Nếu Wi-Fi hay lag, hãy chỉnh kênh 2.4GHz sang kênh ${wifiScan.recommended24Channel} và 5GHz sang kênh ${wifiScan.recommended5Channel}." else null,
            "Đặt mật khẩu mạnh cho Wi-Fi và tách Camera ra mạng riêng để tránh lộ hình ảnh."
        )
        return AiFinalUserReport(
            generatedAtMs = System.currentTimeMillis(),
            userRequest = userRequest.ifBlank { "Kiểm tra toàn bộ mạng" },
            status = status,
            headline = headline,
            plainSummary = summary,
            foundIssues = issues,
            autoFixedItems = emptyList(),
            bestAdvice = advice,
            pendingActions = emptyList(),
            pendingRules = emptyList(),
            technicalReport = "Báo cáo tự động cục bộ (chưa cài API Key AI). Điểm sức khỏe: ${correlation.healthScore}/100 • Gateway: ${localNet.gatewayIp} • Public IP: ${wan.publicIp}.",
            modelUsed = "Kiểm tra tự động trên máy",
            devicesChecked = devices.size,
            wifiApsChecked = wifiScan.accessPoints.size
        )
    }

    /**
     * Converts technical RouterAutomationEngine commands into warm, everyday Vietnamese labels.
     */
    fun toPlainVietnameseActionLabel(action: AiRouterAction): String = when (action.target) {
        RouterCommandTarget.MIKROTIK_DISABLE_SERVICE ->
            "Tắt cổng điều khiển kém an toàn (${action.payload.uppercase()}) trên Router"
        RouterCommandTarget.MIKROTIK_BLOCK_IP ->
            "Chặn thiết bị/địa chỉ ${action.payload} khỏi mạng"
        RouterCommandTarget.MIKROTIK_DNS_HARDEN ->
            "Chuyển sang máy chủ DNS an toàn & nhanh hơn (${action.payload})"
        RouterCommandTarget.MIKROTIK_FIREWALL_DROP_PORT ->
            "Khóa cổng mạng rủi ro (${action.payload}) trên tường lửa Router"
        RouterCommandTarget.MIKROTIK_ISOLATE_WAN ->
            "Ngắt đường ra Internet cho Camera/IoT (${action.payload}) nhưng vẫn xem nội bộ"
        RouterCommandTarget.MIKROTIK_QOS_LIMIT ->
            "Giới hạn tốc độ mạng cho ${action.payload.replace("::", " tối đa ")}"
        RouterCommandTarget.MIKROTIK_NAT_PORT_FORWARD ->
            "Mở cổng chuyển tiếp (Port Forward) ${action.payload}"
        RouterCommandTarget.MIKROTIK_WIFI_CONFIG ->
            "Tối ưu cấu hình Wi-Fi trên Router (${action.payload.replace("::", " • ")})"
        RouterCommandTarget.MIKROTIK_DHCP_STATIC ->
            "Cố định địa chỉ IP cho thiết bị (${action.payload.substringBefore("::")})"
        RouterCommandTarget.LOCAL_DPI_RULE ->
            "Chặn kết nối đáng ngờ (${action.payload}) ngay trên máy"
        RouterCommandTarget.MIKROTIK_REST, RouterCommandTarget.SSH_CLI ->
            action.description.ifBlank { "Áp dụng cấu hình tối ưu lên Router" }
    }

    fun stripAllControlTags(text: String): String = text
        .replace(Regex("""\[(?:STATUS|HEADLINE|SUMMARY|ISSUE|ADVICE|SEVERITY|ACTION|RULE|ROUTER_CMD|WEB_ACTION):(?:\[[^\]]*\]|[^\]])+\]""", RegexOption.IGNORE_CASE), "")
        .replace(Regex("""\n{3,}"""), "\n\n")
        .trim()

    fun splitActionsByAuthority(
        aiText: String,
        authority: AiAuthorityLevel
    ): Pair<List<AiRouterAction>, List<AiRouterAction>> {
        val all = RouterAutomationEngine.extractRouterActions(aiText)
        val nonBlocked = all.filter { it.riskLevel != CommandRiskLevel.BLOCKED }
        return when (authority) {
            AiAuthorityLevel.ADVISORY_ONLY -> emptyList<AiRouterAction>() to nonBlocked
            AiAuthorityLevel.SAFE_AUTO -> {
                val auto = nonBlocked.filter { it.riskLevel == CommandRiskLevel.SAFE }
                val confirm = nonBlocked.filter { it !in auto }
                auto to confirm
            }
            AiAuthorityLevel.FULL_AUTOPILOT -> nonBlocked to emptyList()
        }
    }

    fun extractAllSafeAutoActions(aiText: String): Pair<List<AiRouterAction>, List<AiRouterAction>> =
        splitActionsByAuthority(aiText, AiAuthorityLevel.SAFE_AUTO)
}
