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

    internal data class ParsedBracketTag(
        val start: Int,
        val endExclusive: Int,
        val tag: String,
        val payload: String
    )

    internal val SAFE_DNS_RESOLVERS: Set<String> = setOf(
        "1.1.1.1", "1.0.0.1",
        "8.8.8.8", "8.8.4.4",
        "9.9.9.9", "149.112.112.112",
        "94.140.14.14", "94.140.15.15",
        "208.67.222.222", "208.67.220.220"
    )

    private val ALL_CONTROL_TAGS: Set<String> = setOf(
        "STATUS", "CONFIDENCE", "HEADLINE", "SUMMARY", "ISSUE", "ADVICE",
        "SEVERITY", "ACTION", "RULE", "ROUTER_CMD", "APP_CMD", "WEB_ACTION", "AI_TOOL"
    )

    private val MULTI_NEWLINE_REGEX = Regex("""\n{3,}""")

    private class TagSpan(
        val start: Int,
        val endExclusive: Int,
        val tag: String,
        val payloadStart: Int,
        val payloadEnd: Int
    )

    /**
     * Strict O(n) single-pass stack scanner for balanced `[TAG:payload]` directives.
     * Supports arbitrary nested `[...]` and resets at `\r`/`\n` so malformed/unclosed brackets
     * can never backtrack exponentially (ReDoS-proof) or swallow tags on subsequent lines.
     * Defers payload substring extraction until after top-level pruning so deeply nested tags
     * never cause O(k*n) quadratic allocations.
     */
    internal fun scanControlTags(
        text: String,
        allowedTags: Set<String>,
        includeBareReadySynthesis: Boolean = false
    ): List<ParsedBracketTag> {
        if (text.isEmpty()) return emptyList()
        var openStack = IntArray(64)
        var top = 0
        val matched = mutableListOf<TagSpan>()
        val readyToken = "READY_FOR_SYNTHESIS"

        for (i in text.indices) {
            when (text[i]) {
                '\r', '\n' -> top = 0
                '[' -> {
                    if (top == openStack.size) {
                        openStack = openStack.copyOf(openStack.size * 2)
                    }
                    openStack[top++] = i
                }
                ']' -> {
                    if (top > 0) {
                        val openIdx = openStack[--top]
                        val contentStart = openIdx + 1
                        if (contentStart >= i) continue
                        if (includeBareReadySynthesis &&
                            i - contentStart == readyToken.length &&
                            text.regionMatches(contentStart, readyToken, 0, readyToken.length, ignoreCase = true)
                        ) {
                            matched += TagSpan(openIdx, i + 1, readyToken, i, i)
                            continue
                        }
                        var colonIdx = -1
                        var p = contentStart
                        val limit = minOf(i, contentStart + 24)
                        while (p < limit) {
                            val c = text[p]
                            if (c == ':') {
                                colonIdx = p
                                break
                            }
                            if (!(c in 'A'..'Z' || c in 'a'..'z' || c == '_')) {
                                break
                            }
                            p++
                        }
                        if (colonIdx > contentStart) {
                            val tagName = text.substring(contentStart, colonIdx).uppercase()
                            val payloadStart = colonIdx + 1
                            if (tagName in allowedTags && i > payloadStart) {
                                matched += TagSpan(openIdx, i + 1, tagName, payloadStart, i)
                            }
                        }
                    }
                }
            }
        }
        if (matched.isEmpty()) return emptyList()
        if (matched.size > 1) {
            matched.sortWith(compareBy<TagSpan> { it.start }.thenByDescending { it.endExclusive })
        }
        val topLevel = ArrayList<ParsedBracketTag>(matched.size)
        var maxEnd = -1
        for (span in matched) {
            if (span.start >= maxEnd) {
                val payload = if (span.payloadStart < span.payloadEnd) {
                    text.substring(span.payloadStart, span.payloadEnd)
                } else ""
                topLevel += ParsedBracketTag(span.start, span.endExclusive, span.tag, payload)
                maxEnd = span.endExclusive
            }
        }
        return topLevel
    }

    internal fun splitTopLevelPipe(text: String): List<String> {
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

    internal fun isSafeWellKnownDnsPayload(payload: String): Boolean {
        val tokens = payload.split(',', ';', ' ', '\t')
            .map { it.trim() }
            .filter { it.isNotBlank() }
        return tokens.isNotEmpty() && tokens.all { it in SAFE_DNS_RESOLVERS }
    }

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
        [CONFIDENCE:<số nguyên 50..100 thể hiện độ chắc chắn dựa trên bằng chứng đo được>]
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
        fallbackStatus: SimpleHealthStatus = SimpleHealthStatus.AN_TOAN,
        deepDossier: String = "",
        forensics: DeepForensicsReport? = null,
        verifiedAfterFixItems: List<String> = emptyList(),
        overallScore: Int = 100,
        aiToolHistory: List<AiToolExecutionRecord> = emptyList(),
        pendingAppCommands: List<AiAppCommand> = emptyList(),
        modelUsedStatus: String = ""
    ): AiFinalUserReport {
        val parsedTags = scanControlTags(
            aiText,
            allowedTags = setOf("STATUS", "CONFIDENCE", "HEADLINE", "SUMMARY", "ISSUE", "ADVICE")
        )
        val statusTag = parsedTags
            .firstOrNull { it.tag == "STATUS" }
            ?.payload?.trim()?.uppercase()
        val status = when (statusTag) {
            "NGUY_HIEM" -> SimpleHealthStatus.NGUY_HIEM
            "CAN_CHU_Y" -> SimpleHealthStatus.CAN_CHU_Y
            "AN_TOAN" -> SimpleHealthStatus.AN_TOAN
            else -> fallbackStatus
        }
        val confidence = parsedTags
            .firstOrNull { it.tag == "CONFIDENCE" }
            ?.payload?.trim()?.removeSuffix("%")?.trim()?.toIntOrNull()?.coerceIn(1, 100)
            ?: if (forensics != null && forensics.capturedAtMs > 0L) 92 else 82

        val cleanTech = stripAllControlTags(aiText)

        val headline = parsedTags
            .firstOrNull { it.tag == "HEADLINE" && it.payload.isNotBlank() }
            ?.payload?.trim()
            ?: cleanTech.lines().firstOrNull { it.isNotBlank() }?.trimStart('#', '*', '-', ' ')?.take(90)
            ?: status.labelVi

        val summary = parsedTags
            .firstOrNull { it.tag == "SUMMARY" && it.payload.isNotBlank() }
            ?.payload?.trim()
            ?: cleanTech.lines().filter { it.isNotBlank() }.take(3).joinToString(" ").take(360)

        val issues = parsedTags
            .asSequence()
            .filter { it.tag == "ISSUE" }
            .mapNotNull { tag ->
                val parts = splitTopLevelPipe(tag.payload)
                if (parts.size < 4) return@mapNotNull null
                val sev = when (parts[0].trim().uppercase()) {
                    "CRITICAL" -> AlertSeverity.CRITICAL
                    "HIGH" -> AlertSeverity.HIGH
                    "WARNING", "WARN", "MEDIUM", "MED" -> AlertSeverity.WARNING
                    "INFO", "LOW" -> AlertSeverity.INFO
                    else -> return@mapNotNull null
                }
                val title = parts[1].trim()
                val explanation = parts[2].trim()
                val howToFix = parts.subList(3, parts.size).joinToString("|").trim()
                if (title.isBlank() || explanation.isBlank() || howToFix.isBlank()) return@mapNotNull null
                SimpleIssueItem(
                    title = title,
                    severity = sev,
                    explanation = explanation,
                    howToFix = howToFix
                )
            }
            .take(8)
            .toList()

        val adviceList = parsedTags
            .asSequence()
            .filter { it.tag == "ADVICE" }
            .map { it.payload.trim() }
            .filter { it.isNotBlank() }
            .distinct()
            .take(5)
            .toList()

        val baseTech = cleanTech.ifBlank {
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
        val cleanDossier = if (deepDossier.isNotBlank()) stripAllControlTags(deepDossier) else ""
        val finalTechnicalReport = buildString {
            if (cleanDossier.isNotBlank()) {
                appendLine("### Hồ sơ Điều tra Phần chìm (Vòng 1 — 10 tầng)")
                appendLine(cleanDossier)
            }
            if (forensics != null && forensics.forensicSummaryLines.isNotEmpty()) {
                if (isNotEmpty()) appendLine()
                appendLine("### Số liệu đo thực tế đa tầng")
                forensics.forensicSummaryLines.forEach { appendLine("- $it") }
            }
            if (verifiedAfterFixItems.isNotEmpty()) {
                if (isNotEmpty()) appendLine()
                appendLine("### Kiểm chứng khép kín sau xử lý (Vòng 3)")
                verifiedAfterFixItems.forEach { rawItem ->
                    val item = rawItem.trim()
                    val isFailed = item.startsWith("✗") ||
                        item.startsWith("FAIL", ignoreCase = true) ||
                        item.startsWith("LỖI", ignoreCase = true) ||
                        item.startsWith("ROLLBACK", ignoreCase = true)
                    if (isFailed) {
                        appendLine(if (item.startsWith("✗")) "- $item" else "- ✗ $item")
                    } else {
                        appendLine(if (item.startsWith("✓")) "- $item" else "- ✓ $item")
                    }
                }
            }
            if (aiToolHistory.isNotEmpty()) {
                if (isNotEmpty()) appendLine()
                appendLine("### Công cụ AI đã tự chủ gọi trực tiếp (${aiToolHistory.size} bước)")
                aiToolHistory.forEach { t ->
                    appendLine("- #${t.step} `${t.toolName}` (${t.target.ifBlank { "toàn mạng" }}, ${t.durationMs}ms): ${t.summary}")
                }
            }
            if (baseTech.isNotBlank() && baseTech != cleanDossier && !cleanDossier.contains(baseTech)) {
                if (isNotEmpty()) appendLine()
                if (cleanDossier.isNotBlank()) {
                    appendLine("### Tổng hợp kỹ thuật (Vòng 2)")
                }
                append(baseTech)
            }
        }.trim()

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
            wifiApsChecked = wifiApsChecked,
            verifiedAfterFixItems = verifiedAfterFixItems,
            aiToolHistory = aiToolHistory,
            rootCauseConfidencePct = confidence,
            overallScore = overallScore.coerceIn(0, 100),
            pendingAppCommands = pendingAppCommands,
            modelUsedStatus = modelUsedStatus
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
        correlation: CorrelationReport,
        forensics: DeepForensicsReport? = null,
        meshReport: MeshTopologyReport? = null,
        deepAudit: DeepSystemAuditReport? = null,
        aiConfigured: Boolean = false,
        aiErrorNote: String = ""
    ): AiFinalUserReport {
        val issues = mutableListOf<SimpleIssueItem>()
        if (forensics != null) {
            when (forensics.bottleneckOrigin) {
                BottleneckOrigin.WAN_OFFLINE -> issues += SimpleIssueItem(
                    title = "Mất tín hiệu Internet từ nhà mạng",
                    severity = AlertSeverity.CRITICAL,
                    explanation = forensics.bottleneckExplanationVi,
                    howToFix = "1) Kiểm tra đèn PON/LOS trên modem cáp quang (nếu đèn đỏ là đứt/lỏng dây quang). 2) Tắt nguồn modem 30 giây rồi bật lại. 3) Gọi tổng đài nhà mạng kiểm tra đường dây."
                )
                BottleneckOrigin.WIFI_LOCAL_BOTTLENECK -> issues += SimpleIssueItem(
                    title = "Sóng Wi-Fi / cục phát trong nhà bị nghẽn",
                    severity = AlertSeverity.HIGH,
                    explanation = forensics.bottleneckExplanationVi,
                    howToFix = "1) Đổi kênh Wi-Fi sang kênh ${wifiScan.recommended24Channel} (2.4GHz) hoặc ưu tiên dùng sóng 5GHz. 2) Đặt cục phát ở chỗ thoáng, tránh sát tường dày/lò vi sóng và khởi động lại cục phát."
                )
                BottleneckOrigin.ISP_WAN_BOTTLENECK -> issues += SimpleIssueItem(
                    title = "Đường truyền ra ngoài của nhà mạng bị chậm",
                    severity = AlertSeverity.HIGH,
                    explanation = forensics.bottleneckExplanationVi,
                    howToFix = "Wi-Fi trong nhà vẫn tốt. Kiểm tra xem có máy nào đang tải nặng không; nếu không, hãy liên hệ nhà mạng (${wan.isp}) để kiểm tra suy hao quang hoặc định tuyến."
                )
                BottleneckOrigin.DNS_BOTTLENECK -> issues += SimpleIssueItem(
                    title = "Hệ thống tra địa chỉ web (DNS) đang chậm hoặc bất thường",
                    severity = AlertSeverity.HIGH,
                    explanation = forensics.bottleneckExplanationVi,
                    howToFix = "Đổi máy chủ DNS trên cục phát Wi-Fi sang 1.1.1.1 và 8.8.8.8 để mở trang web và ứng dụng nhanh, ổn định hơn."
                )
                BottleneckOrigin.HEALTHY -> Unit
            }
            if (forensics.doubleNatDetected) {
                issues += SimpleIssueItem(
                    title = "Mạng đang bị nối chồng 2 cục phát (Double NAT)",
                    severity = AlertSeverity.WARNING,
                    explanation = "Hai cục phát đều tự cấp mạng riêng (${forensics.natPathSummary}), dễ làm gọi video/chơi game chập chờn hoặc khó xem Camera từ xa.",
                    howToFix = "Chuyển cục phát phụ sang chế độ Access Point (AP Mode) hoặc nhờ nhà mạng bật Bridge trên modem chính."
                )
            }
            if (forensics.dnsHijackSuspected) {
                issues += SimpleIssueItem(
                    title = "Phát hiện can thiệp chuyển hướng địa chỉ mạng (DNS)",
                    severity = AlertSeverity.CRITICAL,
                    explanation = forensics.dnsHijackDetail,
                    howToFix = "Đổi ngay DNS trên Router/Modem về 1.1.1.1 và 8.8.8.8 và đổi mật khẩu quản trị cục phát Wi-Fi."
                )
            }
            if (forensics.bufferbloatDeltaMs >= 50.0 && forensics.bufferbloatGrade.isNotBlank()) {
                issues += SimpleIssueItem(
                    title = "Mạng bị nghẽn hàng đợi khi có máy tải nặng (Bufferbloat hạng ${forensics.bufferbloatGrade})",
                    severity = if (forensics.bufferbloatDeltaMs >= 100.0) AlertSeverity.HIGH else AlertSeverity.WARNING,
                    explanation = "Khi một máy trong nhà tải file/xem 4K, độ trễ mạng tăng vọt thêm +${forensics.bufferbloatDeltaMs.toInt()}ms khiến game và gọi video bị giật.",
                    howToFix = "Bật tính năng ưu tiên băng thông thông minh (QoS / SQM / Smart Queue) trên cục phát Wi-Fi để chia đều tốc độ cho mọi máy."
                )
            }
            if (!forensics.mtuProbeOk && forensics.mtuNote.isNotBlank()) {
                issues += SimpleIssueItem(
                    title = "Gói tin đường truyền bị phân mảnh (lỗi cỡ gói MTU)",
                    severity = AlertSeverity.WARNING,
                    explanation = forensics.mtuNote,
                    howToFix = "Trong trang cài đặt WAN/PPPoE của Modem, chỉnh MTU về 1492 (hoặc bật MSS Clamping) để mở web và ứng dụng không bị đứng."
                )
            }
            if (forensics.ipv6LeakWarning.isNotBlank()) {
                issues += SimpleIssueItem(
                    title = "Lưu lượng IPv6 đi song song ngoài lá chắn lọc IPv4",
                    severity = AlertSeverity.WARNING,
                    explanation = forensics.ipv6LeakWarning,
                    howToFix = "Nếu cần kiểm soát chặt toàn bộ lưu lượng trên máy, tắt tạm IPv6 trên cục phát hoặc bổ sung luật chặn trực tiếp trên Router."
                )
            }
            if (forensics.captivePortalDetected) {
                issues += SimpleIssueItem(
                    title = "Mạng Wi-Fi yêu cầu đăng nhập trình duyệt (Captive Portal)",
                    severity = AlertSeverity.WARNING,
                    explanation = "Mạng hiện tại đang chặn hoặc chuyển hướng truy cập web cho đến khi xác nhận đăng nhập trên trang cổng chào.",
                    howToFix = "Mở trình duyệt để hoàn tất đăng nhập Wi-Fi công cộng, tránh nhập mật khẩu ngân hàng trên mạng mở."
                )
            }
            if (forensics.cgnatDetected && !forensics.doubleNatDetected) {
                issues += SimpleIssueItem(
                    title = "Đường truyền nhà mạng dùng chung IP (CGNAT)",
                    severity = AlertSeverity.INFO,
                    explanation = "Nhà mạng cấp IP chia sẻ (${forensics.natPathSummary}), không ảnh hưởng lướt web nhưng có thể khó mở cổng Camera/VPN từ xa.",
                    howToFix = "Nếu cần mở port Camera hoặc VPN trực tiếp, hãy yêu cầu nhà mạng cấp IPv4 Public riêng."
                )
            }
            if (23 in forensics.gatewaySig.openMgmtPorts || forensics.gatewaySig.httpCleartextBasicAuth || forensics.gatewaySig.snmpSysDescr.isNotBlank()) {
                issues += SimpleIssueItem(
                    title = "Cục phát ${forensics.gatewaySig.friendlyRouterLabel.ifBlank { "Wi-Fi" }} đang mở cổng điều khiển kém an toàn",
                    severity = AlertSeverity.HIGH,
                    explanation = "Cục phát vẫn bật dịch vụ quản trị cũ không mã hóa, kẻ xấu trong mạng có thể dò mật khẩu điều khiển.",
                    howToFix = "Mở trang quản trị cục phát (hoặc để AI tự tắt), tắt Telnet/FTP/SNMP mặc định và đổi mật khẩu quản trị mạnh."
                )
            }
        }
        if (meshReport != null && meshReport.analyzedAtMs > 0L) {
            if (meshReport.rogueMeshCount > 0) {
                issues += SimpleIssueItem(
                    title = "Phát hiện cục phát Wi-Fi nghi giả mạo cùng tên '${meshReport.ssid}'",
                    severity = AlertSeverity.CRITICAL,
                    explanation = "Có thiết bị phát cùng tên Wi-Fi nhưng khác chuẩn mã hóa/hãng với hệ thống Mesh của bạn.",
                    howToFix = "Kiểm tra lại các cục phát Wi-Fi trong nhà, bật chuẩn bảo mật WPA2/WPA3 đồng nhất và đổi mật khẩu Wi-Fi."
                )
            }
            if (meshReport.backhaulOverlapCount > 0) {
                issues += SimpleIssueItem(
                    title = "Các cục phát Wi-Fi Mesh đang phát đè chung kênh sóng",
                    severity = AlertSeverity.WARNING,
                    explanation = "Phát hiện ${meshReport.backhaulOverlapCount} cặp Node Mesh chồng kênh sóng với nhau, dễ gây tụt tốc độ và giật khi nhiều người dùng cùng lúc.",
                    howToFix = "Đặt kênh 2.4GHz tách biệt (1, 6, 11) hoặc bật chế độ tối ưu kênh tự động (Auto Channel Optimization) trong app quản lý Mesh."
                )
            }
            if (meshReport.stickyClientDetected) {
                issues += SimpleIssueItem(
                    title = "Wi-Fi Mesh chưa tự chuyển sang cục phát gần hơn",
                    severity = AlertSeverity.WARNING,
                    explanation = "Điện thoại đang bám cục sóng yếu dù ngay cạnh có cục Mesh mạnh hơn +${meshReport.stickyClientDeltaDbm} dB.",
                    howToFix = "Bật tính năng Fast Roaming (chuyển vùng nhanh) trên ứng dụng quản lý Wi-Fi Mesh hoặc tắt/bật lại Wi-Fi."
                )
            }
        }
        val adbTvs = devices.filter { it.isOnline && it.openPorts.any { p -> p.port == 5555 } }
        if (adbTvs.isNotEmpty()) {
            issues += SimpleIssueItem(
                title = "Smart TV / Android Box (${adbTvs.first().displayName}) đang mở cổng gỡ lỗi ADB 5555",
                severity = AlertSeverity.CRITICAL,
                explanation = "Cổng ADB 5555 cho phép cài ứng dụng hoặc điều khiển ngầm TV qua mạng Wi-Fi mà không cần mật khẩu.",
                howToFix = "Vào Cài đặt trên TV/Box -> Tùy chọn nhà phát triển -> Tắt ngay 'Gỡ lỗi qua mạng / USB Debugging'."
            )
        }
        if (deepAudit != null && deepAudit.auditedAtMs > 0L) {
            deepAudit.exploitFindings
                .filter { it.severity.weight >= RiskLevel.HIGH.weight }
                .take(5)
                .forEach { f ->
                    if (issues.none { it.title.equals(f.title, ignoreCase = true) }) {
                        issues += SimpleIssueItem(
                            title = f.title,
                            severity = if (f.severity == RiskLevel.CRITICAL) AlertSeverity.CRITICAL else AlertSeverity.HIGH,
                            explanation = "Đã xác minh trực tiếp qua gói tin thực (${f.targetIp}:${f.port}): ${f.wireProof}",
                            howToFix = f.remediation.ifBlank { "Kiểm tra lại dịch vụ trên ${f.targetIp} và khóa cổng không cần thiết." }
                        )
                    }
                }
            val riskyUpnp = deepAudit.upnpIgdReport?.riskyMappingsCount ?: 0
            if (riskyUpnp > 0) {
                issues += SimpleIssueItem(
                    title = "Router đang tự mở $riskyUpnp cổng NAT rủi ro ra Internet qua UPnP",
                    severity = AlertSeverity.HIGH,
                    explanation = "UPnP IGD đang chuyển tiếp cổng từ ngoài Internet thẳng vào thiết bị trong LAN mà không cần bạn phê duyệt.",
                    howToFix = "Mở trang quản trị Router -> tắt UPnP nếu không cần thiết và kiểm tra bảng Port Forwarding."
                )
            }
        }
        for (f in correlation.findings.take(6)) {
            if (issues.size >= 8) break
            if (issues.none { it.title.equals(f.title, ignoreCase = true) }) {
                issues += SimpleIssueItem(
                    title = f.title,
                    severity = f.severity,
                    explanation = f.detail,
                    howToFix = f.recommendedAction.ifBlank { "Kiểm tra lại thiết bị này trong mục Thiết bị." }
                )
            }
        }
        val status = when {
            !localNet.isConnected -> SimpleHealthStatus.CAN_CHU_Y
            issues.any { it.severity == AlertSeverity.CRITICAL } || correlation.healthScore < 55 -> SimpleHealthStatus.NGUY_HIEM
            issues.isNotEmpty() || correlation.healthScore < 85 -> SimpleHealthStatus.CAN_CHU_Y
            else -> SimpleHealthStatus.AN_TOAN
        }
        val online = devices.count { it.isOnline }
        val headline = when {
            !localNet.isConnected -> "Điện thoại chưa kết nối Wi-Fi hoặc mạng nội bộ"
            status == SimpleHealthStatus.NGUY_HIEM && issues.isNotEmpty() ->
                "Phát hiện ${issues.size} vấn đề nghiêm trọng cần xử lý ngay"
            status == SimpleHealthStatus.NGUY_HIEM ->
                "Điểm an toàn mạng đang thấp (${correlation.healthScore}/100) — cần kiểm tra ngay"
            status == SimpleHealthStatus.CAN_CHU_Y && issues.isNotEmpty() ->
                "Tìm thấy ${issues.size} điểm cần chỉnh trong mạng ($online thiết bị)"
            status == SimpleHealthStatus.CAN_CHU_Y ->
                "Mạng ổn định nhưng còn điểm cần tối ưu (${correlation.healthScore}/100, $online thiết bị)"
            else -> "Mạng đang khỏe và ổn định ($online thiết bị đang dùng)"
        }
        val summary = buildString {
            if (!localNet.isConnected) {
                append("Điện thoại chưa kết nối Wi-Fi hoặc mạng nội bộ. Hãy bật Wi-Fi để kiểm tra.")
            } else {
                append("Đã kiểm tra sâu $online thiết bị đang kết nối, ${wifiScan.accessPoints.size} sóng Wi-Fi xung quanh và đường truyền nhà mạng (${wan.isp}). ")
                if (forensics != null) {
                    append("${forensics.bottleneckOrigin.plainUserVi}. ")
                }
                if (aiConfigured && aiErrorNote.isNotBlank()) {
                    append("(Lưu ý: AI Cloud tạm gián đoạn: ${aiErrorNote.take(90)}, hệ thống đã tự tổng hợp bằng 10 cảm biến trực tiếp trên máy.) ")
                }
                if (issues.isEmpty()) {
                    append("Chưa phát hiện thiết bị lạ hay lỗi ẩn nào.")
                } else {
                    append("Xem chi tiết ${issues.size} vấn đề và cách xử lý đơn giản bên dưới.")
                }
            }
        }
        val advice = listOfNotNull(
            if (!aiConfigured) {
                "Vào Cài đặt nhập Khóa AI để AI phân tích sâu 3 vòng và tự xử lý trực tiếp lỗi trên cục phát giúp bạn."
            } else if (aiErrorNote.isNotBlank()) {
                "Kiểm tra lại kết nối Internet hoặc Model AI trong Cài đặt -> Tùy chỉnh AI để bật lại phân tích 3 vòng đám mây."
            } else null,
            if (wifiScan.accessPoints.isNotEmpty()) "Nếu Wi-Fi hay giật, hãy đặt kênh 2.4GHz sang kênh ${wifiScan.recommended24Channel} và ưu tiên kết nối băng tần 5GHz." else null,
            "Đổi mật khẩu Wi-Fi mạnh và đánh dấu các máy quen thuộc trong mục Thiết bị để dễ phát hiện máy dùng chùa."
        )
        val techLines = buildString {
            val headerNote = when {
                !aiConfigured -> "Báo cáo điều tra cục bộ (chưa cài Khóa AI)."
                aiErrorNote.isNotBlank() -> "Báo cáo điều tra cục bộ (AI Cloud tạm lỗi: $aiErrorNote)."
                else -> "Báo cáo điều tra cục bộ 10 cảm biến."
            }
            appendLine("$headerNote Điểm sức khỏe: ${correlation.healthScore}/100 • Gateway: ${localNet.gatewayIp} • Public IP: ${wan.publicIp}.")
            forensics?.forensicSummaryLines?.forEach { appendLine("- $it") }
            deepAudit?.summaryLine?.takeIf { it.isNotBlank() }?.let { appendLine("- Deep Audit: $it") }
        }.trim()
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
            technicalReport = techLines,
            modelUsed = "Điều tra sâu 10 cảm biến trên máy",
            devicesChecked = devices.size,
            wifiApsChecked = wifiScan.accessPoints.size,
            rootCauseConfidencePct = if (forensics != null && forensics.capturedAtMs > 0L) 88 else 72,
            overallScore = correlation.healthScore.coerceIn(0, 100)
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

    fun stripAllControlTags(text: String): String {
        val tags = scanControlTags(text, allowedTags = ALL_CONTROL_TAGS, includeBareReadySynthesis = true)
        if (tags.isEmpty()) {
            return MULTI_NEWLINE_REGEX.replace(text, "\n\n").trim()
        }
        val sb = StringBuilder(text.length)
        var cursor = 0
        for (t in tags) {
            if (t.start > cursor) {
                sb.append(text, cursor, t.start)
            }
            cursor = maxOf(cursor, t.endExclusive)
        }
        if (cursor < text.length) {
            sb.append(text, cursor, text.length)
        }
        return MULTI_NEWLINE_REGEX.replace(sb.toString(), "\n\n").trim()
    }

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
            AiAuthorityLevel.FULL_AUTOPILOT -> {
                val auto = nonBlocked.filter { act ->
                    act.riskLevel != CommandRiskLevel.HIGH_IMPACT &&
                        act.target != RouterCommandTarget.SSH_CLI &&
                        act.target != RouterCommandTarget.MIKROTIK_REST &&
                        act.target != RouterCommandTarget.MIKROTIK_NAT_PORT_FORWARD &&
                        act.target != RouterCommandTarget.MIKROTIK_WIFI_CONFIG &&
                        (act.target != RouterCommandTarget.MIKROTIK_DNS_HARDEN || isSafeWellKnownDnsPayload(act.payload))
                }
                val confirm = nonBlocked.filter { it !in auto }
                auto to confirm
            }
        }
    }

    fun extractAllSafeAutoActions(aiText: String): Pair<List<AiRouterAction>, List<AiRouterAction>> =
        splitActionsByAuthority(aiText, AiAuthorityLevel.SAFE_AUTO)
}
