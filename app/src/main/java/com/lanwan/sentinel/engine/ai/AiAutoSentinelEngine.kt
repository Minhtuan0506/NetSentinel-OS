package com.lanwan.sentinel.engine.ai

import com.lanwan.sentinel.model.*
import java.security.MessageDigest

/**
 * Autonomous AI Whole-Network Observer & Smart Alerting Engine.
 * - Computes live 6-layer Sensor Coverage Matrix (LAN, Wi-Fi RF, DPI, Router/DHCP, WAN/DNS, Syslog/NetFlow)
 * - Computes deterministic Security State Fingerprint so AI Auto-Observer ONLY calls the LLM when real threats/changes occur (zero token waste!)
 * - Parses structured Executive Verdicts ([SEVERITY:...], [HEADLINE:...], [ACTION:...], [RULE:...]) for Dashboard Hero & Android Push Notifications.
 */
object AiAutoSentinelEngine {

    fun computeSensorCoverage(
        localNet: LocalNetworkSnapshot,
        devices: List<NetworkDevice>,
        wifiScan: WifiScanSnapshot,
        vpnRunning: Boolean,
        collectorRunning: Boolean,
        wan: WanTelemetry,
        hasRouterData: Boolean
    ): List<SensorCoverageItem> = listOf(
        SensorCoverageItem(
            key = "LAN",
            label = "LAN",
            active = devices.isNotEmpty(),
            detail = if (devices.isNotEmpty()) "${devices.count { it.isOnline }}/${devices.size} máy" else "Chưa quét"
        ),
        SensorCoverageItem(
            key = "WIFI",
            label = "Wi-Fi RF",
            active = wifiScan.accessPoints.isNotEmpty(),
            detail = if (wifiScan.accessPoints.isNotEmpty()) "${wifiScan.accessPoints.size} AP" else "Chưa quét"
        ),
        SensorCoverageItem(
            key = "DPI",
            label = "DPI VPN",
            active = vpnRunning,
            detail = if (vpnRunning) "Đang lọc" else "Đang tắt"
        ),
        SensorCoverageItem(
            key = "ROUTER",
            label = "Router",
            active = hasRouterData,
            detail = if (hasRouterData) "Đã đồng bộ" else "Chưa đọc"
        ),
        SensorCoverageItem(
            key = "WAN",
            label = "WAN/DNS",
            active = wan.lastUpdatedMs > 0L && localNet.isConnected,
            detail = if (wan.dnsIntegrityOk) "Ổn định" else "DNS Lỗi!"
        ),
        SensorCoverageItem(
            key = "SOC",
            label = "Syslog/NF",
            active = collectorRunning,
            detail = if (collectorRunning) "UDP Live" else "Đang tắt"
        )
    )

    /**
     * Generates a compact SHA-256 fingerprint of the current security posture.
     * Prevents redundant AI calls when nothing meaningful changed on the network.
     */
    fun computePostureFingerprint(
        localNet: LocalNetworkSnapshot,
        devices: List<NetworkDevice>,
        alerts: List<SecurityAlert>,
        correlation: CorrelationReport,
        dlpStats: List<DlpDestinationStat>,
        wan: WanTelemetry
    ): String {
        val raw = buildString {
            append(localNet.subnetCidr).append('|')
            append(localNet.gatewayIp).append('|')
            append(localNet.gatewayMac).append('|')
            append(wan.publicIp).append('|').append(wan.dnsIntegrityOk).append('|')
            append(correlation.healthScore).append('|')
            append(correlation.evilTwinCount).append('|')
            append(correlation.exposedOutboundCount).append('|')
            append(devices.count { it.isOnline }).append('|')
            append(devices.count { !it.isTrusted }).append('|')
            alerts.take(8).forEach { append(it.category.name).append(':').append(it.sourceIp).append(';') }
            dlpStats.filter { it.flaggedExfil }.take(5).forEach { append(it.ip).append(';') }
        }
        val md = MessageDigest.getInstance("SHA-256").digest(raw.toByteArray(Charsets.UTF_8))
        return md.take(12).joinToString("") { "%02x".format(it) }
    }

    /**
     * Smart Trigger Gate: decides whether Autonomous AI Observer should run right now.
     * Triggers when:
     *  - Enabled + AI configured
     *  - Cooldown elapsed (or CRITICAL incident bypasses cooldown after 90s!)
     *  - Security posture fingerprint actually changed OR never ran before.
     */
    fun shouldTriggerAutoAnalysis(
        observerCfg: AiAutoObserverConfig,
        aiCfg: AiProviderConfig,
        currentFingerprint: String,
        correlation: CorrelationReport,
        nowMs: Long = System.currentTimeMillis()
    ): Boolean {
        if (!observerCfg.enabled || !aiCfg.isConfigured) return false
        val hasCritical = correlation.findings.any { it.severity == AlertSeverity.CRITICAL } ||
            correlation.evilTwinCount > 0 || correlation.exposedOutboundCount > 0
        val elapsedMs = nowMs - observerCfg.lastRunEpochMs
        val normalCooldownMs = observerCfg.cooldownMinutes.coerceIn(2, 120) * 60_000L
        val criticalCooldownMs = 90_000L

        if (observerCfg.lastRunEpochMs == 0L) return true
        val changed = currentFingerprint != observerCfg.lastObservedFingerprint
        if (hasCritical && changed && elapsedMs >= criticalCooldownMs) return true
        return changed && elapsedMs >= normalCooldownMs
    }

    fun buildAutonomousObserverPrompt(triggerReason: String): String = """
        BẠN ĐANG CHẠY Ở CHẾ ĐỘ "AI GUARDIAN QUAN SÁT TOÀN MẠNG TỰ ĐỘNG" (Lý do kích hoạt: $triggerReason).
        Hãy phân tích toàn bộ Snapshot LAN/WAN/Wi-Fi/DPI/Router/Tương quan và trả lời CỰC KỲ SÚC TÍCH theo ĐÚNG cấu trúc 4 dòng đầu tiên sau:
        [SEVERITY:INFO|WARNING|HIGH|CRITICAL]
        [HEADLINE:<1 câu ngắn tối đa 85 ký tự tóm tắt trạng thái/mối nguy lớn nhất>]
        [ACTION:<1 hành động cụ thể ưu tiên số 1 cho kỹ sư IT>]
        Nếu có IP/Domain/Port cần chặn ngay, kèm thẻ [RULE:BLOCK_IP|...|...], [RULE:BLOCK_DOMAIN|...|...] hoặc [RULE:BLOCK_PORT|...|...].

        Sau 3 thẻ trên, viết tối đa 4 gạch đầu dòng kỹ thuật ngắn gọn nêu rõ: (1) Thiết bị/Cổng/AP/Lưu lượng bất thường, (2) Điểm mù dữ liệu còn thiếu, (3) Bước xử lý an toàn.
    """.trimIndent()

    fun parseExecutiveVerdict(
        aiText: String,
        modelUsed: String,
        fallbackSeverity: AlertSeverity = AlertSeverity.INFO
    ): AiExecutiveVerdict {
        val sevMatch = Regex("""\[SEVERITY:(INFO|WARNING|HIGH|CRITICAL)\]""", RegexOption.IGNORE_CASE).find(aiText)
        val severity = when (sevMatch?.groupValues?.get(1)?.uppercase()) {
            "CRITICAL" -> AlertSeverity.CRITICAL
            "HIGH" -> AlertSeverity.HIGH
            "WARNING" -> AlertSeverity.WARNING
            "INFO" -> AlertSeverity.INFO
            else -> fallbackSeverity
        }
        val headline = Regex("""\[HEADLINE:([^\]]+)\]""", RegexOption.IGNORE_CASE)
            .find(aiText)?.groupValues?.get(1)?.trim()
            ?: aiText.lines().firstOrNull { it.isNotBlank() && !it.startsWith("[") }?.trimStart('#', ' ', '*', '-')?.take(90)
            ?: "Hoàn tất quan sát toàn mạng"
        val action = Regex("""\[ACTION:([^\]]+)\]""", RegexOption.IGNORE_CASE)
            .find(aiText)?.groupValues?.get(1)?.trim()
            ?: "Kiểm tra chi tiết phân tích trong tab AI SOC."

        val cleanSummary = aiText
            .replace(Regex("""\[(?:SEVERITY|HEADLINE|ACTION|RULE):[^\]]+\]""", RegexOption.IGNORE_CASE), "")
            .trim()
        val rules = AiNetworkAnalyzer.extractSuggestedRules(aiText)

        return AiExecutiveVerdict(
            generatedAtMs = System.currentTimeMillis(),
            severity = severity,
            headline = headline,
            summary = cleanSummary,
            immediateAction = action,
            modelUsed = modelUsed,
            suggestedRules = rules
        )
    }
}
