package com.lanwan.sentinel.engine.ai

import com.lanwan.sentinel.engine.mgmt.RouterAutomationEngine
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
        hasRouterData: Boolean,
        forensics: DeepForensicsReport? = null,
        activeProfileName: String = "",
        meshReport: MeshTopologyReport? = null,
        deepAudit: DeepSystemAuditReport? = null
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
            key = "MESH",
            label = "Mesh",
            active = meshReport != null && meshReport.analyzedAtMs > 0L && meshReport.nodeCount > 0,
            detail = when {
                meshReport == null || meshReport.analyzedAtMs == 0L -> "Chưa đo"
                meshReport.isMeshDetected -> "${meshReport.nodeCount} Node (${meshReport.meshHealthScore}đ)"
                else -> "${meshReport.nodeCount} AP"
            }
        ),
        SensorCoverageItem(
            key = "FORENSICS",
            label = "Forensics",
            active = forensics != null && forensics.capturedAtMs > 0L,
            detail = if (forensics != null && forensics.capturedAtMs > 0L) {
                if (forensics.hiddenFaults.isEmpty()) "Sạch lỗi ẩn" else "${forensics.hiddenFaults.size} lỗi ẩn"
            } else "Chưa đo sâu"
        ),
        SensorCoverageItem(
            key = "DEEP_AUDIT",
            label = "Audit Sâu",
            active = deepAudit != null && deepAudit.auditedAtMs > 0L,
            detail = when {
                deepAudit == null || deepAudit.auditedAtMs == 0L -> "Chưa quét"
                deepAudit.criticalCount > 0 -> "${deepAudit.criticalCount} Nguy hiểm!"
                deepAudit.exploitFindings.isNotEmpty() -> "${deepAudit.exploitFindings.size} phát hiện"
                else -> "Sạch (${deepAudit.targetsAuditedCount} máy)"
            }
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
            detail = when {
                !localNet.isConnected -> "Mất kết nối"
                wan.lastUpdatedMs == 0L -> "Chưa đo"
                wan.dnsIntegrityOk -> "Ổn định"
                else -> "DNS Lỗi!"
            }
        ),
        SensorCoverageItem(
            key = "SOC",
            label = "Syslog/NF",
            active = collectorRunning,
            detail = if (collectorRunning) "UDP Live" else "Đang tắt"
        ),
        SensorCoverageItem(
            key = "PROFILE",
            label = "Hồ sơ",
            active = activeProfileName.isNotBlank(),
            detail = activeProfileName.take(14).ifBlank { "Chưa gán" }
        )
    )

    /**
     * Generates a compact SHA-256 fingerprint of the current security posture.
     * Prevents redundant AI calls when nothing meaningful changed on the network, while immediately
     * detecting hidden forensic posture shifts (bottleneck, DNS hijack, Bufferbloat, Gateway TLS change).
     */
    fun computePostureFingerprint(
        localNet: LocalNetworkSnapshot,
        devices: List<NetworkDevice>,
        alerts: List<SecurityAlert>,
        correlation: CorrelationReport,
        dlpStats: List<DlpDestinationStat>,
        wan: WanTelemetry,
        forensics: DeepForensicsReport? = null,
        meshReport: MeshTopologyReport? = null,
        deepAudit: DeepSystemAuditReport? = null
    ): String {
        val raw = buildString {
            append(localNet.transportType).append('|')
            append(localNet.wifiSsid).append('|')
            append(localNet.wifiBssid.trim().uppercase()).append('|')
            append(localNet.subnetCidr).append('|')
            append(localNet.gatewayIp).append('|')
            append(localNet.gatewayMac.trim().uppercase()).append('|')
            append(
                localNet.dnsServers
                    .map { it.trim() }
                    .filter { it.isNotBlank() }
                    .distinct()
                    .sorted()
                    .joinToString(",")
            ).append('|')
            append(wan.publicIp).append('|').append(wan.dnsIntegrityOk).append('|')
            append(correlation.healthScore).append('|')
            append(correlation.evilTwinCount).append('|')
            append(correlation.exposedOutboundCount).append('|')
            append(devices.count { it.isOnline }).append('|')
            append(devices.count { !it.isTrusted }).append('|')
            if (forensics != null) {
                append(forensics.bottleneckOrigin.name).append('|')
                append(forensics.dnsHijackSuspected).append('|')
                append(forensics.doubleNatDetected).append('|')
                append(forensics.bufferbloatGrade).append('|')
                append(forensics.mtuProbeOk).append('|')
                append(forensics.ipv6LeakWarning.isNotBlank()).append('|')
                append(forensics.gatewaySig.tlsCertThumbprint).append('|')
                append(forensics.hiddenFaults.size).append('|')
            }
            if (meshReport != null && meshReport.analyzedAtMs > 0L) {
                append("M:")
                append(meshReport.isMeshDetected).append(':')
                append(meshReport.nodeCount).append(':')
                append(meshReport.rogueMeshCount).append(':')
                append(meshReport.stickyClientDetected).append(':')
                append(meshReport.backhaulOverlapCount).append(':')
                append(meshReport.meshHealthScore).append('|')
            }
            if (deepAudit != null && deepAudit.auditedAtMs > 0L) {
                append("D:")
                append(deepAudit.criticalCount).append(':')
                append(deepAudit.highCount).append(':')
                append(deepAudit.exploitFindings.size).append(':')
                append(deepAudit.upnpIgdReport?.riskyMappingsCount ?: 0).append(':')
                append(deepAudit.upstreamModems.size).append('|')
            }
            alerts
                .asSequence()
                .filterNot { it.title.startsWith("AI Guardian", ignoreCase = true) }
                .map { "${it.category.name}:${it.severity.name}:${it.sourceIp.trim()}:${it.targetIp.trim()}" }
                .distinct()
                .sorted()
                .take(12)
                .forEach { append(it).append(';') }
            dlpStats
                .asSequence()
                .filter { it.flaggedExfil }
                .map { it.ip.trim() }
                .filter { it.isNotBlank() }
                .distinct()
                .sorted()
                .take(10)
                .forEach { append(it).append(';') }
        }
        val md = MessageDigest.getInstance("SHA-256").digest(raw.toByteArray(Charsets.UTF_8))
        return md.take(12).joinToString("") { "%02x".format(it) }
    }

    /**
     * Smart Trigger Gate: decides whether Autonomous AI Observer should run right now.
     * Triggers when:
     *  - Enabled + AI configured + network connected
     *  - Failure backoff & cooldown elapsed (or CRITICAL incident bypasses cooldown after 90s)
     *  - Security posture fingerprint actually changed OR never ran before.
     */
    fun shouldTriggerAutoAnalysis(
        observerCfg: AiAutoObserverConfig,
        aiCfg: AiProviderConfig,
        currentFingerprint: String,
        correlation: CorrelationReport,
        nowMs: Long = System.currentTimeMillis(),
        isConnected: Boolean = true,
        aiHub: AiHubConfig? = null
    ): Boolean {
        val aiReady = (aiHub?.isConfigured == true) || aiCfg.isConfigured
        if (!isConnected || !observerCfg.enabled || !aiReady) return false
        val normalCooldownMs = observerCfg.cooldownMinutes.coerceIn(2, 120) * 60_000L
        val criticalCooldownMs = 90_000L

        if (observerCfg.consecutiveFailures > 0 && observerCfg.lastAttemptEpochMs > 0L) {
            val attemptElapsedMs = nowMs - observerCfg.lastAttemptEpochMs
            if (attemptElapsedMs >= 0L) {
                val backoffMs = minOf(
                    normalCooldownMs * (1L shl observerCfg.consecutiveFailures.coerceAtMost(4)),
                    60 * 60_000L
                )
                if (attemptElapsedMs < backoffMs) return false
            }
        }

        if (observerCfg.lastRunEpochMs == 0L) return true
        val changed = currentFingerprint != observerCfg.lastObservedFingerprint
        if (!changed) return false

        val elapsedMs = nowMs - observerCfg.lastRunEpochMs
        if (elapsedMs < 0L) return true

        val hasCritical = correlation.findings.any { it.severity == AlertSeverity.CRITICAL } ||
            correlation.evilTwinCount > 0 || correlation.exposedOutboundCount > 0
        if (hasCritical && elapsedMs >= criticalCooldownMs) return true
        return elapsedMs >= normalCooldownMs
    }

    fun buildAutonomousObserverPrompt(triggerReason: String): String = """
        BẠN ĐANG CHẠY Ở CHẾ ĐỘ "AI GUARDIAN QUAN SÁT TOÀN MẠNG TỰ ĐỘNG" (Lý do kích hoạt: $triggerReason).
        Hãy phân tích toàn bộ Snapshot LAN/WAN/Wi-Fi/DPI/Router/Tương quan và trả lời CỰC KỲ SÚC TÍCH theo ĐÚNG cấu trúc 4 dòng đầu tiên sau:
        [SEVERITY:INFO|WARNING|HIGH|CRITICAL]
        [HEADLINE:<1 câu ngắn tối đa 85 ký tự tóm tắt trạng thái/mối nguy lớn nhất>]
        [ACTION:<1 hành động cụ thể ưu tiên số 1 cho kỹ sư IT>]
        Nếu có IP/Domain/Port cần chặn ngay trên DPI, kèm thẻ [RULE:BLOCK_IP|...|...], [RULE:BLOCK_DOMAIN|...|...] hoặc [RULE:BLOCK_PORT|...|...].
        Nếu có thể vá trực tiếp trên Router (MikroTik/SSH), kèm thẻ [ROUTER_CMD:TARGET|ACTION|PAYLOAD|MÔ_TẢ|ROLLBACK].

        Sau các thẻ trên, viết tối đa 5 gạch đầu dòng kỹ thuật sâu nêu rõ: (1) Thiết bị chính xác (Tên/Model/IP) & bằng chứng lỗi, (2) Nguyên nhân gốc, (3) Điểm mù dữ liệu còn thiếu, (4) Hướng dẫn fix từng bước chính xác nhất + lệnh Rollback.
    """.trimIndent()

    fun parseExecutiveVerdict(
        aiText: String,
        modelUsed: String,
        fallbackSeverity: AlertSeverity = AlertSeverity.INFO
    ): AiExecutiveVerdict {
        val tags = AiUserReportParser.scanControlTags(
            aiText,
            allowedTags = setOf("SEVERITY", "HEADLINE", "ACTION")
        )
        val severity = when (tags.firstOrNull { it.tag == "SEVERITY" }?.payload?.trim()?.uppercase()) {
            "CRITICAL" -> AlertSeverity.CRITICAL
            "HIGH" -> AlertSeverity.HIGH
            "WARNING", "WARN", "MEDIUM", "MED" -> AlertSeverity.WARNING
            "INFO", "LOW" -> AlertSeverity.INFO
            else -> fallbackSeverity
        }
        val cleanSummary = AiUserReportParser.stripAllControlTags(aiText)
        val headline = tags
            .firstOrNull { it.tag == "HEADLINE" && it.payload.isNotBlank() }
            ?.payload?.trim()
            ?: cleanSummary.lines().firstOrNull { it.isNotBlank() && !it.startsWith("[") }?.trimStart('#', ' ', '*', '-')?.take(90)
            ?: "Hoàn tất quan sát toàn mạng"
        val action = tags
            .firstOrNull { it.tag == "ACTION" && it.payload.isNotBlank() }
            ?.payload?.trim()
            ?: "Kiểm tra chi tiết phân tích trong tab AI SOC."

        val rules = AiNetworkAnalyzer.extractSuggestedRules(aiText)
        val routerActions = RouterAutomationEngine.extractRouterActions(aiText)
            .filter { it.riskLevel != CommandRiskLevel.BLOCKED }
        val appCommands = AiCommandOsEngine.extractAppCommands(aiText)
            .filter { it.riskLevel != CommandRiskLevel.BLOCKED }

        return AiExecutiveVerdict(
            generatedAtMs = System.currentTimeMillis(),
            severity = severity,
            headline = headline,
            summary = cleanSummary,
            immediateAction = action,
            modelUsed = modelUsed,
            suggestedRules = rules,
            suggestedRouterActions = routerActions,
            suggestedAppCommands = appCommands
        )
    }
}
