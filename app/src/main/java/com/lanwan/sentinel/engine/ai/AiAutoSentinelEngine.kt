package com.lanwan.sentinel.engine.ai

import com.lanwan.sentinel.engine.mgmt.RouterAutomationEngine
import com.lanwan.sentinel.engine.mgmt.WebViewAiBridge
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
        aiHub: AiHubConfig? = null,
        allowOfflineBrain: Boolean = true
    ): Boolean {
        val aiReady = (aiHub?.isConfigured == true) || aiCfg.isConfigured
        if (!isConnected || !observerCfg.enabled) return false
        if (!allowOfflineBrain && !aiReady) return false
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
        Hãy phân tích toàn bộ Snapshot LAN/WAN/Wi-Fi/DPI/Router/Tương quan và trả lời CỰC KỲ SÚC TÍCH theo ĐÚNG cấu trúc sau:
        [SEVERITY:INFO|WARNING|HIGH|CRITICAL]
        [HEADLINE:<1 câu ngắn tối đa 85 ký tự tóm tắt trạng thái/mối nguy lớn nhất>]
        [ACTION:<1 hành động cụ thể ưu tiên số 1 cho kỹ sư IT>]
        Nếu có IP/Domain/Port NGOÀI Internet cần chặn ngay trên DPI, kèm thẻ [RULE:BLOCK_IP|...|...], [RULE:BLOCK_DOMAIN|...|...] hoặc [RULE:BLOCK_PORT|...|...].
        Nếu có thể vá trực tiếp trên Router (MikroTik/SSH), kèm thẻ [ROUTER_CMD:TARGET|ACTION|PAYLOAD|MÔ_TẢ|ROLLBACK].
        Nếu có thao tác ứng dụng, kèm thẻ [APP_CMD:TARGET|ACTION|PAYLOAD|MÔ_TẢ|ROLLBACK].
        Nếu cần đề xuất 1 chạm cho người dùng (bật VPN, mở trang Modem, cách ly thiết bị LAN lạ), kèm thẻ:
        [PROPOSAL:KIND|SEVERITY|TITLE|REASON|ACTION_LABEL|PAYLOAD]
        (trong đó KIND thuộc: ENABLE_VPN_SHIELD|OPEN_MODEM_BROWSER|QUARANTINE_STRANGER|SUGGESTED_FIREWALL_RULE|HIGH_RISK_ROUTER_ACTION|HIGH_RISK_APP_COMMAND).

        Sau các thẻ trên, viết tối đa 5 gạch đầu dòng kỹ thuật sâu nêu rõ: (1) Thiết bị chính xác (Tên/Model/IP) & bằng chứng lỗi, (2) Nguyên nhân gốc, (3) Điểm mù dữ liệu còn thiếu, (4) Hướng dẫn fix từng bước chính xác nhất + lệnh Rollback.
    """.trimIndent()

    /**
     * Parses optional `[PROPOSAL:KIND|SEVERITY|TITLE|REASON|ACTION_LABEL|PAYLOAD]` tags emitted by the AI observer.
     * Validates URL/rule payloads fail-closed and ensures `HIGH_RISK_*` items stay flagged as high impact.
     */
    fun extractProposals(
        aiText: String,
        profileId: String = "",
        nowMs: Long = System.currentTimeMillis()
    ): List<AiRepairProposal> {
        val tags = AiUserReportParser.scanControlTags(aiText, allowedTags = setOf("PROPOSAL"))
        if (tags.isEmpty()) return emptyList()

        val out = mutableListOf<AiRepairProposal>()
        for (tag in tags) {
            if (tag.payload.any { it == '\r' || it == '\n' }) continue
            val parts = AiUserReportParser.splitTopLevelPipe(tag.payload)
            if (parts.size < 4) continue

            val kind = runCatching {
                AiProposalKind.valueOf(parts[0].trim().uppercase())
            }.getOrNull() ?: continue

            val severity = when (parts[1].trim().uppercase()) {
                "CRITICAL" -> AlertSeverity.CRITICAL
                "HIGH" -> AlertSeverity.HIGH
                "WARNING", "WARN", "MEDIUM", "MED" -> AlertSeverity.WARNING
                "INFO", "LOW" -> AlertSeverity.INFO
                else -> AlertSeverity.WARNING
            }
            val title = parts[2].trim().take(120)
            val reason = parts[3].trim().take(280)
            if (title.isBlank() || reason.isBlank()) continue

            val rawActionLabel = parts.getOrNull(4)?.trim().orEmpty()
            val rawPayload = if (parts.size >= 6) {
                parts.subList(5, parts.size).joinToString("|").trim()
            } else ""

            val defaultActionLabel = when (kind) {
                AiProposalKind.OPEN_MODEM_BROWSER -> "Mở Modem"
                AiProposalKind.ENABLE_VPN_SHIELD -> "Bật Lá chắn"
                AiProposalKind.QUARANTINE_STRANGER -> "Chặn ngay"
                AiProposalKind.SUGGESTED_FIREWALL_RULE -> "Áp dụng"
                AiProposalKind.HIGH_RISK_ROUTER_ACTION,
                AiProposalKind.HIGH_RISK_APP_COMMAND -> "Xác nhận chạy"
            }
            val actionLabel = rawActionLabel.ifBlank { defaultActionLabel }.take(40)

            var targetMode: VpnInspectionMode? = null
            var targetUrl = ""
            var targetDeviceIp = ""
            var suggestedRule: AiSuggestedRule? = null
            var secondaryLabel = ""
            var isHighImpact = false
            var requiresBiometric = false
            var dedupKey = ""

            when (kind) {
                AiProposalKind.OPEN_MODEM_BROWSER -> {
                    val lower = rawPayload.lowercase()
                    val validScheme = lower.startsWith("https://") || lower.startsWith("http://")
                    val parsedUri = runCatching { java.net.URI(rawPayload) }.getOrNull()
                    val host = parsedUri?.host?.trim()?.trim('[', ']')?.lowercase().orEmpty()
                    val isLoopback = host == "localhost" ||
                        host.endsWith(".localhost") ||
                        host.startsWith("127.") ||
                        host.startsWith("0.") ||
                        host == "::1" ||
                        host == "::"
                    val isLanUrl = host.isNotEmpty() && !isLoopback && (
                        WebViewAiBridge.isAllowlistedBrowserUrl(rawPayload, "") ||
                            host.endsWith(".local") ||
                            host.endsWith(".lan") ||
                            host.endsWith(".home.arpa") ||
                            host.endsWith(".internal")
                        )
                    if (!validScheme ||
                        rawPayload.any { it.isWhitespace() || it.isISOControl() } ||
                        parsedUri == null ||
                        parsedUri.host.isNullOrBlank() ||
                        parsedUri.rawUserInfo != null ||
                        !isLanUrl
                    ) {
                        continue
                    }
                    targetUrl = rawPayload
                    dedupKey = "OPEN_MODEM_BROWSER:$lower"
                }
                AiProposalKind.ENABLE_VPN_SHIELD -> {
                    targetMode = when (rawPayload.trim().uppercase()) {
                        "DNS_GUARD" -> VpnInspectionMode.DNS_GUARD
                        else -> VpnInspectionMode.FULL_DPI
                    }
                    dedupKey = "VPN_SHIELD:ENABLE"
                }
                AiProposalKind.QUARANTINE_STRANGER -> {
                    val cleanIp = rawPayload.trim()
                    if (cleanIp.isBlank()) continue
                    targetDeviceIp = cleanIp
                    secondaryLabel = "Là máy nhà mình"
                    dedupKey = "STRANGER:$cleanIp"
                }
                AiProposalKind.SUGGESTED_FIREWALL_RULE -> {
                    val colonSep = when {
                        rawPayload.contains("::") -> "::"
                        rawPayload.contains(':') -> ":"
                        else -> null
                    }
                    val prefixToken = colonSep?.let { rawPayload.substringBefore(it).trim().uppercase() }.orEmpty()
                    val explicitTypeToken = colonSep != null &&
                        (prefixToken.startsWith("BLOCK_") || prefixToken.startsWith("ALLOW_") ||
                            (prefixToken.length >= 6 && prefixToken.all { it.isLetter() || it == '_' }))
                    val valToken = if (explicitTypeToken) {
                        rawPayload.substringAfter(colonSep.orEmpty()).trim()
                    } else {
                        rawPayload.trim()
                    }
                    val ruleType = if (explicitTypeToken) {
                        when (prefixToken) {
                            "BLOCK_DOMAIN" -> RuleType.BLOCK_DOMAIN
                            "BLOCK_PORT" -> RuleType.BLOCK_PORT
                            "BLOCK_IP" -> RuleType.BLOCK_IP
                            else -> continue
                        }
                    } else {
                        if (valToken.contains('.') && valToken.any { it.isLetter() }) {
                            RuleType.BLOCK_DOMAIN
                        } else {
                            RuleType.BLOCK_IP
                        }
                    }
                    if (!com.lanwan.sentinel.data.SentinelRepository.isValidFirewallRuleValue(ruleType, valToken)) continue
                    suggestedRule = AiSuggestedRule(ruleType, valToken, reason)
                    dedupKey = "SUGGEST_RULE:${ruleType.name}:${valToken.lowercase()}"
                }
                AiProposalKind.HIGH_RISK_ROUTER_ACTION,
                AiProposalKind.HIGH_RISK_APP_COMMAND -> {
                    isHighImpact = true
                    requiresBiometric = true
                    dedupKey = "AI_HIGH_RISK:${kind.name}:${title.lowercase().take(48)}"
                }
            }

            out += AiRepairProposal(
                id = "",
                dedupKey = dedupKey,
                profileId = profileId,
                kind = kind,
                severity = severity,
                titleVi = title,
                reasonVi = reason,
                actionLabelVi = actionLabel,
                secondaryLabelVi = secondaryLabel,
                requiresBiometric = requiresBiometric,
                isHighImpact = isHighImpact,
                targetMode = targetMode,
                targetUrl = targetUrl,
                targetDeviceIp = targetDeviceIp,
                suggestedRule = suggestedRule,
                createdAtMs = nowMs
            )
        }
        return out.distinctBy { it.dedupKey }.take(8)
    }

    private fun stripProposalTags(text: String): String {
        val tags = AiUserReportParser.scanControlTags(text, allowedTags = setOf("PROPOSAL"))
        if (tags.isEmpty()) return text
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
        return sb.toString()
    }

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
        val cleanSummary = AiUserReportParser.stripAllControlTags(stripProposalTags(aiText))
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
