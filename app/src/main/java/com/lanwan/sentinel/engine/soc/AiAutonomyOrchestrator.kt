package com.lanwan.sentinel.engine.soc

import com.lanwan.sentinel.data.SecurityConfigValidator
import com.lanwan.sentinel.data.SentinelRepository
import com.lanwan.sentinel.data.TofuPinStore
import com.lanwan.sentinel.engine.ai.AiAutoSentinelEngine
import com.lanwan.sentinel.engine.ai.AiCommandOsEngine
import com.lanwan.sentinel.engine.ai.AiNetworkAnalyzer
import com.lanwan.sentinel.engine.ai.AiUserReportParser
import com.lanwan.sentinel.engine.ai.OfflineRemediationEngine
import com.lanwan.sentinel.engine.dpi.PacketCodec
import com.lanwan.sentinel.engine.dpi.ShieldPackManager
import com.lanwan.sentinel.engine.mgmt.LanTlsPinning
import com.lanwan.sentinel.engine.mgmt.MikroTikRestClient
import com.lanwan.sentinel.engine.mgmt.RouterAutomationEngine
import com.lanwan.sentinel.model.*
import java.net.URI
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.CancellationException

/**
 * Pure-Kotlin 5-Stage Autonomous AI Network OS Orchestrator (`Sense -> Decide -> Act -> Verify -> Propose`).
 *
 * Enforces:
 * - Single shared per-profile mutual exclusion (`tryAcquireProfileCycle` / `releaseProfileCycle`)
 * - Strict LAN-vs-WAN safety filter (`isLocalLanOrDeviceTarget`): intercepts local LAN strangers and
 *   `MIKROTIK_ISOLATE_WAN` into 1-tap `QUARANTINE_STRANGER` / `HIGH_RISK_ROUTER_ACTION` proposals
 * - Fail-closed `AutonomyActAllowlist` & session/epoch-bound `HIGH_IMPACT` proposals (`requiresBiometric = true`)
 * - Transparent Cloud Hub -> Offline Brain fallback so protection never stalls without internet/API key
 * - Subsumed reversible `AutomationPlaybookEngine` evaluation
 * - Verified reversible MikroTik REST DNS hardening (with automatic DNS health verification + rollback)
 *   and tagged `addFirewallDropPortTagged` execution
 * - Never calls `SentinelRepository.updateFinalUserReport(...)` (reserved strictly for user Q&A)
 */
object AiAutonomyOrchestrator {

    enum class TriggerSource {
        FOREGROUND_STARTUP,
        NETWORK_SWITCH,
        WATCHDOG_TICK,
        MANUAL_AUTOPILOT
    }

    data class CycleContext(
        val trigger: TriggerSource,
        val profileId: String,
        val profileEpoch: Long,
        val sessionId: String,
        val allowCloudLlm: Boolean = true,
        val allowAct: Boolean = true,
        val inDoze: Boolean = false,
        val forceRun: Boolean = false,
        val nowMs: Long = System.currentTimeMillis(),
        val playbookEvents: List<AutomationPlaybookEngine.PlaybookEvent> = emptyList()
    )

    data class CycleOutcome(
        val executed: Boolean,
        val skippedReason: String = "",
        val engineMode: String = "OFFLINE_BRAIN", // "CLOUD_HUB" | "OFFLINE_BRAIN" | "PAUSED"
        val fingerprint: String = "",
        val headlineVi: String = "",
        val summaryVi: String = "",
        val autoActions: List<AiAutoActionRecord> = emptyList(),
        val proposals: List<AiRepairProposal> = emptyList(),
        val verdict: AiExecutiveVerdict? = null,
        val notifiedCritical: Boolean = false
    )

    data class Dependencies(
        val callCloudObserver: suspend (AiHubConfig, String, String, AiAdvancedSettings) -> AiNetworkAnalyzer.AiCallResult = { hub, snap, prompt, adv ->
            AiNetworkAnalyzer.analyzeSnapshot(
                hubConfig = hub,
                mode = AiAnalysisMode.SOC_DIAGNOSIS,
                snapshotText = snap,
                history = emptyList(),
                customQuestion = prompt,
                advanced = adv
            )
        },
        val rebuildShieldIndex: suspend (List<FirewallRule>, Set<ShieldPackId>) -> Unit = { _, _ -> },
        val onStartTimedPcap60s: suspend (Long) -> Boolean = { false },
        val onRunTargetedDeepAudit: suspend (Long) -> Unit = {},
        val onExecuteSafeAppCommand: suspend (AiAppCommand, Long) -> Pair<Boolean, String> = { _, _ -> false to "Chưa hỗ trợ chạy nền" },
        val onCaptureAutoBackup: suspend (RouterProfile, String, Long) -> Unit = { _, _, _ -> },
        val verifyDnsHealthy: suspend () -> Boolean = { true },
        val pinStore: TofuPinStore = LanTlsPinning.defaultPinStore
    )

    private val activeProfileCycles = ConcurrentHashMap.newKeySet<String>()

    private val AUTONOMY_ALLOWED_APP_TARGETS = setOf(
        AiAppCommandTarget.AI_MODEL_AUTO_FALLBACK,
        AiAppCommandTarget.AI_MODEL_SELECT,
        AiAppCommandTarget.APP_SLA_TARGET,
        AiAppCommandTarget.PLAYBOOK_MANAGE,
        AiAppCommandTarget.APP_DLP_THRESHOLD,
        AiAppCommandTarget.APP_VPS_SYNC,
        AiAppCommandTarget.APP_AUTO_PROFILE_SWITCH,
        AiAppCommandTarget.APP_FIREWALL_RULE
    )

    private val HIGH_IMPACT_APP_TARGETS = setOf(
        AiAppCommandTarget.ROUTER_REBOOT,
        AiAppCommandTarget.ROUTER_FACTORY_RESET,
        AiAppCommandTarget.ROUTER_WIFI_PASSWORD_CHANGE,
        AiAppCommandTarget.PROFILE_DELETE,
        AiAppCommandTarget.PROFILE_RESET_DATA,
        AiAppCommandTarget.WIPE_CREDENTIALS,
        AiAppCommandTarget.DISABLE_SECURITY_SHIELD
    )

    private val PROTECTED_PHONE_LOCAL_PORTS = setOf(53, 67, 68, 80, 123, 443, 8080, 8443)

    private fun cycleKey(profileId: String): String = profileId.trim().ifBlank { "_default" }

    fun tryAcquireProfileCycle(profileId: String): Boolean =
        activeProfileCycles.add(cycleKey(profileId))

    fun releaseProfileCycle(profileId: String) {
        activeProfileCycles.remove(cycleKey(profileId))
    }

    /**
     * Classifies whether [target] refers to a private/local LAN address, local gateway/host IP,
     * local subnet IP, link-local/ULA address, `.local`/`.lan` name, or known LAN device.
     */
    fun isLocalLanOrDeviceTarget(
        target: String,
        devices: List<NetworkDevice>,
        localNet: LocalNetworkSnapshot
    ): Boolean {
        val clean = target.trim()
        if (clean.isEmpty()) return false

        val withoutPort = extractHostOrIpToken(clean)
        if (withoutPort.isBlank()) return false

        if (PacketCodec.isPrivateOrLanIp(withoutPort) || isCgnatIpv4(withoutPort)) {
            return true
        }
        if (isIpInSubnet(withoutPort, localNet.subnetCidr)) {
            return true
        }

        val gwIp = localNet.gatewayIp.trim()
        val selfIp = localNet.localIp.trim()
        if ((gwIp.isNotEmpty() && withoutPort.equals(gwIp, ignoreCase = true)) ||
            (selfIp.isNotEmpty() && withoutPort.equals(selfIp, ignoreCase = true))
        ) {
            return true
        }

        val lower = withoutPort.lowercase()
        if (lower == "localhost" ||
            lower.endsWith(".local") ||
            lower.endsWith(".lan") ||
            lower.endsWith(".home.arpa") ||
            lower.endsWith(".internal")
        ) {
            return true
        }

        return devices.any { dev ->
            dev.ip.trim().equals(withoutPort, ignoreCase = true) ||
                (dev.mac.isNotBlank() && dev.mac.trim().equals(clean, ignoreCase = true)) ||
                (dev.hostname.isNotBlank() && dev.hostname.trim().equals(withoutPort, ignoreCase = true)) ||
                (dev.customLabel.isNotBlank() && dev.customLabel.trim().equals(clean, ignoreCase = true)) ||
                (dev.displayName.isNotBlank() && dev.displayName.trim().equals(clean, ignoreCase = true))
        }
    }

    /**
     * Strict fail-closed allowlist for autonomous background `AiAppCommand` execution.
     */
    fun isAllowedInAutonomyAct(cmd: AiAppCommand): Boolean {
        if (cmd.requiresExplicitConfirm ||
            cmd.riskLevel == CommandRiskLevel.HIGH_IMPACT ||
            cmd.riskLevel == CommandRiskLevel.BLOCKED
        ) {
            return false
        }
        if (cmd.target !in AUTONOMY_ALLOWED_APP_TARGETS) {
            return false
        }
        val cls = AiCommandOsEngine.classifyAppCommand(cmd.target, cmd.action, cmd.payload)
        if (cls.riskLevel == CommandRiskLevel.BLOCKED ||
            cls.riskLevel == CommandRiskLevel.HIGH_IMPACT ||
            cls.requiresExplicitConfirm
        ) {
            return false
        }
        if (cmd.target == AiAppCommandTarget.APP_FIREWALL_RULE) {
            val (ruleType, targetVal) = parseAppFirewallRuleSpec(cmd.payload) ?: return false
            if (!SentinelRepository.isValidFirewallRuleValue(ruleType, targetVal)) return false
            if (ruleType == RuleType.BLOCK_PORT && containsProtectedPhonePort(targetVal, null, cmd.description)) {
                return false
            }
            if (ruleType == RuleType.BLOCK_DOMAIN && ShieldPackManager.isProtectedCoreDomain(targetVal)) {
                return false
            }
            if (ruleType == RuleType.BLOCK_IP && isIntrinsicLocalAddress(targetVal)) {
                return false
            }
        }
        return true
    }

    /**
     * Strict allowlist for autonomous Router execution:
     * ONLY reversible MikroTik REST HTTPS actions (`MIKROTIK_DNS_HARDEN` with well-known safe DNS,
     * and single-port `MIKROTIK_FIREWALL_DROP_PORT` not locking out management port).
     */
    fun isReversibleAutonomousRouterAction(
        action: AiRouterAction,
        router: RouterProfile?
    ): Boolean {
        if (router == null) return false
        if (router.connectorType != RouterConnectorType.MIKROTIK_REST_HTTPS) return false
        if (!SecurityConfigValidator.validateHttpsUrl(router.urlOrHost, "URL Router").ok) return false
        if (action.riskLevel == CommandRiskLevel.BLOCKED ||
            action.riskLevel == CommandRiskLevel.HIGH_IMPACT
        ) {
            return false
        }
        val (liveRisk, _) = RouterAutomationEngine.classifySafety(action.target, action.action, action.payload)
        if (liveRisk == CommandRiskLevel.BLOCKED || liveRisk == CommandRiskLevel.HIGH_IMPACT) {
            return false
        }
        return when (action.target) {
            RouterCommandTarget.MIKROTIK_DNS_HARDEN ->
                AiUserReportParser.isSafeWellKnownDnsPayload(action.payload)
            RouterCommandTarget.MIKROTIK_FIREWALL_DROP_PORT -> {
                val spec = RouterAutomationEngine.parseSingleDropPortSpec(action.payload) ?: return false
                val mgmtPort = extractEffectiveRouterPort(router)
                !(spec.third == "input" && spec.first == "tcp" && spec.second == mgmtPort)
            }
            else -> false
        }
    }

    suspend fun executeCycle(
        repo: SentinelRepository,
        ctx: CycleContext,
        deps: Dependencies = Dependencies()
    ): CycleOutcome {
        if (!tryAcquireProfileCycle(ctx.profileId)) {
            return CycleOutcome(executed = false, skippedReason = "IN_FLIGHT")
        }

        val initialObserver = repo.aiAutoObserver.value
        var cycleCompletedCleanly = false
        try {
            if (ctx.inDoze && !ctx.forceRun) {
                return CycleOutcome(executed = false, skippedReason = "DOZE_IDLE")
            }
            if (isEpochOrProfileStale(repo, ctx)) {
                return CycleOutcome(executed = false, skippedReason = "EPOCH_DRIFT")
            }

            if (!initialObserver.enabled && ctx.trigger == TriggerSource.WATCHDOG_TICK && !ctx.forceRun) {
                repo.updateAutonomyRuntimeStatus(
                    repo.autonomyRuntimeStatus.value.copy(
                        active = false,
                        runningCycle = false,
                        stageLabelVi = "Tự động đang tắt",
                        engineMode = "PAUSED"
                    )
                )
                return CycleOutcome(
                    executed = false,
                    skippedReason = "PAUSED",
                    engineMode = "PAUSED"
                )
            }

            val localNet = repo.localNetwork.value
            if (!localNet.isConnected && !ctx.forceRun && ctx.playbookEvents.isEmpty()) {
                return CycleOutcome(executed = false, skippedReason = "OFFLINE")
            }

            val wan = repo.wanTelemetry.value
            val devices = repo.devices.value
            val alerts = repo.alerts.value
            val correlation = repo.correlationReport.value
            val dlpStats = repo.dlpStats.value
            val wifiScan = repo.wifiScan.value
            val forensics = repo.lastForensicsReport.value
            val meshReport = repo.lastMeshReport.value
            val deepAudit = repo.lastDeepAuditReport.value

            // Stage 1: Sense & Fingerprint
            updateStageLabel(repo, initialObserver.enabled, "Đang cảm biến toàn mạng...")
            val fingerprint = AiAutoSentinelEngine.computePostureFingerprint(
                localNet = localNet,
                devices = devices,
                alerts = alerts,
                correlation = correlation,
                dlpStats = dlpStats,
                wan = wan,
                forensics = forensics,
                meshReport = meshReport,
                deepAudit = deepAudit
            )

            if (shouldSkipOnCooldownOrFingerprint(repo, ctx, initialObserver, correlation, fingerprint)) {
                return CycleOutcome(
                    executed = false,
                    skippedReason = "UNCHANGED_OR_COOLDOWN",
                    fingerprint = fingerprint
                )
            }

            val canAct = ctx.allowAct &&
                initialObserver.enabled &&
                initialObserver.aiAutoFixSafeEnabled &&
                repo.aiAdvancedSettings.value.authorityLevel != AiAuthorityLevel.ADVISORY_ONLY

            val state = CycleAccumulator(
                repo = repo,
                ctx = ctx,
                deps = deps,
                devices = devices,
                localNet = localNet,
                forensics = forensics,
                deepAudit = deepAudit,
                canAct = canAct
            )

            // Stage 2: Subsumed Playbook Evaluation
            if (ctx.playbookEvents.isNotEmpty()) {
                updateStageLabel(repo, initialObserver.enabled, "Đang kiểm tra Playbook phản ứng...")
                evaluateAndApplyPlaybooks(state)
                if (isEpochOrProfileStale(repo, ctx)) {
                    return CycleOutcome(executed = false, skippedReason = "EPOCH_DRIFT", fingerprint = fingerprint)
                }
            }

            // Stage 3: Decide (Cloud Hub -> Transparent Offline Brain Fallback)
            updateStageLabel(repo, initialObserver.enabled, "Đang phân tích rủi ro...")
            val decision = decideEngineVerdict(
                repo = repo,
                ctx = ctx,
                deps = deps,
                localNet = localNet,
                wan = wan,
                devices = devices,
                alerts = alerts,
                wifiScan = wifiScan,
                correlation = correlation,
                dlpStats = dlpStats,
                forensics = forensics,
                meshReport = meshReport,
                deepAudit = deepAudit
            )
            if (isEpochOrProfileStale(repo, ctx)) {
                return CycleOutcome(executed = false, skippedReason = "EPOCH_DRIFT", fingerprint = fingerprint)
            }

            // Stage 4: Act & Verify (Strict LAN-vs-WAN & Allowlist)
            updateStageLabel(repo, initialObserver.enabled, "Đang xử lý an toàn & kiểm chứng...")
            applyDecisionsSafely(state, decision, alerts, correlation, dlpStats)
            if (isEpochOrProfileStale(repo, ctx)) {
                return CycleOutcome(executed = false, skippedReason = "EPOCH_DRIFT", fingerprint = fingerprint)
            }

            // Stage 5: Propose, Rebuild Index, Reconcile & Commit State (NEVER updateFinalUserReport)
            updateStageLabel(repo, initialObserver.enabled, "Đang đồng bộ đề xuất & trạng thái...")
            proposeRemainingFindings(state, decision.explicitProposals)

            if (state.shieldNeedsRebuild) {
                deps.rebuildShieldIndex(repo.rules.value, repo.activeShieldPacks.value)
            }
            if (isEpochOrProfileStale(repo, ctx)) {
                return CycleOutcome(executed = false, skippedReason = "EPOCH_DRIFT", fingerprint = fingerprint)
            }

            repo.reconcileResolvedProposals(expectedEpoch = ctx.profileEpoch)
            repo.updateAiExecutiveVerdict(decision.verdict, expectedEpoch = ctx.profileEpoch)

            val summaryVi = decision.verdict.headline.ifBlank {
                decision.verdict.summary.take(140).ifBlank { "Hoàn tất chu kỳ giám sát tự động" }
            }
            repo.updateActiveProfileAutonomyMeta(
                cycleMs = ctx.nowMs,
                mode = decision.engineMode,
                summaryVi = summaryVi,
                fingerprint = fingerprint,
                expectedEpoch = ctx.profileEpoch
            )

            val fixed24h = repo.aiAutoActions.value.count {
                !it.undone && (ctx.nowMs - it.timestampMs) in 0L until PROPOSAL_WINDOW_MS
            }
            val pendingProposals = repo.aiProposals.value
            val latestObserver = repo.aiAutoObserver.value
            repo.updateAutonomyRuntimeStatus(
                AiAutonomyRuntimeStatus(
                    active = latestObserver.enabled,
                    runningCycle = false,
                    stageLabelVi = if (latestObserver.enabled) "AI đang tự bảo vệ 24/7" else "Tự động đang tắt",
                    engineMode = decision.engineMode,
                    lastCycleAtMs = ctx.nowMs,
                    lastSummaryVi = summaryVi,
                    autoFixedCount24h = fixed24h,
                    pendingProposalCount = pendingProposals.size
                )
            )
            cycleCompletedCleanly = true

            val notifiedCritical = latestObserver.notifyOnHighRisk &&
                (decision.verdict.severity == AlertSeverity.CRITICAL || decision.verdict.severity == AlertSeverity.HIGH)

            return CycleOutcome(
                executed = true,
                engineMode = decision.engineMode,
                fingerprint = fingerprint,
                headlineVi = decision.verdict.headline,
                summaryVi = summaryVi,
                autoActions = state.recordedActions.toList(),
                proposals = state.upsertedProposals.toList(),
                verdict = decision.verdict,
                notifiedCritical = notifiedCritical
            )
        } finally {
            if (!cycleCompletedCleanly) {
                runCatching {
                    val cur = repo.autonomyRuntimeStatus.value
                    if (cur.runningCycle) {
                        repo.updateAutonomyRuntimeStatus(
                            cur.copy(
                                runningCycle = false,
                                stageLabelVi = if (repo.aiAutoObserver.value.enabled) {
                                    "AI đang tự bảo vệ 24/7"
                                } else {
                                    "Tự động đang tắt"
                                }
                            )
                        )
                    }
                }
            }
            releaseProfileCycle(ctx.profileId)
        }
    }

    private data class DecisionBundle(
        val engineMode: String,
        val verdict: AiExecutiveVerdict,
        val explicitProposals: List<AiRepairProposal>,
        val hasThreatSignals: Boolean
    )

    private class CycleAccumulator(
        val repo: SentinelRepository,
        val ctx: CycleContext,
        val deps: Dependencies,
        val devices: List<NetworkDevice>,
        val localNet: LocalNetworkSnapshot,
        val forensics: DeepForensicsReport?,
        val deepAudit: DeepSystemAuditReport?,
        val canAct: Boolean
    ) {
        var neededVpnMode: VpnInspectionMode? = null
        var shieldNeedsRebuild: Boolean = false
        val recordedActions = mutableListOf<AiAutoActionRecord>()
        val upsertedProposals = mutableListOf<AiRepairProposal>()
        val touchedDedupKeys = LinkedHashSet<String>()

        fun requireVpn(mode: VpnInspectionMode) {
            val vpnRunning = repo.vpnRunning.value
            val currentMode = repo.vpnMode.value
            val alreadyCovered = vpnRunning &&
                (currentMode == VpnInspectionMode.FULL_DPI || currentMode == mode)
            if (!alreadyCovered) {
                neededVpnMode = if (neededVpnMode == VpnInspectionMode.FULL_DPI || mode == VpnInspectionMode.FULL_DPI) {
                    VpnInspectionMode.FULL_DPI
                } else {
                    VpnInspectionMode.DNS_GUARD
                }
            }
        }

        fun recordAutoAction(record: AiAutoActionRecord) {
            repo.recordAiAutoAction(record, expectedEpoch = ctx.profileEpoch)
            val saved = repo.aiAutoActions.value.firstOrNull {
                (record.id.isNotBlank() && (it.id == record.id || it.id.endsWith("::${record.id}"))) ||
                    (it.timestampMs == record.timestampMs && it.undoToken == record.undoToken && it.titleVi == record.titleVi)
            } ?: record
            recordedActions += saved
        }

        fun upsertProposal(rawProposal: AiRepairProposal) {
            val cleanDedup = rawProposal.dedupKey.trim()
            if (cleanDedup.isEmpty()) return
            val stamped = if (rawProposal.isHighImpact) {
                rawProposal.copy(
                    dedupKey = cleanDedup,
                    profileId = ctx.profileId,
                    requiresBiometric = true,
                    sessionId = ctx.sessionId,
                    profileEpoch = ctx.profileEpoch
                )
            } else {
                rawProposal.copy(
                    dedupKey = cleanDedup,
                    profileId = ctx.profileId
                )
            }
            val accepted = repo.upsertAiProposal(stamped, expectedEpoch = ctx.profileEpoch, nowMs = ctx.nowMs)
            touchedDedupKeys += cleanDedup
            if (accepted) {
                val stored = repo.aiProposals.value.firstOrNull { it.dedupKey == cleanDedup } ?: stamped
                upsertedProposals.removeAll { it.dedupKey == cleanDedup }
                upsertedProposals += stored
            }
        }

        fun emitStrangerProposal(target: String, customReason: String? = null) {
            val clean = target.trim()
            val cleanHost = extractHostOrIpToken(clean).ifBlank { clean }
            val matchedDev = devices.firstOrNull { dev ->
                dev.ip.trim().equals(cleanHost, ignoreCase = true) ||
                    dev.hostname.trim().equals(cleanHost, ignoreCase = true) ||
                    dev.displayName.trim().equals(clean, ignoreCase = true)
            }
            val effectiveIp = matchedDev?.ip?.trim()?.ifBlank { cleanHost } ?: cleanHost
            if (effectiveIp.isBlank()) return
            val dedup = "STRANGER:$effectiveIp"
            if (dedup in touchedDedupKeys) return

            val label = matchedDev?.displayName?.takeIf { it.isNotBlank() } ?: effectiveIp
            upsertProposal(
                AiRepairProposal(
                    id = "",
                    dedupKey = dedup,
                    profileId = ctx.profileId,
                    kind = AiProposalKind.QUARANTINE_STRANGER,
                    severity = AlertSeverity.HIGH,
                    titleVi = "Thiết bị lạ trong LAN: $label",
                    reasonVi = customReason?.takeIf { it.isNotBlank() }
                        ?: "Phát hiện thiết bị chưa tin cậy ($effectiveIp) trong mạng nội bộ — chưa tự chặn để tránh ngắt nhầm máy trong nhà.",
                    impactVi = "Chặn kết nối của $effectiveIp trên tường lửa cục bộ",
                    actionLabelVi = "Chặn ngay",
                    secondaryLabelVi = "Là máy nhà mình",
                    requiresBiometric = false,
                    isHighImpact = false,
                    targetDeviceIp = effectiveIp,
                    createdAtMs = ctx.nowMs
                )
            )
        }
    }

    private fun isEpochOrProfileStale(repo: SentinelRepository, ctx: CycleContext): Boolean {
        if (ctx.profileEpoch != repo.currentProfileEpoch()) return true
        val activeId = repo.activeProfileId.value
        return ctx.profileId.isNotBlank() && activeId.isNotBlank() && ctx.profileId != activeId
    }

    private fun updateStageLabel(repo: SentinelRepository, active: Boolean, label: String) {
        repo.updateAutonomyRuntimeStatus(
            repo.autonomyRuntimeStatus.value.copy(
                active = active,
                runningCycle = true,
                stageLabelVi = label
            )
        )
    }

    private fun shouldSkipOnCooldownOrFingerprint(
        repo: SentinelRepository,
        ctx: CycleContext,
        observerCfg: AiAutoObserverConfig,
        correlation: CorrelationReport,
        fingerprint: String
    ): Boolean {
        if (ctx.forceRun ||
            ctx.playbookEvents.isNotEmpty() ||
            ctx.trigger == TriggerSource.NETWORK_SWITCH ||
            ctx.trigger == TriggerSource.MANUAL_AUTOPILOT
        ) {
            return false
        }
        val activeProf = repo.activeProfile()
        val lastRunMs = maxOf(observerCfg.lastRunEpochMs, activeProf?.lastAutonomousCycleMs ?: 0L)
        if (lastRunMs <= 0L) return false

        val lastFp = activeProf?.lastObservedFingerprint?.takeIf { it.isNotBlank() }
            ?: observerCfg.lastObservedFingerprint
        if (lastFp == fingerprint) return true

        val elapsedMs = ctx.nowMs - lastRunMs
        if (elapsedMs < 0L) return false
        val normalCooldownMs = observerCfg.cooldownMinutes.coerceIn(2, 120) * 60_000L
        val hasCritical = correlation.findings.any { it.severity == AlertSeverity.CRITICAL } ||
            correlation.evilTwinCount > 0 ||
            correlation.exposedOutboundCount > 0
        val requiredCooldown = if (hasCritical) 90_000L else normalCooldownMs
        return elapsedMs < requiredCooldown
    }

    private suspend fun evaluateAndApplyPlaybooks(state: CycleAccumulator) {
        val repo = state.repo
        val ctx = state.ctx
        val playbooks = repo.playbooks.value
        if (playbooks.isEmpty()) return

        for (event in ctx.playbookEvents) {
            val decisions = AutomationPlaybookEngine.evaluate(
                playbooks = playbooks,
                event = event,
                vpnActive = repo.vpnRunning.value,
                vpnMode = repo.vpnMode.value,
                nowMs = ctx.nowMs
            )
            for (decision in decisions) {
                if (isEpochOrProfileStale(repo, ctx)) return
                repo.updatePlaybook(decision.playbook.copy(lastTriggeredMs = ctx.nowMs), expectedEpoch = ctx.profileEpoch)

                when (decision.actionType) {
                    PlaybookActionType.TEMP_DPI_QUARANTINE_TTL -> {
                        val rule = decision.suggestedRule ?: continue
                        if (rule.type == RuleType.BLOCK_IP &&
                            isLocalLanOrDeviceTarget(rule.value, state.devices, state.localNet)
                        ) {
                            state.emitStrangerProposal(rule.value, decision.notificationBody)
                            continue
                        }
                        if (rule.type == RuleType.BLOCK_PORT &&
                            containsProtectedPhonePort(rule.value, state.deepAudit, rule.description)
                        ) {
                            continue
                        }
                        if (rule.type == RuleType.BLOCK_DOMAIN &&
                            ShieldPackManager.isProtectedCoreDomain(rule.value)
                        ) {
                            continue
                        }
                        if (!state.canAct) {
                            state.upsertProposal(
                                AiRepairProposal(
                                    id = "",
                                    dedupKey = "SUGGEST_RULE:${rule.type.name}:${rule.value.lowercase()}",
                                    profileId = ctx.profileId,
                                    kind = AiProposalKind.SUGGESTED_FIREWALL_RULE,
                                    severity = AlertSeverity.HIGH,
                                    titleVi = decision.notificationTitle,
                                    reasonVi = decision.notificationBody,
                                    actionLabelVi = "Chặn ngay",
                                    suggestedRule = AiSuggestedRule(rule.type, rule.value, rule.description),
                                    createdAtMs = ctx.nowMs
                                )
                            )
                            continue
                        }

                        val added = repo.addFirewallRule(
                            type = rule.type,
                            value = rule.value,
                            description = rule.description,
                            scopeToCurrentProfile = false,
                            expectedEpoch = ctx.profileEpoch,
                            origin = "PLAYBOOK",
                            expiresAtEpochMs = rule.expiresAtEpochMs
                        )
                        val persistedId = if (added) {
                            state.shieldNeedsRebuild = true
                            repo.rules.value.firstOrNull {
                                it.type == rule.type && it.value.equals(rule.value, ignoreCase = true)
                            }?.id
                        } else null

                        val runRec = AutomationPlaybookEngine.buildRunRecord(
                            decision = decision,
                            event = event,
                            persistedRuleId = persistedId,
                            nowMs = ctx.nowMs
                        )
                        repo.recordPlaybookRun(runRec, expectedEpoch = ctx.profileEpoch)
                        if (added) {
                            state.recordAutoAction(
                                AiAutoActionRecord(
                                    id = "",
                                    profileId = ctx.profileId,
                                    timestampMs = ctx.nowMs,
                                    source = "PLAYBOOK",
                                    titleVi = "Playbook tự chặn ${rule.type.labelVi}: ${rule.value}",
                                    detailVi = decision.notificationBody,
                                    verifiedOk = true,
                                    undoToken = "PLAYBOOK_RUN:${runRec.id}",
                                    undoPayload = runRec.undoPayload
                                )
                            )
                        }
                        if (decision.needsVpnPrompt) {
                            val reqMode = if (decision.needsFullDpiUpgrade || rule.type != RuleType.BLOCK_DOMAIN) {
                                VpnInspectionMode.FULL_DPI
                            } else {
                                VpnInspectionMode.DNS_GUARD
                            }
                            state.requireVpn(reqMode)
                        }
                    }

                    PlaybookActionType.SHIELD_PACK_ENABLE -> {
                        val pack = decision.enablePack ?: ShieldPackId.MALWARE_C2
                        val wasEnabled = pack in repo.activeShieldPacks.value
                        if (!wasEnabled && state.canAct) {
                            repo.setShieldPackEnabled(pack, true, expectedEpoch = ctx.profileEpoch)
                            state.shieldNeedsRebuild = true
                        }
                        val runRec = AutomationPlaybookEngine.buildRunRecord(
                            decision = decision,
                            event = event,
                            persistedRuleId = null,
                            packWasAlreadyEnabled = wasEnabled,
                            nowMs = ctx.nowMs
                        )
                        repo.recordPlaybookRun(runRec, expectedEpoch = ctx.profileEpoch)
                        if (!wasEnabled && state.canAct) {
                            state.recordAutoAction(
                                AiAutoActionRecord(
                                    id = "",
                                    profileId = ctx.profileId,
                                    timestampMs = ctx.nowMs,
                                    source = "PLAYBOOK",
                                    titleVi = "Playbook tự bật ${pack.labelVi}",
                                    detailVi = decision.notificationBody,
                                    verifiedOk = true,
                                    undoToken = "PACK_ENABLE:${pack.name}",
                                    undoPayload = pack.name
                                )
                            )
                        }
                        if (decision.needsVpnPrompt) {
                            state.requireVpn(VpnInspectionMode.DNS_GUARD)
                        }
                    }

                    PlaybookActionType.TIMED_PCAP_60S -> {
                        val vpnReady = repo.vpnRunning.value && repo.vpnMode.value == VpnInspectionMode.FULL_DPI
                        val pcapStarted = if (state.canAct && vpnReady) {
                            runCatchingNonCancel { state.deps.onStartTimedPcap60s(ctx.profileEpoch) }.getOrDefault(false)
                        } else {
                            false
                        }
                        if (!vpnReady || !pcapStarted) {
                            state.requireVpn(VpnInspectionMode.FULL_DPI)
                        }
                        val runRec = AutomationPlaybookEngine.buildRunRecord(
                            decision = decision,
                            event = event,
                            persistedRuleId = null,
                            pcapStarted = pcapStarted,
                            nowMs = ctx.nowMs
                        )
                        repo.recordPlaybookRun(runRec, expectedEpoch = ctx.profileEpoch)
                        if (pcapStarted) {
                            state.recordAutoAction(
                                AiAutoActionRecord(
                                    id = "",
                                    profileId = ctx.profileId,
                                    timestampMs = ctx.nowMs,
                                    source = "PLAYBOOK",
                                    titleVi = "Playbook tự quay PCAP 60s chứng cứ",
                                    detailVi = decision.notificationBody,
                                    verifiedOk = true,
                                    undoToken = "PLAYBOOK_RUN:${runRec.id}",
                                    undoPayload = runRec.undoPayload
                                )
                            )
                        }
                    }

                    PlaybookActionType.TARGETED_DEEP_AUDIT -> {
                        if (state.canAct) {
                            runCatchingNonCancel { state.deps.onRunTargetedDeepAudit(ctx.profileEpoch) }
                        }
                        val runRec = AutomationPlaybookEngine.buildRunRecord(
                            decision = decision,
                            event = event,
                            persistedRuleId = null,
                            nowMs = ctx.nowMs
                        )
                        repo.recordPlaybookRun(runRec, expectedEpoch = ctx.profileEpoch)
                        if (state.canAct) {
                            state.recordAutoAction(
                                AiAutoActionRecord(
                                    id = "",
                                    profileId = ctx.profileId,
                                    timestampMs = ctx.nowMs,
                                    source = "PLAYBOOK",
                                    titleVi = "Playbook tự kiểm toán chuyên sâu",
                                    detailVi = decision.notificationBody,
                                    verifiedOk = true,
                                    undoToken = "PLAYBOOK_RUN:${runRec.id}",
                                    undoPayload = runRec.undoPayload
                                )
                            )
                        }
                        if (decision.needsVpnPrompt) {
                            state.requireVpn(VpnInspectionMode.DNS_GUARD)
                        }
                    }

                    PlaybookActionType.NOTIFY_HIGH_PRIORITY -> {
                        val runRec = AutomationPlaybookEngine.buildRunRecord(
                            decision = decision,
                            event = event,
                            persistedRuleId = null,
                            nowMs = ctx.nowMs
                        )
                        repo.recordPlaybookRun(runRec, expectedEpoch = ctx.profileEpoch)
                        if (decision.needsVpnPrompt) {
                            state.requireVpn(VpnInspectionMode.DNS_GUARD)
                        }
                    }
                }
            }
        }
    }

    private suspend fun decideEngineVerdict(
        repo: SentinelRepository,
        ctx: CycleContext,
        deps: Dependencies,
        localNet: LocalNetworkSnapshot,
        wan: WanTelemetry,
        devices: List<NetworkDevice>,
        alerts: List<SecurityAlert>,
        wifiScan: WifiScanSnapshot,
        correlation: CorrelationReport,
        dlpStats: List<DlpDestinationStat>,
        forensics: DeepForensicsReport?,
        meshReport: MeshTopologyReport?,
        deepAudit: DeepSystemAuditReport?
    ): DecisionBundle {
        val observerCfg = repo.aiAutoObserver.value
        val aiHub = repo.resolveEffectiveAiHubConfig()
        val aiCfg = repo.aiConfig.value
        val cloudConfigured = aiHub.isConfigured || aiCfg.isConfigured
        val normalCooldownMs = observerCfg.cooldownMinutes.coerceIn(2, 120) * 60_000L
        val backoffMs = if (observerCfg.consecutiveFailures > 0 && observerCfg.lastAttemptEpochMs > 0L) {
            minOf(normalCooldownMs * (1L shl observerCfg.consecutiveFailures.coerceAtMost(4)), 60 * 60_000L)
        } else 0L
        val inCloudBackoff = observerCfg.consecutiveFailures > 0 &&
            observerCfg.lastAttemptEpochMs > 0L &&
            (ctx.nowMs - observerCfg.lastAttemptEpochMs) in 0L until backoffMs

        val shouldTryCloud = ctx.allowCloudLlm &&
            cloudConfigured &&
            (!inCloudBackoff || ctx.forceRun || ctx.trigger == TriggerSource.MANUAL_AUTOPILOT)

        var cloudFailureNote = ""
        if (shouldTryCloud) {
            val riskyPkts = repo.packets.value.filter {
                it.action != PacketAction.ALLOWED ||
                    it.risk.weight >= RiskLevel.MEDIUM.weight ||
                    it.protocol == PacketProtocol.SYSLOG
            }
            val redactedSnapshot = AiNetworkAnalyzer.buildRedactedSnapshot(
                siteName = repo.activeSite()?.name.orEmpty(),
                localNet = localNet,
                wan = wan,
                wifiScan = wifiScan,
                roamingHistory = repo.roamingHistory.value,
                correlation = correlation,
                devices = devices,
                alerts = alerts,
                dlpStats = dlpStats,
                recentRiskyPackets = riskyPkts,
                pingTargets = repo.pingTargets.value,
                mikrotikRest = null,
                mikrotikBinary = null,
                enterpriseConnector = null,
                savedRouters = repo.routers.value,
                activeProfileId = repo.activeProfileId.value,
                activeProfileName = repo.activeProfile()?.name.orEmpty(),
                forensics = forensics,
                meshReport = meshReport,
                deepAudit = deepAudit
            )
            val triggerReason = buildTriggerReason(ctx.trigger, correlation)
            val prompt = AiAutoSentinelEngine.buildAutonomousObserverPrompt(triggerReason)
            val aiRes = try {
                deps.callCloudObserver(aiHub, redactedSnapshot, prompt, repo.aiAdvancedSettings.value)
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Throwable) {
                AiNetworkAnalyzer.AiCallResult(false, "", error = e.message ?: "Cloud AI observer exception")
            }

            if (isEpochOrProfileStale(repo, ctx)) {
                return DecisionBundle(
                    engineMode = "CLOUD_HUB",
                    verdict = AiExecutiveVerdict(generatedAtMs = ctx.nowMs),
                    explicitProposals = emptyList(),
                    hasThreatSignals = false
                )
            }

            if (aiRes.success && aiRes.content.isNotBlank()) {
                val latestObserver = repo.aiAutoObserver.value
                repo.updateAiAutoObserver(
                    latestObserver.copy(
                        lastRunEpochMs = ctx.nowMs,
                        lastAttemptEpochMs = ctx.nowMs,
                        consecutiveFailures = 0
                    ),
                    expectedEpoch = ctx.profileEpoch
                )
                val fallbackSev = inferFallbackSeverity(correlation, wan, alerts)
                val parsedVerdict = AiAutoSentinelEngine.parseExecutiveVerdict(
                    aiText = aiRes.content,
                    modelUsed = aiRes.modelUsed,
                    fallbackSeverity = fallbackSev
                )
                val matchedRouterId = repo.findMatchingRouterForCurrentNetwork()?.id.orEmpty()
                val scopedVerdict = parsedVerdict.copy(
                    suggestedRouterActions = parsedVerdict.suggestedRouterActions.map { act ->
                        act.copy(
                            sessionId = ctx.sessionId,
                            profileId = ctx.profileId,
                            profileEpoch = ctx.profileEpoch
                        )
                    },
                    suggestedAppCommands = parsedVerdict.suggestedAppCommands.map { cmd ->
                        val isRouterCmd = cmd.target.subsystem == AiCommandSubsystem.MODEM_ROUTER
                        cmd.copy(
                            sessionId = ctx.sessionId,
                            profileId = ctx.profileId,
                            profileEpoch = ctx.profileEpoch,
                            targetRouterId = if (isRouterCmd) matchedRouterId else cmd.targetRouterId
                        )
                    }
                )
                val explicitProps = AiAutoSentinelEngine.extractProposals(
                    aiText = aiRes.content,
                    profileId = ctx.profileId,
                    nowMs = ctx.nowMs
                )
                val hasThreatSignals = scopedVerdict.severity >= AlertSeverity.WARNING ||
                    correlation.exposedOutboundCount > 0 ||
                    alerts.any { !it.acknowledged } ||
                    dlpStats.any { it.flaggedExfil }
                return DecisionBundle(
                    engineMode = "CLOUD_HUB",
                    verdict = scopedVerdict,
                    explicitProposals = explicitProps,
                    hasThreatSignals = hasThreatSignals
                )
            } else {
                cloudFailureNote = aiRes.error.orEmpty().ifBlank { "Cloud AI không phản hồi" }
                val latestObserver = repo.aiAutoObserver.value
                repo.updateAiAutoObserver(
                    latestObserver.copy(
                        lastAttemptEpochMs = ctx.nowMs,
                        consecutiveFailures = (latestObserver.consecutiveFailures + 1).coerceAtMost(10)
                    ),
                    expectedEpoch = ctx.profileEpoch
                )
            }
        } else {
            val latestObserver = repo.aiAutoObserver.value
            repo.updateAiAutoObserver(
                latestObserver.copy(lastRunEpochMs = ctx.nowMs),
                expectedEpoch = ctx.profileEpoch
            )
        }

        // Transparent Offline Brain Fallback
        val offlineReport = OfflineRemediationEngine.buildDetailedReport(
            userRequest = "Quan sát & phòng thủ tự động ngoại tuyến",
            localNet = localNet,
            wan = wan,
            devices = devices,
            alerts = alerts,
            wifiScan = wifiScan,
            correlation = correlation,
            forensics = forensics,
            meshReport = meshReport,
            deepAudit = deepAudit,
            upnpOverride = deepAudit?.upnpIgdReport,
            activePacks = repo.activeShieldPacks.value,
            aiConfigured = cloudConfigured,
            aiErrorNote = cloudFailureNote
        )
        val offlineSeverity = offlineReport.foundIssues.maxOfOrNull { it.severity }
            ?: when (offlineReport.status) {
                SimpleHealthStatus.NGUY_HIEM -> AlertSeverity.CRITICAL
                SimpleHealthStatus.CAN_CHU_Y -> AlertSeverity.WARNING
                SimpleHealthStatus.AN_TOAN -> AlertSeverity.INFO
            }
        val matchedRouterId = repo.findMatchingRouterForCurrentNetwork()?.id.orEmpty()
        val offlineVerdict = AiExecutiveVerdict(
            generatedAtMs = ctx.nowMs,
            severity = offlineSeverity,
            headline = offlineReport.headline,
            summary = offlineReport.plainSummary,
            immediateAction = offlineReport.foundIssues.firstOrNull()?.howToFix
                ?: offlineReport.bestAdvice.firstOrNull()
                ?: "Hệ thống đang giám sát ổn định bằng cảm biến cục bộ.",
            modelUsed = offlineReport.modelUsed,
            suggestedRules = offlineReport.pendingRules,
            suggestedRouterActions = offlineReport.pendingActions.map { act ->
                act.copy(
                    sessionId = ctx.sessionId,
                    profileId = ctx.profileId,
                    profileEpoch = ctx.profileEpoch
                )
            },
            suggestedAppCommands = offlineReport.pendingAppCommands.map { cmd ->
                val isRouterCmd = cmd.target.subsystem == AiCommandSubsystem.MODEM_ROUTER
                cmd.copy(
                    sessionId = ctx.sessionId,
                    profileId = ctx.profileId,
                    profileEpoch = ctx.profileEpoch,
                    targetRouterId = if (isRouterCmd) matchedRouterId else cmd.targetRouterId
                )
            }
        )
        val hasThreatSignals = offlineSeverity >= AlertSeverity.WARNING ||
            offlineReport.pendingRules.isNotEmpty() ||
            offlineReport.pendingActions.isNotEmpty() ||
            correlation.exposedOutboundCount > 0 ||
            alerts.any { !it.acknowledged } ||
            dlpStats.any { it.flaggedExfil }

        return DecisionBundle(
            engineMode = "OFFLINE_BRAIN",
            verdict = offlineVerdict,
            explicitProposals = emptyList(),
            hasThreatSignals = hasThreatSignals
        )
    }

    private suspend fun applyDecisionsSafely(
        state: CycleAccumulator,
        decision: DecisionBundle,
        alerts: List<SecurityAlert>,
        correlation: CorrelationReport,
        dlpStats: List<DlpDestinationStat>
    ) {
        val repo = state.repo
        val ctx = state.ctx
        val verdict = decision.verdict

        // 4A. External WAN Firewall Rules (intercepting LAN peers & protecting port 80/8080/core domains)
        for (rule in verdict.suggestedRules) {
            if (isEpochOrProfileStale(repo, ctx)) return
            val cleanVal = rule.value.trim()
            if (!SentinelRepository.isValidFirewallRuleValue(rule.type, cleanVal)) continue
            if (rule.type == RuleType.BLOCK_DOMAIN && ShieldPackManager.isProtectedCoreDomain(cleanVal)) {
                continue
            }
            if (rule.type == RuleType.BLOCK_PORT &&
                containsProtectedPhonePort(cleanVal, state.deepAudit, rule.reason)
            ) {
                continue
            }
            if ((rule.type == RuleType.BLOCK_IP || rule.type == RuleType.BLOCK_DOMAIN) &&
                isLocalLanOrDeviceTarget(cleanVal, state.devices, state.localNet)
            ) {
                state.emitStrangerProposal(cleanVal, rule.reason)
                continue
            }

            if (state.canAct) {
                val added = repo.addFirewallRule(
                    type = rule.type,
                    value = cleanVal,
                    description = "[AI Tự động] ${rule.reason}",
                    scopeToCurrentProfile = false,
                    expectedEpoch = ctx.profileEpoch,
                    origin = "AI_AUTONOMOUS"
                )
                if (added) {
                    val savedId = repo.rules.value.firstOrNull {
                        it.type == rule.type && it.value.equals(cleanVal, ignoreCase = true)
                    }?.id.orEmpty()
                    state.shieldNeedsRebuild = true
                    state.recordAutoAction(
                        AiAutoActionRecord(
                            id = "",
                            profileId = ctx.profileId,
                            timestampMs = ctx.nowMs,
                            source = "AI_AUTONOMOUS",
                            titleVi = "Tự chặn ${rule.type.labelVi}: $cleanVal",
                            detailVi = rule.reason,
                            verifiedOk = true,
                            undoToken = "APP_FIREWALL_RULE_ID:$savedId",
                            undoPayload = cleanVal
                        )
                    )
                }
                state.requireVpn(
                    if (rule.type == RuleType.BLOCK_DOMAIN) VpnInspectionMode.DNS_GUARD
                    else VpnInspectionMode.FULL_DPI
                )
            } else {
                state.upsertProposal(
                    AiRepairProposal(
                        id = "",
                        dedupKey = "SUGGEST_RULE:${rule.type.name}:${cleanVal.lowercase()}",
                        profileId = ctx.profileId,
                        kind = AiProposalKind.SUGGESTED_FIREWALL_RULE,
                        severity = AlertSeverity.HIGH,
                        titleVi = "Đề xuất chặn ${rule.type.labelVi}: $cleanVal",
                        reasonVi = rule.reason,
                        actionLabelVi = "Chặn ngay",
                        suggestedRule = rule.copy(value = cleanVal),
                        createdAtMs = ctx.nowMs
                    )
                )
            }
        }

        // 4B. Safe Shield Pack Activation when Malware/C2 or Phishing indicators exist
        if (state.canAct && decision.hasThreatSignals) {
            val needMalwarePack = correlation.exposedOutboundCount > 0 ||
                dlpStats.any { it.flaggedExfil } ||
                (state.deepAudit?.criticalCount ?: 0) > 0 ||
                verdict.suggestedRules.any {
                    it.reason.contains("C2", true) ||
                        it.reason.contains("mã độc", true) ||
                        it.reason.contains("malware", true)
                } ||
                alerts.any {
                    !it.acknowledged && (
                        it.category in setOf(
                            AlertCategory.EXFILTRATION_DLP,
                            AlertCategory.DNS_TUNNEL,
                            AlertCategory.ATTACK_INTRUSION
                        ) ||
                            it.title.contains("C2", true) ||
                            it.title.contains("mã độc", true) ||
                            it.title.contains("malware", true)
                        )
                }
            val needPhishingPack = verdict.suggestedRules.any {
                it.reason.contains("lừa đảo", true) ||
                    it.reason.contains("phish", true) ||
                    it.value.contains("phish", true)
            } || alerts.any {
                !it.acknowledged && (
                    it.title.contains("lừa đảo", true) ||
                        it.title.contains("phish", true) ||
                        it.detail.contains("lừa đảo", true)
                    )
            }

            if (needMalwarePack) {
                enableSafeShieldPack(state, ShieldPackId.MALWARE_C2)
            }
            if (needPhishingPack) {
                enableSafeShieldPack(state, ShieldPackId.PHISHING_VN)
            }
        }

        // 4C. Safe App Commands (Strict Allowlist + Session-bound HIGH_IMPACT Enqueue)
        val matchedRouter = repo.findMatchingRouterForCurrentNetwork()
        for (rawCmd in verdict.suggestedAppCommands) {
            if (isEpochOrProfileStale(repo, ctx)) return
            val cls = AiCommandOsEngine.classifyAppCommand(rawCmd.target, rawCmd.action, rawCmd.payload)
            if (cls.riskLevel == CommandRiskLevel.BLOCKED) continue

            val isHighImpactCmd = rawCmd.target in HIGH_IMPACT_APP_TARGETS ||
                cls.riskLevel == CommandRiskLevel.HIGH_IMPACT ||
                cls.requiresExplicitConfirm ||
                rawCmd.requiresExplicitConfirm
            val stampedCmd = rawCmd.copy(
                riskLevel = if (isHighImpactCmd) CommandRiskLevel.HIGH_IMPACT else cls.riskLevel,
                requiresExplicitConfirm = isHighImpactCmd,
                safetyReason = rawCmd.safetyReason.ifBlank { cls.safetyReason },
                rollbackHint = rawCmd.rollbackHint.ifBlank { cls.defaultRollbackHint },
                sessionId = ctx.sessionId,
                profileId = ctx.profileId,
                profileEpoch = ctx.profileEpoch,
                targetRouterId = if (rawCmd.target.subsystem == AiCommandSubsystem.MODEM_ROUTER) {
                    rawCmd.targetRouterId.ifBlank { matchedRouter?.id.orEmpty() }
                } else {
                    rawCmd.targetRouterId
                }
            )

            // Offline generic pack-enable hint on clean networks does not force-mutate state
            if (stampedCmd.id == "off-pack-malware" && !decision.hasThreatSignals) {
                continue
            }

            if (stampedCmd.target == AiAppCommandTarget.APP_FIREWALL_RULE) {
                val parsedRule = parseAppFirewallRuleSpec(stampedCmd.payload)
                if (parsedRule != null) {
                    if (parsedRule.first == RuleType.BLOCK_PORT &&
                        containsProtectedPhonePort(parsedRule.second, state.deepAudit, stampedCmd.description)
                    ) {
                        continue
                    }
                    if (parsedRule.first == RuleType.BLOCK_DOMAIN &&
                        ShieldPackManager.isProtectedCoreDomain(parsedRule.second)
                    ) {
                        continue
                    }
                    if (isLocalLanOrDeviceTarget(parsedRule.second, state.devices, state.localNet)) {
                        state.emitStrangerProposal(parsedRule.second, stampedCmd.description)
                        continue
                    }
                }
            }

            if (state.canAct && isAllowedInAutonomyAct(stampedCmd)) {
                val (ok, output) = runCatchingNonCancel {
                    state.deps.onExecuteSafeAppCommand(stampedCmd, ctx.profileEpoch)
                }.getOrElse { false to (it.message ?: "Lỗi chạy lệnh nền") }
                if (ok) {
                    state.recordAutoAction(
                        AiAutoActionRecord(
                            id = "",
                            profileId = ctx.profileId,
                            timestampMs = ctx.nowMs,
                            source = "AI_AUTONOMOUS",
                            titleVi = AiCommandOsEngine.toPlainVietnameseAppCommandLabel(stampedCmd),
                            detailVi = output.ifBlank { stampedCmd.description },
                            verifiedOk = true,
                            undoToken = "APP_CMD:${stampedCmd.target.name}",
                            undoPayload = stampedCmd.undoPayload
                        )
                    )
                }
            } else {
                when {
                    isHighImpactCmd -> {
                        repo.enqueuePendingHighRiskCommand(stampedCmd, expectedEpoch = ctx.profileEpoch)
                        state.upsertProposal(
                            AiRepairProposal(
                                id = "",
                                dedupKey = "HI_APP:${stampedCmd.target.name}:${stampedCmd.action.uppercase()}:${stampedCmd.payload.lowercase()}",
                                profileId = ctx.profileId,
                                kind = AiProposalKind.HIGH_RISK_APP_COMMAND,
                                severity = AlertSeverity.CRITICAL,
                                titleVi = AiCommandOsEngine.toPlainVietnameseAppCommandLabel(stampedCmd),
                                reasonVi = stampedCmd.description,
                                impactVi = stampedCmd.safetyReason,
                                actionLabelVi = "Xác nhận chạy",
                                requiresBiometric = true,
                                isHighImpact = true,
                                appCommand = stampedCmd,
                                createdAtMs = ctx.nowMs
                            )
                        )
                    }
                    stampedCmd.target == AiAppCommandTarget.APP_VPN_CONTROL -> {
                        val up = "${stampedCmd.action} ${stampedCmd.payload}".uppercase()
                        val mode = if (up.contains("FULL_DPI") || up.contains("PCAP")) {
                            VpnInspectionMode.FULL_DPI
                        } else {
                            VpnInspectionMode.DNS_GUARD
                        }
                        state.requireVpn(mode)
                    }
                    stampedCmd.target == AiAppCommandTarget.APP_OPEN_MODEM_BROWSER -> {
                        val rawUrl = stampedCmd.payload.trim()
                        val lower = rawUrl.lowercase()
                        if ((lower.startsWith("https://") || lower.startsWith("http://")) &&
                            !rawUrl.any { it.isWhitespace() || it.isISOControl() }
                        ) {
                            state.upsertProposal(
                                AiRepairProposal(
                                    id = "",
                                    dedupKey = "OPEN_MODEM_BROWSER:$lower",
                                    profileId = ctx.profileId,
                                    kind = AiProposalKind.OPEN_MODEM_BROWSER,
                                    severity = AlertSeverity.WARNING,
                                    titleVi = "Mở trang quản trị Modem/Router",
                                    reasonVi = stampedCmd.description,
                                    actionLabelVi = "Mở Modem",
                                    targetUrl = rawUrl,
                                    createdAtMs = ctx.nowMs
                                )
                            )
                        }
                    }
                    else -> {
                        state.upsertProposal(
                            AiRepairProposal(
                                id = "",
                                dedupKey = "APP_PROP:${stampedCmd.target.name}:${stampedCmd.action.uppercase()}:${stampedCmd.payload.lowercase()}",
                                profileId = ctx.profileId,
                                kind = AiProposalKind.HIGH_RISK_APP_COMMAND,
                                severity = AlertSeverity.WARNING,
                                titleVi = AiCommandOsEngine.toPlainVietnameseAppCommandLabel(stampedCmd),
                                reasonVi = stampedCmd.description,
                                impactVi = stampedCmd.safetyReason,
                                actionLabelVi = "Áp dụng",
                                requiresBiometric = false,
                                isHighImpact = false,
                                appCommand = stampedCmd,
                                createdAtMs = ctx.nowMs
                            )
                        )
                    }
                }
            }
        }

        // 4D. Reversible MikroTik REST Router Actions & Fail-Closed HIGH_RISK Router Proposals
        for (rawAct in verdict.suggestedRouterActions) {
            if (isEpochOrProfileStale(repo, ctx)) return
            val (liveRisk, liveReason) = RouterAutomationEngine.classifySafety(
                rawAct.target,
                rawAct.action,
                rawAct.payload
            )
            if (liveRisk == CommandRiskLevel.BLOCKED) continue

            val effectiveRisk = if (rawAct.riskLevel == CommandRiskLevel.HIGH_IMPACT ||
                liveRisk == CommandRiskLevel.HIGH_IMPACT
            ) {
                CommandRiskLevel.HIGH_IMPACT
            } else {
                liveRisk
            }
            val stampedAct = rawAct.copy(
                riskLevel = effectiveRisk,
                safetyReason = rawAct.safetyReason.ifBlank { liveReason },
                sessionId = ctx.sessionId,
                profileId = ctx.profileId,
                profileEpoch = ctx.profileEpoch
            )

            // Intercept Camera WAN isolation and local LAN peer IPs BEFORE any router execution!
            if (stampedAct.target == RouterCommandTarget.MIKROTIK_ISOLATE_WAN) {
                proposeHighRiskRouterOrBrowser(state, stampedAct, matchedRouter)
                continue
            }
            if (stampedAct.target == RouterCommandTarget.MIKROTIK_BLOCK_IP &&
                isLocalLanOrDeviceTarget(stampedAct.payload, state.devices, state.localNet)
            ) {
                state.emitStrangerProposal(stampedAct.payload, stampedAct.description)
                continue
            }
            if (stampedAct.target == RouterCommandTarget.LOCAL_DPI_RULE) {
                val rType = when (stampedAct.action.trim().uppercase()) {
                    "BLOCK_DOMAIN" -> RuleType.BLOCK_DOMAIN
                    "BLOCK_PORT" -> RuleType.BLOCK_PORT
                    else -> RuleType.BLOCK_IP
                }
                if (isLocalLanOrDeviceTarget(stampedAct.payload, state.devices, state.localNet)) {
                    state.emitStrangerProposal(stampedAct.payload, stampedAct.description)
                    continue
                }
                if (rType == RuleType.BLOCK_PORT &&
                    containsProtectedPhonePort(stampedAct.payload, state.deepAudit, stampedAct.description)
                ) {
                    continue
                }
                if (rType == RuleType.BLOCK_DOMAIN &&
                    ShieldPackManager.isProtectedCoreDomain(stampedAct.payload)
                ) {
                    continue
                }
                if (state.canAct && SentinelRepository.isValidFirewallRuleValue(rType, stampedAct.payload.trim())) {
                    val added = repo.addFirewallRule(
                        type = rType,
                        value = stampedAct.payload.trim(),
                        description = "[AI Tự động] ${stampedAct.description}",
                        scopeToCurrentProfile = false,
                        expectedEpoch = ctx.profileEpoch,
                        origin = "AI_AUTONOMOUS"
                    )
                    if (added) {
                        val savedId = repo.rules.value.firstOrNull {
                            it.type == rType && it.value.equals(stampedAct.payload.trim(), ignoreCase = true)
                        }?.id.orEmpty()
                        state.shieldNeedsRebuild = true
                        state.recordAutoAction(
                            AiAutoActionRecord(
                                id = "",
                                profileId = ctx.profileId,
                                timestampMs = ctx.nowMs,
                                source = "AI_AUTONOMOUS",
                                titleVi = "Tự áp dụng luật ${rType.labelVi}: ${stampedAct.payload.trim()}",
                                detailVi = stampedAct.description,
                                verifiedOk = true,
                                undoToken = "APP_FIREWALL_RULE_ID:$savedId",
                                undoPayload = stampedAct.payload.trim()
                            )
                        )
                    }
                    state.requireVpn(
                        if (rType == RuleType.BLOCK_DOMAIN) VpnInspectionMode.DNS_GUARD
                        else VpnInspectionMode.FULL_DPI
                    )
                }
                continue
            }

            if (state.canAct && matchedRouter != null && isReversibleAutonomousRouterAction(stampedAct, matchedRouter)) {
                executeReversibleMikroTikAction(state, stampedAct, matchedRouter)
            } else {
                proposeHighRiskRouterOrBrowser(state, stampedAct, matchedRouter)
            }
        }
    }

    private suspend fun executeReversibleMikroTikAction(
        state: CycleAccumulator,
        act: AiRouterAction,
        router: RouterProfile
    ) {
        val repo = state.repo
        val ctx = state.ctx
        val profileScoped = router.networkProfileId.ifBlank { ctx.profileId }.ifBlank { "default" }

        when (act.target) {
            RouterCommandTarget.MIKROTIK_DNS_HARDEN -> {
                runCatchingNonCancel {
                    state.deps.onCaptureAutoBackup(
                        router,
                        "Trước khi tự chuẩn hóa DNS (${act.payload})",
                        ctx.profileEpoch
                    )
                }
                val prevDnsRes = MikroTikRestClient.fetchDnsServers(
                    baseUrl = router.urlOrHost,
                    username = router.username,
                    password = router.password,
                    allowSelfSignedLan = router.allowSelfSignedLan,
                    pinnedCertSha256 = router.pinnedCertSha256,
                    networkProfileId = profileScoped,
                    pinStore = state.deps.pinStore
                )
                if (prevDnsRes.isFailure) {
                    proposeHighRiskRouterOrBrowser(state, act, router)
                    return
                }
                val prevDns = prevDnsRes.getOrNull().orEmpty()
                val applyRes = MikroTikRestClient.setDnsServers(
                    baseUrl = router.urlOrHost,
                    username = router.username,
                    password = router.password,
                    serversCsv = act.payload,
                    allowSelfSignedLan = router.allowSelfSignedLan,
                    pinnedCertSha256 = router.pinnedCertSha256,
                    networkProfileId = profileScoped,
                    pinStore = state.deps.pinStore
                )
                if (applyRes.isFailure) {
                    repo.addRouterExecutionLog(
                        routerName = router.name,
                        commandSummary = "AI Autonomous DNS -> ${act.payload}",
                        success = false,
                        output = applyRes.exceptionOrNull()?.message ?: "Không cập nhật được DNS Router",
                        expectedEpoch = ctx.profileEpoch
                    )
                    proposeHighRiskRouterOrBrowser(state, act, router)
                    return
                }

                val healthy = runCatchingNonCancel { state.deps.verifyDnsHealthy() }.getOrDefault(false)
                if (healthy) {
                    val actionId = "rtr-${UUID.randomUUID().toString().take(8)}"
                    repo.addRouterExecutionLog(
                        routerName = router.name,
                        commandSummary = "AI Autonomous: Đổi DNS Router -> ${act.payload}",
                        success = true,
                        output = applyRes.getOrDefault("OK"),
                        rollbackHint = "DNS trước đó: ${prevDns.ifBlank { "ISP mặc định" }}",
                        expectedEpoch = ctx.profileEpoch
                    )
                    state.recordAutoAction(
                        AiAutoActionRecord(
                            id = actionId,
                            profileId = ctx.profileId,
                            timestampMs = ctx.nowMs,
                            source = "AI_AUTONOMOUS",
                            titleVi = "Tự chuẩn hóa DNS Router (${act.payload})",
                            detailVi = "Đã kiểm chứng phân giải DNS hoạt động bình thường (trước đó: ${prevDns.ifBlank { "ISP" }}).",
                            verifiedOk = true,
                            undoToken = "ROUTER_ROLLBACK:$actionId",
                            undoPayload = "DNS::${router.id}::$prevDns"
                        )
                    )
                } else {
                    val rbRes = MikroTikRestClient.setDnsServers(
                        baseUrl = router.urlOrHost,
                        username = router.username,
                        password = router.password,
                        serversCsv = prevDns,
                        allowSelfSignedLan = router.allowSelfSignedLan,
                        pinnedCertSha256 = router.pinnedCertSha256,
                        networkProfileId = profileScoped,
                        pinStore = state.deps.pinStore
                    )
                    repo.addRouterExecutionLog(
                        routerName = router.name,
                        commandSummary = "AI Self-Heal Rollback DNS -> $prevDns",
                        success = rbRes.isSuccess,
                        output = if (rbRes.isSuccess) {
                            "Kiểm tra DNS sau thay đổi thất bại; đã tự hoàn tác DNS về '$prevDns'."
                        } else {
                            "Kiểm tra DNS thất bại và rollback lỗi: ${rbRes.exceptionOrNull()?.message}"
                        },
                        expectedEpoch = ctx.profileEpoch
                    )
                    state.recordAutoAction(
                        AiAutoActionRecord(
                            id = "",
                            profileId = ctx.profileId,
                            timestampMs = ctx.nowMs,
                            source = "SELF_HEAL",
                            titleVi = "Tự hoàn tác DNS Router do kiểm chứng lỗi",
                            detailVi = if (rbRes.isSuccess) {
                                "DNS mới (${act.payload}) không đạt kiểm chứng — đã tự khôi phục '$prevDns'."
                            } else {
                                "DNS mới (${act.payload}) lỗi, khôi phục '$prevDns' thất bại: ${rbRes.exceptionOrNull()?.message}"
                            },
                            verifiedOk = false,
                            undoToken = "",
                            undoPayload = "DNS::${router.id}::$prevDns"
                        )
                    )
                }
            }

            RouterCommandTarget.MIKROTIK_FIREWALL_DROP_PORT -> {
                val (proto, port, chain) = RouterAutomationEngine.parseSingleDropPortSpec(act.payload) ?: run {
                    proposeHighRiskRouterOrBrowser(state, act, router)
                    return
                }
                runCatchingNonCancel {
                    state.deps.onCaptureAutoBackup(
                        router,
                        "Trước khi tự khóa cổng $proto/$port ($chain)",
                        ctx.profileEpoch
                    )
                }
                val tagSuffix = UUID.randomUUID().toString().replace("-", "").take(8)
                val commentTag = "netsentinel-auto-$tagSuffix"
                val addRes = MikroTikRestClient.addFirewallDropPortTagged(
                    baseUrl = router.urlOrHost,
                    username = router.username,
                    password = router.password,
                    port = port,
                    commentTag = commentTag,
                    protocol = proto,
                    chain = chain,
                    allowSelfSignedLan = router.allowSelfSignedLan,
                    pinnedCertSha256 = router.pinnedCertSha256,
                    networkProfileId = profileScoped,
                    pinStore = state.deps.pinStore
                )
                if (addRes.isSuccess) {
                    val actionId = "rtr-${UUID.randomUUID().toString().take(8)}"
                    val createdRef = addRes.getOrNull().orEmpty().ifBlank { commentTag }
                    repo.addRouterExecutionLog(
                        routerName = router.name,
                        commandSummary = "AI Autonomous: DROP $proto/$port ($chain)",
                        success = true,
                        output = "Đã tạo rule $createdRef (comment=$commentTag)",
                        rollbackHint = "Gỡ rule comment=$commentTag",
                        expectedEpoch = ctx.profileEpoch
                    )
                    state.recordAutoAction(
                        AiAutoActionRecord(
                            id = actionId,
                            profileId = ctx.profileId,
                            timestampMs = ctx.nowMs,
                            source = "AI_AUTONOMOUS",
                            titleVi = "Tự khóa cổng ${proto.uppercase()}/$port ($chain) trên Router",
                            detailVi = act.description,
                            verifiedOk = true,
                            undoToken = "ROUTER_ROLLBACK:$actionId",
                            undoPayload = "DROP_PORT::${router.id}::$commentTag"
                        )
                    )
                } else {
                    repo.addRouterExecutionLog(
                        routerName = router.name,
                        commandSummary = "AI Autonomous: DROP $proto/$port ($chain)",
                        success = false,
                        output = addRes.exceptionOrNull()?.message ?: "Không thêm được rule firewall",
                        expectedEpoch = ctx.profileEpoch
                    )
                    proposeHighRiskRouterOrBrowser(state, act, router)
                }
            }

            else -> proposeHighRiskRouterOrBrowser(state, act, router)
        }
    }

    private fun proposeHighRiskRouterOrBrowser(
        state: CycleAccumulator,
        act: AiRouterAction,
        matchedRouter: RouterProfile?
    ) {
        val ctx = state.ctx
        if (matchedRouter == null) {
            val gw = state.localNet.gatewayIp.trim()
            if (gw.isNotBlank()) {
                val useHttps = 443 in state.forensics?.gatewaySig?.openMgmtPorts.orEmpty() ||
                    state.devices.any { (it.isGateway || it.ip == gw) && it.openPorts.any { p -> p.port == 443 } }
                val scheme = if (useHttps) "https" else "http"
                val url = "$scheme://$gw"
                state.upsertProposal(
                    AiRepairProposal(
                        id = "",
                        dedupKey = "OPEN_MODEM_BROWSER:gw:$gw",
                        profileId = ctx.profileId,
                        kind = AiProposalKind.OPEN_MODEM_BROWSER,
                        severity = AlertSeverity.WARNING,
                        titleVi = "Mở trang Modem để xử lý cấu hình",
                        reasonVi = "${act.description}. Chưa lưu tài khoản Router tự động — bấm để mở trình duyệt quản trị Modem ($gw).",
                        actionLabelVi = "Mở Modem",
                        targetUrl = url,
                        createdAtMs = ctx.nowMs
                    )
                )
                return
            }
        }

        val severity = when {
            act.target == RouterCommandTarget.MIKROTIK_ISOLATE_WAN ||
                act.target == RouterCommandTarget.SSH_CLI ||
                act.riskLevel == CommandRiskLevel.HIGH_IMPACT -> AlertSeverity.HIGH
            else -> AlertSeverity.WARNING
        }
        state.upsertProposal(
            AiRepairProposal(
                id = "",
                dedupKey = "HI_RTR:${act.target.name}:${act.payload.lowercase()}",
                profileId = ctx.profileId,
                kind = AiProposalKind.HIGH_RISK_ROUTER_ACTION,
                severity = severity,
                titleVi = AiUserReportParser.toPlainVietnameseActionLabel(act),
                reasonVi = act.description,
                impactVi = act.safetyReason,
                actionLabelVi = "Xác nhận chạy",
                requiresBiometric = true,
                isHighImpact = true,
                routerAction = act.copy(
                    riskLevel = CommandRiskLevel.HIGH_IMPACT,
                    sessionId = ctx.sessionId,
                    profileId = ctx.profileId,
                    profileEpoch = ctx.profileEpoch
                ),
                createdAtMs = ctx.nowMs
            )
        )
    }

    private fun proposeRemainingFindings(
        state: CycleAccumulator,
        explicitProposals: List<AiRepairProposal>
    ) {
        val repo = state.repo
        val ctx = state.ctx

        // 5A. Explicit [PROPOSAL:...] tags from Cloud AI
        for (prop in explicitProposals) {
            if (prop.kind == AiProposalKind.ENABLE_VPN_SHIELD) {
                state.requireVpn(prop.targetMode ?: VpnInspectionMode.FULL_DPI)
                continue
            }
            if (prop.kind == AiProposalKind.QUARANTINE_STRANGER) {
                state.emitStrangerProposal(prop.targetDeviceIp, prop.reasonVi)
                continue
            }
            state.upsertProposal(prop)
        }

        // 5B. Unblocked Online Untrusted LAN Strangers
        val enabledRules = repo.rules.value.filter { it.enabled }
        val untrustedOnline = state.devices.filter {
            it.isOnline && !it.isTrusted && !it.isGateway && !it.isLocalDevice && it.ip.isNotBlank()
        }
        for (dev in untrustedOnline.take(6)) {
            val ip = dev.ip.trim()
            val alreadyBlocked = enabledRules.any {
                it.type == RuleType.BLOCK_IP &&
                    (it.value.trim().equals(ip, ignoreCase = true) || it.value.trim().equals("$ip/32", ignoreCase = true))
            }
            if (!alreadyBlocked) {
                state.emitStrangerProposal(ip)
            }
        }

        // 5C. Unblocked Fleet IOCs when autoBlockFleetIocs == false
        if (!repo.autoBlockFleetIocs.value) {
            for (ioc in repo.fleetIocs.value.take(5)) {
                if (ioc.blockedLocally || ioc.type == RuleType.BLOCK_PORT || ioc.type == RuleType.ALLOW_IP || ioc.type == RuleType.ALLOW_DOMAIN) {
                    continue
                }
                val cleanVal = ioc.value.trim()
                if (!SentinelRepository.isValidFirewallRuleValue(ioc.type, cleanVal)) continue
                if (ioc.type == RuleType.BLOCK_DOMAIN && ShieldPackManager.isProtectedCoreDomain(cleanVal)) continue
                if (ioc.type == RuleType.BLOCK_IP && isLocalLanOrDeviceTarget(cleanVal, state.devices, state.localNet)) continue
                val alreadyBlocked = enabledRules.any {
                    it.type == ioc.type && it.value.trim().equals(cleanVal, ignoreCase = true)
                }
                if (alreadyBlocked) continue

                state.upsertProposal(
                    AiRepairProposal(
                        id = "",
                        dedupKey = "SUGGEST_RULE:${ioc.type.name}:${cleanVal.lowercase()}",
                        profileId = ctx.profileId,
                        kind = AiProposalKind.SUGGESTED_FIREWALL_RULE,
                        severity = ioc.severity,
                        titleVi = "Đề xuất chặn IOC từ VPS SOC: $cleanVal",
                        reasonVi = "Phát hiện ${ioc.type.labelVi} nghi vấn trên ${ioc.siteCount} site mạng khác nhau.",
                        actionLabelVi = "Chặn ngay",
                        suggestedRule = AiSuggestedRule(
                            type = ioc.type,
                            value = cleanVal,
                            reason = "IOC từ VPS SOC (${ioc.siteCount} site)"
                        ),
                        createdAtMs = ctx.nowMs
                    )
                )
            }
        }

        // 5D. Single Deduplicated ENABLE_VPN_SHIELD Proposal (never silently start VPN)
        val requiredVpn = state.neededVpnMode
        if (requiredVpn != null) {
            val vpnOn = repo.vpnRunning.value
            val curMode = repo.vpnMode.value
            val alreadySatisfied = vpnOn && (curMode == VpnInspectionMode.FULL_DPI || curMode == requiredVpn)
            if (!alreadySatisfied) {
                state.upsertProposal(
                    AiRepairProposal(
                        id = "",
                        dedupKey = "VPN_SHIELD:ENABLE",
                        profileId = ctx.profileId,
                        kind = AiProposalKind.ENABLE_VPN_SHIELD,
                        severity = AlertSeverity.HIGH,
                        titleVi = if (vpnOn) "Nâng Lá chắn VPN sang Full DPI" else "Bật Lá chắn VPN DPI để thực thi chặn",
                        reasonVi = if (vpnOn) {
                            "Đã lưu luật chặn IP/Cổng hoặc cần quay PCAP — chạm để chuyển sang chế độ Full DPI."
                        } else {
                            "Đã lưu cấu hình chặn/gói bảo vệ, nhưng Lá chắn VPN đang tắt — chạm 1 lần để bật bảo vệ."
                        },
                        actionLabelVi = if (vpnOn) "Bật Full DPI" else "Bật Lá chắn",
                        requiresBiometric = false,
                        isHighImpact = false,
                        targetMode = requiredVpn,
                        createdAtMs = ctx.nowMs
                    )
                )
            }
        }
    }

    private fun enableSafeShieldPack(state: CycleAccumulator, pack: ShieldPackId) {
        val repo = state.repo
        val ctx = state.ctx
        if (pack in repo.activeShieldPacks.value) return
        repo.setShieldPackEnabled(pack, true, expectedEpoch = ctx.profileEpoch)
        state.shieldNeedsRebuild = true
        state.recordAutoAction(
            AiAutoActionRecord(
                id = "",
                profileId = ctx.profileId,
                timestampMs = ctx.nowMs,
                source = "AI_AUTONOMOUS",
                titleVi = "Tự bật gói bảo vệ ${pack.labelVi}",
                detailVi = "Kích hoạt tự động khi phát hiện dấu hiệu đe dọa phù hợp.",
                verifiedOk = true,
                undoToken = "PACK_ENABLE:${pack.name}",
                undoPayload = pack.name
            )
        )
        state.requireVpn(VpnInspectionMode.DNS_GUARD)
    }

    private fun parseAppFirewallRuleSpec(rawPayload: String): Pair<RuleType, String>? {
        val clean = rawPayload.trim()
        if (clean.isEmpty()) return null
        val typePart = clean.substringBefore("::", "").trim().uppercase()
        val valPart = clean.substringAfter("::", "").trim()
        val (resolvedType, resolvedVal) = if (valPart.isNotEmpty() && typePart.isNotEmpty()) {
            val parsedType = when (typePart) {
                "BLOCK_DOMAIN" -> RuleType.BLOCK_DOMAIN
                "BLOCK_PORT" -> RuleType.BLOCK_PORT
                "BLOCK_IP" -> RuleType.BLOCK_IP
                else -> return null
            }
            parsedType to valPart
        } else {
            val inferredType = when {
                clean.toIntOrNull() != null -> RuleType.BLOCK_PORT
                PacketCodec.parseIpv4Bytes(clean.substringBefore('/')) != null || clean.contains(':') -> RuleType.BLOCK_IP
                else -> RuleType.BLOCK_DOMAIN
            }
            inferredType to clean
        }
        return resolvedType to resolvedVal
    }

    private fun containsProtectedPhonePort(
        portSpec: String,
        deepAudit: DeepSystemAuditReport?,
        reasonText: String
    ): Boolean {
        if (reasonText.contains("upnp", ignoreCase = true)) return true
        val upnpPorts = deepAudit?.upnpIgdReport?.portMappings
            ?.flatMap { listOf(it.internalPort, it.externalPort) }
            ?.toSet()
            .orEmpty()

        for (rawTok in portSpec.split(',', ';')) {
            val tok = rawTok.trim()
            if (tok.isEmpty()) continue
            if (tok.contains('-')) {
                val lo = tok.substringBefore('-').toIntOrNull() ?: continue
                val hi = tok.substringAfter('-').toIntOrNull() ?: continue
                if (PROTECTED_PHONE_LOCAL_PORTS.any { it in lo..hi }) return true
                if (upnpPorts.any { it in lo..hi }) return true
            } else {
                val p = tok.toIntOrNull() ?: continue
                if (p in PROTECTED_PHONE_LOCAL_PORTS || p in upnpPorts) return true
            }
        }
        return false
    }

    private fun isIntrinsicLocalAddress(rawTarget: String): Boolean {
        val host = extractHostOrIpToken(rawTarget)
        if (host.isEmpty()) return false
        if (PacketCodec.isPrivateOrLanIp(host) || isCgnatIpv4(host)) return true
        val low = host.lowercase()
        return low == "localhost" || low.endsWith(".local") || low.endsWith(".lan") || low.endsWith(".internal")
    }

    private fun extractHostOrIpToken(rawTarget: String): String {
        val clean = rawTarget.trim()
        if (clean.isEmpty()) return ""
        val withoutCidr = clean.substringBefore('/').trim()
        return when {
            withoutCidr.startsWith('[') -> withoutCidr.substringAfter('[').substringBefore(']').trim()
            withoutCidr.count { it == ':' } == 1 && !withoutCidr.contains("::") ->
                withoutCidr.substringBefore(':').trim()
            else -> withoutCidr
        }
    }

    private fun isCgnatIpv4(ip: String): Boolean {
        val bytes = PacketCodec.parseIpv4Bytes(ip) ?: return false
        val first = bytes[0].toInt() and 0xFF
        val second = bytes[1].toInt() and 0xFF
        return first == 100 && second in 64..127
    }

    private fun isIpInSubnet(ip: String, subnetCidr: String): Boolean {
        val cidr = subnetCidr.trim()
        if (!cidr.contains('/')) return false
        val netIp = cidr.substringBefore('/').trim()
        val prefix = cidr.substringAfter('/').trim().toIntOrNull() ?: return false
        if (prefix !in 8..32) return false
        val ipBytes = PacketCodec.parseIpv4Bytes(ip) ?: return false
        val netBytes = PacketCodec.parseIpv4Bytes(netIp) ?: return false
        val ipInt = ipv4ToInt(ipBytes)
        val netInt = ipv4ToInt(netBytes)
        val mask = if (prefix == 32) -1 else (-1 shl (32 - prefix))
        return (ipInt and mask) == (netInt and mask)
    }

    private fun ipv4ToInt(b: ByteArray): Int =
        ((b[0].toInt() and 0xFF) shl 24) or
            ((b[1].toInt() and 0xFF) shl 16) or
            ((b[2].toInt() and 0xFF) shl 8) or
            (b[3].toInt() and 0xFF)

    private fun extractEffectiveRouterPort(router: RouterProfile): Int {
        val urlPort = runCatching { URI(router.urlOrHost.trim()).port }.getOrDefault(-1)
        return when {
            urlPort > 0 -> urlPort
            router.port > 0 -> router.port
            else -> 443
        }
    }

    private fun inferFallbackSeverity(
        correlation: CorrelationReport,
        wan: WanTelemetry,
        alerts: List<SecurityAlert>
    ): AlertSeverity = when {
        !wan.dnsIntegrityOk ||
            correlation.evilTwinCount > 0 ||
            correlation.findings.any { it.severity == AlertSeverity.CRITICAL } ||
            alerts.any { !it.acknowledged && it.severity == AlertSeverity.CRITICAL } -> AlertSeverity.CRITICAL
        correlation.findings.any { it.severity == AlertSeverity.HIGH } ||
            alerts.any { !it.acknowledged && it.severity == AlertSeverity.HIGH } -> AlertSeverity.HIGH
        correlation.findings.isNotEmpty() -> AlertSeverity.WARNING
        else -> AlertSeverity.INFO
    }

    private fun buildTriggerReason(trigger: TriggerSource, correlation: CorrelationReport): String = when {
        correlation.findings.any { it.severity == AlertSeverity.CRITICAL } || correlation.evilTwinCount > 0 ->
            "Phát hiện sự cố CRITICAL / Evil Twin (${trigger.name})"
        trigger == TriggerSource.FOREGROUND_STARTUP -> "Kiểm tra tự động khi mở ứng dụng"
        trigger == TriggerSource.NETWORK_SWITCH -> "Vừa chuyển sang mạng mới"
        trigger == TriggerSource.MANUAL_AUTOPILOT -> "Người dùng yêu cầu AI kiểm tra ngay"
        else -> "Quét quan sát tự động định kỳ toàn mạng"
    }

    private inline fun <T> runCatchingNonCancel(block: () -> T): Result<T> = try {
        Result.success(block())
    } catch (e: CancellationException) {
        throw e
    } catch (e: Throwable) {
        Result.failure(e)
    }

    private const val PROPOSAL_WINDOW_MS = 24L * 3_600_000L
}
