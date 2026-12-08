package com.lanwan.sentinel.ui.coordinators

import com.lanwan.sentinel.data.SentinelRepository
import com.lanwan.sentinel.engine.ai.AiNetworkAnalyzer
import com.lanwan.sentinel.engine.lan.DeepNetworkForensicsEngine
import com.lanwan.sentinel.engine.mgmt.MikroTikRestClient
import com.lanwan.sentinel.engine.wan.WanMonitorEngine
import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.MainViewModel

/**
 * Closed-loop Stage 3 post-fix verifier & automatic rollback engine (**Important #3**):
 * - Verifies DPI/firewall rules (including `APP_FIREWALL_RULE` & `BLOCK_FIREWALL`) with `AUTO_ROLLBACK_FIREWALL_RULE`
 * - Verifies DNS integrity after `MIKROTIK_DNS_HARDEN` with profile-scoped `AUTO_ROLLBACK_ROUTER_DNS` (**Important #1**)
 * - Re-probes gateway ports and MikroTik REST snapshots with explicit `networkProfileId`
 * - Verifies mutating `AI_MODEL_*` actions ONLY (never read-only `INSPECT`/`TEST`) with `AUTO_ROLLBACK_AI_MODEL`
 * - Verifies app-control state (`APP_CONTROL` + `APP_VPN_CONTROL`/`APP_DLP_THRESHOLD`/`APP_AUTO_PROFILE_SWITCH`) with `AUTO_ROLLBACK_APP_CONTROL`
 */
internal class AiStage3Verifier(
    private val repo: SentinelRepository,
    private val routerOps: RouterOpsController,
    private val toolbox: ToolboxDiagnosticsController,
    private val recordAiAudit: (
        subsystem: AiCommandSubsystem,
        commandName: String,
        targetLabel: String,
        summary: String,
        success: Boolean,
        riskLevel: CommandRiskLevel,
        autoExecuted: Boolean,
        requiresConfirm: Boolean,
        rollbackHint: String,
        undoToken: String,
        durationMs: Long,
        epoch: Long?
    ) -> Unit,
    private val performRollbackByUndoToken: suspend (token: String, fallbackLabel: String) -> Pair<Boolean, String>,
    private val aiProviderTester: suspend (AiProviderConfig) -> AiNetworkAnalyzer.AiCallResult = { cfg ->
        AiNetworkAnalyzer.testProviderConnection(cfg)
    }
) {
    suspend fun verifyPostFix(
        sweep: NetworkSweepOrchestrator.UnifiedSweepResult,
        appliedRules: List<AiSuggestedRule>,
        succeededActions: List<AiRouterAction>,
        succeededAppCmds: List<AiAppCommand>,
        toolsLog: List<AiToolExecutionRecord>,
        prevRouterDnsServers: String?,
        startedAtMs: Long,
        autoFixedLog: List<String>
    ): List<String> {
        val out = mutableListOf<String>()
        val epoch = sweep.epoch
        val ranAiModelMutation = toolsLog.any {
            it.success && it.toolName in MUTATING_AI_MODEL_TOOLS
        } || succeededAppCmds.any {
            it.target in MUTATING_AI_MODEL_TARGETS
        }
        val ranAppStateMutation = toolsLog.any {
            it.success && (it.toolName.startsWith("APP_") || it.toolName == "BLOCK_FIREWALL")
        } || succeededAppCmds.isNotEmpty()

        if ((autoFixedLog.isEmpty() && !ranAiModelMutation && !ranAppStateMutation) || epoch != repo.currentProfileEpoch()) {
            return out
        }

        val executedTargets = succeededActions.map { it.target }.toSet()

        // 1. Firewall / DPI rule verification + rollback
        if (appliedRules.isNotEmpty() ||
            RouterCommandTarget.LOCAL_DPI_RULE in executedTargets ||
            succeededAppCmds.any { it.target == AiAppCommandTarget.APP_FIREWALL_RULE } ||
            toolsLog.any { it.success && it.toolName == "BLOCK_FIREWALL" }
        ) {
            val activeValues = repo.rules.value.filter { it.enabled }.map { it.value.lowercase() }.toSet()
            val expectedRuleValues = buildSet {
                appliedRules.forEach { add(it.value.trim().lowercase()) }
                succeededActions.filter { it.target == RouterCommandTarget.LOCAL_DPI_RULE }
                    .forEach { add(it.payload.trim().lowercase()) }
                succeededAppCmds.filter {
                    it.target == AiAppCommandTarget.APP_FIREWALL_RULE &&
                        !it.action.equals("TOGGLE", true) && !it.action.equals("DISABLE", true)
                }.forEach {
                    add(it.payload.trim().substringAfter("::", it.payload.trim()).trim().lowercase())
                }
                toolsLog.filter { it.success && it.toolName == "BLOCK_FIREWALL" }
                    .forEach { rec ->
                        val parts = rec.target.trim().split(Regex("\\s+"))
                        val ruleVal = if (parts.size >= 2) parts[1] else rec.target.trim()
                        if (ruleVal.isNotBlank()) add(ruleVal.lowercase())
                    }
            }.filter { it.isNotBlank() }

            val missingRules = expectedRuleValues.filter { it !in activeValues }
            if (missingRules.isNotEmpty()) {
                var rolledBackCount = 0
                for (missingVal in missingRules) {
                    val ruleAudit = MainViewModel.findFirewallRuleAuditForRollback(repo.aiCommandAuditLogs.value, missingVal, startedAtMs)
                    if (ruleAudit != null) {
                        val (rbOk, _) = performRollbackByUndoToken(ruleAudit.undoToken, "")
                        if (rbOk) {
                            repo.markAiCommandAuditUndone(ruleAudit.id, expectedEpoch = epoch)
                            rolledBackCount++
                        }
                        recordAiAudit(
                            AiCommandSubsystem.SECURITY_VPN,
                            "AUTO_ROLLBACK_FIREWALL_RULE",
                            missingVal,
                            "Kiểm chứng luật DPI '$missingVal' không hoạt động sau áp dụng — ${if (rbOk) "đã tự động hoàn tác" else "hoàn tác thất bại"}",
                            rbOk,
                            CommandRiskLevel.SAFE,
                            true,
                            false,
                            "",
                            "",
                            0L,
                            epoch
                        )
                    }
                }
                out += "✗ Phát hiện ${missingRules.size} luật DPI chưa kích hoạt đúng (${missingRules.joinToString()}) — đã tự động hoàn tác $rolledBackCount mục"
            } else if (expectedRuleValues.isNotEmpty()) {
                out += "Đã xác nhận ${expectedRuleValues.size} luật chặn DPI đang hoạt động trong bộ lọc tường lửa (tổng ${activeValues.size} luật bật)"
            }
        }

        // 2. DNS integrity verification + rollback (profile-scoped TLS TOFU)
        val primaryRouter = sweep.primaryRouter
        val routerProfileId = primaryRouter?.networkProfileId?.takeIf { it.isNotBlank() }
            ?: repo.activeProfileId.value.ifBlank { "default" }
        if (RouterCommandTarget.MIKROTIK_DNS_HARDEN in executedTargets) {
            val (reDnsOk, reDnsNote) = WanMonitorEngine.verifyDnsIntegrity(sweep.snap.dnsServers.firstOrNull())
            if (!reDnsOk && prevRouterDnsServers != null && primaryRouter != null && primaryRouter.connectorType == RouterConnectorType.MIKROTIK_REST_HTTPS) {
                val rbRes = MikroTikRestClient.configureSecureDns(
                    baseUrl = primaryRouter.urlOrHost,
                    username = primaryRouter.username,
                    password = primaryRouter.password,
                    serversCsv = prevRouterDnsServers,
                    allowSelfSignedLan = primaryRouter.allowSelfSignedLan,
                    allowRemoteRequests = null,
                    pinnedCertSha256 = primaryRouter.pinnedCertSha256,
                    networkProfileId = routerProfileId
                )
                val rbOk = rbRes.isSuccess
                val rbSummary = if (rbOk) {
                    "✗ Kiểm chứng DNS sau tối ưu thất bại ($reDnsNote) — Đã tự động hoàn tác DNS Router về '${prevRouterDnsServers.ifBlank { "ISP mặc định" }}'"
                } else {
                    "✗ Kiểm chứng DNS thất bại ($reDnsNote) — Tự động hoàn tác DNS thất bại: ${rbRes.exceptionOrNull()?.message}"
                }
                recordAiAudit(
                    AiCommandSubsystem.MODEM_ROUTER, "AUTO_ROLLBACK_ROUTER_DNS", prevRouterDnsServers.ifBlank { "default" },
                    rbSummary, rbOk, CommandRiskLevel.MODERATE, true, false, "", "", 0L, epoch
                )
                repo.addRouterExecutionLog(
                    routerName = primaryRouter.name,
                    commandSummary = "[AUTO-ROLLBACK] Khôi phục DNS Router",
                    success = rbOk,
                    output = rbSummary,
                    expectedEpoch = epoch
                )
                out += rbSummary
            } else {
                out += if (reDnsOk) "Kiểm chứng lại DNS sau tối ưu: Thông suốt ($reDnsNote)"
                else "✗ Kiểm chứng lại DNS sau tối ưu thất bại: $reDnsNote"
            }
        }

        // 3. Router service/port verification + MikroTik REST snapshot re-fetch
        val touchedRouterPorts = executedTargets.any {
            it == RouterCommandTarget.MIKROTIK_DISABLE_SERVICE ||
                it == RouterCommandTarget.MIKROTIK_FIREWALL_DROP_PORT ||
                it == RouterCommandTarget.MIKROTIK_BLOCK_IP
        }
        val mutatedViaMikroTikRest = primaryRouter != null &&
            primaryRouter.connectorType == RouterConnectorType.MIKROTIK_REST_HTTPS &&
            succeededActions.any { it.target != RouterCommandTarget.LOCAL_DPI_RULE }
        val reprobedGateway = if (touchedRouterPorts && sweep.snap.gatewayIp.isNotBlank() && !sweep.snap.transportType.equals("CELLULAR", ignoreCase = true)) {
            DeepNetworkForensicsEngine.probeGatewayHardwareSignature(sweep.snap.gatewayIp)
        } else null
        var postMikroTikSnap: MikroTikRestSnapshot? = null
        val mkRouter = primaryRouter?.takeIf { mutatedViaMikroTikRest }
        if (mkRouter != null) {
            MainViewModel.runSuspendCatching {
                val postMk = MikroTikRestClient.fetchRouterSnapshot(
                    baseUrl = mkRouter.urlOrHost,
                    username = mkRouter.username,
                    password = mkRouter.password,
                    allowSelfSignedLan = mkRouter.allowSelfSignedLan,
                    pinnedCertSha256 = mkRouter.pinnedCertSha256,
                    networkProfileId = routerProfileId
                )
                postMikroTikSnap = postMk
                if (postMk.error == null && epoch == repo.currentProfileEpoch()) {
                    routerOps.updateMikroTikRestSnapshotFromVerification(postMk)
                    repo.updateMikroTikRestSnapshot(postMk, expectedEpoch = epoch)
                }
            }
        }
        if (touchedRouterPorts || mutatedViaMikroTikRest) {
            out += MainViewModel.evaluateRouterPostFixVerification(
                succeededActions = succeededActions,
                reprobedGateway = reprobedGateway,
                postMikroTikSnap = postMikroTikSnap,
                routerMutatedViaMikroTikRest = mutatedViaMikroTikRest
            )
        }

        // 4. AI Model verification + AUTO_ROLLBACK_AI_MODEL
        if (ranAiModelMutation && repo.aiConfig.value.isConfigured) {
            val postAiCfg = repo.aiConfig.value
            val modelTest = aiProviderTester(postAiCfg)
            if (modelTest.success) {
                out += "Kiểm chứng lại Model AI (${postAiCfg.selectedModel}): Sẵn sàng (${modelTest.latencyMs}ms)"
            } else {
                val modelAudits = repo.aiCommandAuditLogs.value.filter {
                    it.timestampMs >= startedAtMs &&
                        !it.undone &&
                        it.subsystem == AiCommandSubsystem.AI_MODEL &&
                        it.undoToken.isNotBlank()
                }
                if (modelAudits.isNotEmpty()) {
                    var rolledBackCount = 0
                    var lastRbMsg = ""
                    for (modelAudit in modelAudits) {
                        val (rbOk, rbMsg) = performRollbackByUndoToken(modelAudit.undoToken, "")
                        lastRbMsg = rbMsg
                        if (rbOk) {
                            repo.markAiCommandAuditUndone(modelAudit.id, expectedEpoch = epoch)
                            rolledBackCount++
                        }
                    }
                    val rbSummary = "✗ Kiểm chứng Model AI (${postAiCfg.selectedModel}) thất bại (${modelTest.error}) — Tự động hoàn tác $rolledBackCount/${modelAudits.size} bước: $lastRbMsg"
                    recordAiAudit(
                        AiCommandSubsystem.AI_MODEL, "AUTO_ROLLBACK_AI_MODEL", postAiCfg.selectedModel,
                        rbSummary, rolledBackCount > 0, CommandRiskLevel.SAFE, true, false, "", "", 0L, epoch
                    )
                    out += rbSummary
                } else {
                    out += "✗ Kiểm chứng Model AI (${postAiCfg.selectedModel}) thất bại: ${modelTest.error ?: "Cần kiểm tra lại"}"
                }
            }
        }

        // 5. App-control verification + AUTO_ROLLBACK_APP_CONTROL
        if (ranAppStateMutation) {
            val failedAppCmds = succeededAppCmds.filter { cmd ->
                (cmd.target.subsystem == AiCommandSubsystem.APP_CONTROL || cmd.target in EXTRA_VERIFIED_APP_TARGETS) &&
                    !toolbox.verifyServiceControlPostState(cmd)
            }
            for (failedCmd in failedAppCmds) {
                val appAudit = repo.aiCommandAuditLogs.value.firstOrNull {
                    it.timestampMs >= startedAtMs &&
                        !it.undone &&
                        it.commandName == failedCmd.target.name &&
                        it.undoToken.isNotBlank()
                }
                if (appAudit != null) {
                    val (rbOk, rbMsg) = performRollbackByUndoToken(appAudit.undoToken, "")
                    if (rbOk) repo.markAiCommandAuditUndone(appAudit.id, expectedEpoch = epoch)
                    val rbSummary = "✗ Kiểm chứng ${failedCmd.target.name} không đạt — Tự động hoàn tác: $rbMsg"
                    recordAiAudit(
                        failedCmd.target.subsystem, "AUTO_ROLLBACK_APP_CONTROL", failedCmd.target.name,
                        rbSummary, rbOk, CommandRiskLevel.SAFE, true, false, "", "", 0L, epoch
                    )
                    out += rbSummary
                } else {
                    out += "✗ Kiểm chứng trạng thái ${failedCmd.target.name} chưa đạt sau khi thực thi"
                }
            }
            out += "Kiểm chứng trạng thái App: mode=${repo.appMode.value.name}, VPN=${repo.vpnRunning.value}, Watchdog=${repo.watchdogRunning.value}, Collector=${repo.collectorRunning.value}, AI-Observer=${repo.aiAutoObserver.value.enabled}, Profile=${repo.activeProfile()?.name ?: "-"}"
        }
        return out
    }

    companion object {
        private val MUTATING_AI_MODEL_TOOLS = setOf("AI_MODEL_SELECT", "AI_MODEL_AUTO_FALLBACK", "AI_MODEL_CONFIGURE")
        private val MUTATING_AI_MODEL_TARGETS = setOf(
            AiAppCommandTarget.AI_MODEL_SELECT,
            AiAppCommandTarget.AI_MODEL_AUTO_FALLBACK,
            AiAppCommandTarget.AI_MODEL_CONFIGURE
        )
        private val EXTRA_VERIFIED_APP_TARGETS = setOf(
            AiAppCommandTarget.APP_VPN_CONTROL,
            AiAppCommandTarget.APP_DLP_THRESHOLD,
            AiAppCommandTarget.APP_AUTO_PROFILE_SWITCH
        )
    }
}
