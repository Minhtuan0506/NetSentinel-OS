package com.lanwan.sentinel.ui.coordinators

import com.lanwan.sentinel.data.SecurityConfigValidator
import com.lanwan.sentinel.data.SentinelRepository
import com.lanwan.sentinel.engine.ai.*
import com.lanwan.sentinel.engine.lan.*
import com.lanwan.sentinel.engine.mgmt.MikroTikRestClient
import com.lanwan.sentinel.engine.mgmt.RouterAutomationEngine
import com.lanwan.sentinel.engine.mgmt.WakeOnLanSender
import com.lanwan.sentinel.engine.mgmt.WebViewAiBridge
import com.lanwan.sentinel.engine.soc.AutomationPlaybookEngine
import com.lanwan.sentinel.engine.soc.BackgroundWatchdogService
import com.lanwan.sentinel.engine.wan.DnsWhoisSubnetTools
import com.lanwan.sentinel.engine.wan.WanMonitorEngine
import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.MainViewModel
import com.lanwan.sentinel.ui.isOrContainsJob
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.*
import java.util.UUID

/**
 * Single policy-enforced AI Command OS dispatcher:
 * - Strictly enforces `aiAutoFixSafeEnabled` across Autopilot, ReAct Live Tools, and Browser AI (**Important #10**)
 * - Dispatches all 40 unified live tools including `PLAYBOOK_LIST` and `PLAYBOOK_MANAGE`
 * - Streams tokens into [streamingAiText] via [AiNetworkAnalyzer.streamAnalyzeWithFailover]
 */
class AiCommandOsDispatcher(
    private val repo: SentinelRepository,
    private val scope: CoroutineScope,
    private val profileCoordinator: ProfileLifecycleCoordinator,
    private val networkSweep: NetworkSweepOrchestrator,
    private val routerOps: RouterOpsController,
    private val toolbox: ToolboxDiagnosticsController,
    private val fleetSync: FleetSyncOtaController,
    private val recomputeCorrelationOffMain: suspend (Long) -> CorrelationReport = { ep ->
        withContext(Dispatchers.Default) { repo.recomputeCorrelation(expectedEpoch = ep) }
    },
    private val emitUiEvent: (AiUiEvent) -> Unit = {},
    private val postToast: (String) -> Unit = {},
    private val postAlertNotif: (title: String, body: String, notifId: Int, epoch: Long) -> Unit = { _, _, _, _ -> },
    private val networkSnapshotProvider: suspend () -> LocalNetworkSnapshot = { repo.localNetwork.value },
    private val kernelProbe: suspend () -> PrivilegedKernelReport = { PrivilegedKernelReport() },
    private val onNotifyVpnRulesChanged: () -> Unit = {},
    private val webAdminAnalyzer: suspend (AiProviderConfig, WebPageSnapshot, String, String, AiAdvancedSettings, (String, String, String) -> Unit) -> AiNetworkAnalyzer.AiCallResult = { cfg, page, netCtx, goal, adv, onSw ->
        AiNetworkAnalyzer.analyzeWebAdminPage(cfg, page, netCtx, goal, adv, onSw)
    },
    private val streamAnalyzer: suspend (AiHubConfig, String, String, (String) -> Unit, () -> Unit) -> AiNetworkAnalyzer.AiStreamOutcome = { hub, sys, usr, onTok, onReset ->
        AiNetworkAnalyzer.streamAnalyzeWithFailover(hubConfig = hub, systemPrompt = sys, userPrompt = usr, onToken = onTok, onFailoverReset = onReset)
    },
    private val onBrowserAssistFinished: () -> Unit = {}
) {
    private data class AiConfigSnapshot(val profileId: String, val sessionId: String, val aiConfig: AiProviderConfig, val advancedSettings: AiAdvancedSettings)

    private val _aiBusy = MutableStateFlow(false)
    val aiBusy: StateFlow<Boolean> = _aiBusy.asStateFlow()
    private val _aiStatusNote = MutableStateFlow("")
    val aiStatusNote: StateFlow<String> = _aiStatusNote.asStateFlow()
    private val _appCommandBusy = MutableStateFlow(false)
    val appCommandBusy: StateFlow<Boolean> = _appCommandBusy.asStateFlow()
    private val _browserAiBusy = MutableStateFlow(false)
    val browserAiBusy: StateFlow<Boolean> = _browserAiBusy.asStateFlow()
    private val _browserAiReply = MutableStateFlow("")
    val browserAiReply: StateFlow<String> = _browserAiReply.asStateFlow()
    private val _browserWebActions = MutableStateFlow<List<WebDomAction>>(emptyList())
    val browserWebActions: StateFlow<List<WebDomAction>> = _browserWebActions.asStateFlow()
    private val _browserRouterActions = MutableStateFlow<List<AiRouterAction>>(emptyList())
    val browserRouterActions: StateFlow<List<AiRouterAction>> = _browserRouterActions.asStateFlow()
    private val _browserLastSnapshot = MutableStateFlow<WebPageSnapshot?>(null)
    val browserLastSnapshot: StateFlow<WebPageSnapshot?> = _browserLastSnapshot.asStateFlow()
    private val _liveAiToolEvents = MutableStateFlow<List<AiToolExecutionRecord>>(emptyList())
    val liveAiToolEvents: StateFlow<List<AiToolExecutionRecord>> = _liveAiToolEvents.asStateFlow()
    private val _streamingAiText = MutableStateFlow("")
    val streamingAiText: StateFlow<String> = _streamingAiText.asStateFlow()

    val aiHubConfig: StateFlow<AiHubConfig> = repo.aiHubConfig
    val playbooks: StateFlow<List<AutomationPlaybook>> = repo.playbooks
    val playbookRuns: StateFlow<List<PlaybookRunRecord>> = repo.playbookRuns

    private val aiConfigSnapshots = MainViewModel.BoundedLruMap<String, AiConfigSnapshot>(maxEntries = 64)
    private var aiAnalysisJob: Job? = null
    private var browserAiJob: Job? = null
    private var appCommandJob: Job? = null
    private var appCommandAiJob: Job? = null

    fun setAiStatusNote(note: String) { _aiStatusNote.value = note }
    fun setBrowserReply(reply: String) { _browserAiReply.value = reply }

    fun cancelForProfileTransition(callerJob: Job?, cancelFullSweep: Boolean) {
        if (!aiAnalysisJob.isOrContainsJob(callerJob)) { aiAnalysisJob?.cancel(); aiAnalysisJob = null }
        if (!browserAiJob.isOrContainsJob(callerJob)) { browserAiJob = null; _browserAiBusy.value = false }
        if (!appCommandJob.isOrContainsJob(callerJob)) { appCommandJob?.cancel(); appCommandJob = null; appCommandAiJob = null; _appCommandBusy.value = false }
        val sweepJob = networkSweep.getFullSweepJobRef()
        if (sweepJob?.isActive != true && aiAnalysisJob?.isActive != true && appCommandAiJob?.isActive != true) _aiBusy.value = false
        _aiStatusNote.value = ""
        if (cancelFullSweep && !sweepJob.isOrContainsJob(callerJob)) _liveAiToolEvents.value = emptyList()
        _browserAiReply.value = ""; _browserWebActions.value = emptyList(); _browserRouterActions.value = emptyList()
        _browserLastSnapshot.value = null; _streamingAiText.value = ""
    }

    fun onCleared() { aiAnalysisJob?.cancel(); browserAiJob?.cancel(); appCommandJob?.cancel() }

    fun saveAiHubConfig(config: AiHubConfig): Boolean = repo.updateAiHubConfig(config).also { saved ->
        postToast(if (saved) "Đã lưu cấu hình AI Hub (${config.slots.size} provider)" else "Lỗi lưu AI Hub vào Keystore")
    }

    fun saveAiProviderSettings(baseUrl: String, apiKey: String, selectedModel: String): Boolean {
        val check = SecurityConfigValidator.validateAiProvider(baseUrl, apiKey, selectedModel)
        if (!check.ok) { _aiStatusNote.value = check.error; postToast(check.error); return false }
        val saved = repo.updateAiConfig(repo.aiConfig.value.copy(baseUrl = SecurityConfigValidator.normalizeBaseUrl(baseUrl), apiKey = apiKey.trim(), selectedModel = selectedModel.trim()))
        if (!saved) { _aiStatusNote.value = "Lỗi lưu Keystore AI"; postToast("Lỗi lưu Keystore AI"); return false }
        _aiStatusNote.value = "Đã lưu cấu hình AI vào Android Keystore"; postToast("Đã lưu cấu hình AI"); return true
    }

    fun scanAiModelsFromApi(baseUrl: String, apiKey: String) {
        if (_aiBusy.value) return
        val hadKey = repo.aiConfig.value.apiKey.isNotBlank()
        val newJob = scope.launch(start = CoroutineStart.LAZY) {
            _aiBusy.value = true
            try {
                AiNetworkAnalyzer.fetchAvailableModels(baseUrl, apiKey).fold(
                    onSuccess = { models ->
                        val curr = repo.aiConfig.value
                        if (hadKey && !MainViewModel.canCommitPostAwaitAiConfig(curr)) return@fold
                        val chosen = if (curr.selectedModel in models) curr.selectedModel else models.firstOrNull().orEmpty()
                        repo.updateAiConfig(curr.copy(baseUrl = SecurityConfigValidator.normalizeBaseUrl(baseUrl), apiKey = apiKey.trim(), availableModels = models, selectedModel = chosen, lastTestedMs = System.currentTimeMillis(), lastTestStatus = "Quét ${models.size} model"))
                        _aiStatusNote.value = "Tìm thấy ${models.size} model (${chosen.ifBlank { "-" }})"; postToast("Đã quét ${models.size} model AI!")
                    },
                    onFailure = { _aiStatusNote.value = "Lỗi quét model: ${it.message}"; postToast("Lỗi quét: ${it.message}") }
                )
            } finally { if (aiAnalysisJob === currentCoroutineContext()[Job]) _aiBusy.value = false }
        }
        aiAnalysisJob?.cancel(); aiAnalysisJob = newJob; newJob.start()
    }

    fun testAiProvider(baseUrl: String, apiKey: String, selectedModel: String) {
        if (_aiBusy.value || !saveAiProviderSettings(baseUrl, apiKey, selectedModel)) return
        val newJob = scope.launch(start = CoroutineStart.LAZY) {
            _aiBusy.value = true
            try {
                val cfg = repo.aiConfig.value; val res = AiNetworkAnalyzer.testProviderConnection(cfg); val latest = repo.aiConfig.value
                if (res.success) {
                    val models = AiNetworkAnalyzer.fetchAvailableModels(cfg.baseUrl, cfg.apiKey).getOrDefault(latest.availableModels)
                    val lat2 = repo.aiConfig.value
                    if (MainViewModel.canCommitPostAwaitAiConfig(lat2)) {
                        repo.updateAiConfig(lat2.copy(availableModels = models, selectedModel = res.modelUsed.ifBlank { lat2.selectedModel }, lastTestedMs = System.currentTimeMillis(), lastTestStatus = "OK (${res.latencyMs}ms)"))
                    }
                    _aiStatusNote.value = res.content; postToast("AI Provider OK (${res.latencyMs}ms)")
                } else {
                    if (MainViewModel.canCommitPostAwaitAiConfig(latest)) repo.updateAiConfig(latest.copy(lastTestedMs = System.currentTimeMillis(), lastTestStatus = "Lỗi: ${res.error}"))
                    _aiStatusNote.value = "Kiểm tra thất bại: ${res.error}"; postToast("Lỗi kiểm tra AI: ${res.error}")
                }
            } finally { if (aiAnalysisJob === currentCoroutineContext()[Job]) _aiBusy.value = false }
        }
        aiAnalysisJob?.cancel(); aiAnalysisJob = newJob; newJob.start()
    }

    suspend fun streamAiAnalysis(userPrompt: String, systemPrompt: String = "Bạn là chuyên gia an ninh mạng NetSentinel OS."): AiNetworkAnalyzer.AiStreamOutcome {
        _streamingAiText.value = ""
        val sb = StringBuilder()
        return streamAnalyzer(repo.aiHubConfig.value, systemPrompt, userPrompt, { tok -> sb.append(tok); _streamingAiText.value = sb.toString() }, { sb.clear(); _streamingAiText.value = "" })
    }

    fun runAiNetworkAnalysis(mode: AiAnalysisMode, customQuestion: String = "") {
        if (_aiBusy.value) return
        val cfg = repo.aiConfig.value; val hub = repo.aiHubConfig.value
        val hasHubSlot = hub.slots.any { it.enabled && it.apiKey.isNotBlank() && it.baseUrl.isNotBlank() }
        if (!cfg.isConfigured && !hasHubSlot) { postToast("Chưa cấu hình API Key trong Cài đặt"); return }
        val newJob = profileCoordinator.launchProfileJob(CoroutineStart.LAZY) { epoch ->
            _aiBusy.value = true; _streamingAiText.value = ""
            try {
                val snapshot = buildRedactedSnapshotAsync(epoch)
                if (epoch != repo.currentProfileEpoch()) return@launchProfileJob
                val userLabel = if (customQuestion.isNotBlank()) "[${mode.labelVi}] $customQuestion" else "Phân tích mạng: ${mode.labelVi}"
                repo.appendAiMessage("user", userLabel, mode.labelVi, expectedEpoch = epoch)
                val res = if (hasHubSlot) {
                    val sr = streamAiAnalysis("[${mode.labelVi}] ${customQuestion.ifBlank { mode.subtitleVi }}\n\n$snapshot")
                    if (sr.success) AiNetworkAnalyzer.AiCallResult(
                        success = true, content = sr.content, modelUsed = sr.usedModel, latencyMs = sr.latencyMs,
                        suggestedRules = AiNetworkAnalyzer.extractSuggestedRules(sr.content),
                        suggestedRouterActions = RouterAutomationEngine.extractRouterActions(sr.content).filter { it.riskLevel != CommandRiskLevel.BLOCKED },
                        suggestedAppCommands = AiCommandOsEngine.extractAppCommands(sr.content).filter { it.riskLevel != CommandRiskLevel.BLOCKED }
                    ) else AiNetworkAnalyzer.AiCallResult(false, "", error = sr.error)
                } else {
                    AiNetworkAnalyzer.analyzeSnapshot(cfg, mode, snapshot, repo.aiMessages.value, customQuestion, repo.aiAdvancedSettings.value, { o, n, r -> handleAiModelAutoSwitched(o, n, r, epoch) }, buildRedactedAppStateSummary())
                }
                if (epoch == repo.currentProfileEpoch()) {
                    if (res.success) {
                        val rid = repo.findMatchingRouterForCurrentNetwork()?.id.orEmpty()
                        val rActs = res.suggestedRouterActions.filter { it.riskLevel != CommandRiskLevel.BLOCKED }.map { stampRouterActionIdentity(it, epoch) }
                        val aCmds = res.suggestedAppCommands.filter { it.riskLevel != CommandRiskLevel.BLOCKED }.map { stampCommandIdentity(it, epoch, if (it.target in ROUTER_HIGH_RISK_TARGETS) rid else "") }
                        val cleanTxt = AiUserReportParser.stripAllControlTags(res.content).ifBlank { res.content }
                        _streamingAiText.value = cleanTxt
                        repo.appendAiMessage("assistant", cleanTxt, "${mode.labelVi} • ${res.latencyMs}ms", res.modelUsed, res.suggestedRules, rActs, aCmds, epoch)
                        _aiStatusNote.value = "Phân tích xong (${res.latencyMs}ms • ${res.modelUsed})"
                    } else {
                        repo.appendAiMessage("assistant", "⚠ Không thể phân tích AI: ${res.error}", "Lỗi API", expectedEpoch = epoch)
                        _aiStatusNote.value = "Lỗi AI: ${res.error}"
                    }
                }
            } finally { if (aiAnalysisJob === currentCoroutineContext()[Job]) _aiBusy.value = false }
        }
        aiAnalysisJob?.cancel(); aiAnalysisJob = newJob; newJob.start()
    }

    /** Important #10: Strictly enforces `aiAutoFixSafeEnabled` before allowing ANY auto-execution. */
    fun runBrowserAiAssist(snapshot: WebPageSnapshot, userGoal: String, @Suppress("UNUSED_PARAMETER") onAutoDriveWebActions: (List<WebDomAction>) -> Unit = {}) {
        if (_browserAiBusy.value) return
        val cfg = repo.aiConfig.value
        if (!cfg.isConfigured) { postToast("Hãy nhập API Key AI trước!"); return }
        val newJob = profileCoordinator.launchProfileJob(CoroutineStart.LAZY) { epoch ->
            _browserAiBusy.value = true; _browserLastSnapshot.value = snapshot
            try {
                val netCtx = buildRedactedSnapshotAsync(epoch)
                if (epoch != repo.currentProfileEpoch()) return@launchProfileJob
                val adv = repo.aiAdvancedSettings.value
                val autoFixOn = repo.aiAutoObserver.value.aiAutoFixSafeEnabled
                val effectiveAuthority = if (!autoFixOn) AiAuthorityLevel.ADVISORY_ONLY else adv.authorityLevel
                val res = webAdminAnalyzer(cfg, snapshot, netCtx, userGoal, adv) { o, n, r -> handleAiModelAutoSwitched(o, n, r, epoch) }
                if (epoch != repo.currentProfileEpoch()) return@launchProfileJob
                if (res.success) {
                    val rid = repo.findMatchingRouterForCurrentNetwork()?.id.orEmpty()
                    val allowWeb = res.suggestedWebActions.filter { WebViewAiBridge.isAllowlistedWebAction(it, snapshot.url) }
                    _browserAiReply.value = AiUserReportParser.stripAllControlTags(res.content)
                    _browserWebActions.value = allowWeb
                    _browserRouterActions.value = res.suggestedRouterActions.filter { it.riskLevel != CommandRiskLevel.BLOCKED }.map { stampRouterActionIdentity(it, epoch) }
                    if (res.suggestedAppCommands.isNotEmpty() || AiCommandOsEngine.extractAppCommands(res.content).isNotEmpty()) {
                        val (autoRaw, confirmRaw) = AiCommandOsEngine.splitAppCommandsByAuthority(res.content, effectiveAuthority)
                        confirmRaw.map { stampCommandIdentity(it, epoch, if (it.target in ROUTER_HIGH_RISK_TARGETS) rid else "") }
                            .filter { it.requiresExplicitConfirm }.forEach { repo.enqueuePendingHighRiskCommand(it, expectedEpoch = epoch) }
                        if (effectiveAuthority != AiAuthorityLevel.ADVISORY_ONLY) {
                            autoRaw.map { stampCommandIdentity(it, epoch, if (it.target in ROUTER_HIGH_RISK_TARGETS) rid else "") }
                                .forEach { executeAiAppCommandInternal(it, epoch, autoExecuted = true) }
                        }
                    }
                    postToast("AI đã đọc xong trang (${res.latencyMs}ms • ${allowWeb.size} thao tác)")
                } else { _browserAiReply.value = "Lỗi gọi AI: ${res.error}"; postToast("Lỗi AI Trình duyệt: ${res.error}") }
            } finally { if (browserAiJob === currentCoroutineContext()[Job]) _browserAiBusy.value = false; onBrowserAssistFinished() }
        }
        browserAiJob?.cancel(); browserAiJob = newJob; newJob.start()
    }

    fun runAiAutopilotRequest(userRequest: String) {
        if (networkSweep.fullSweepBusy.value) return
        val cleanReq = userRequest.trim().ifBlank { "Kiểm tra toàn bộ mạng, tìm lỗi và xử lý giúp tôi" }
        val newJob = scope.launch(start = CoroutineStart.LAZY) {
            val myJob = currentCoroutineContext()[Job]; val startedAtMs = System.currentTimeMillis()
            networkSweep.setFullSweepBusyForExternal(true); networkSweep.setAutopilotProgressForExternal(0.08f)
            try {
                val sweep = networkSweep.performUnified360Sweep(myJob, syncLatencyTargets = true, isAutopilot = true) ?: return@launch
                val epoch = sweep.epoch; val aiCfg = repo.aiConfig.value; val autoFixOn = repo.aiAutoObserver.value.aiAutoFixSafeEnabled
                if (!aiCfg.isConfigured) {
                    networkSweep.setAutopilotProgressForExternal(1f)
                    repo.updateFinalUserReport(stampUserReportIdentity(AiUserReportParser.buildLocalFallbackUserReport(cleanReq, repo.localNetwork.value, repo.wanTelemetry.value, repo.devices.value, repo.wifiScan.value, sweep.correlation, sweep.forensicsReport, sweep.meshReport, sweep.deepAuditReport, alerts = repo.alerts.value, activePacks = repo.activeShieldPacks.value), epoch), expectedEpoch = epoch)
                    networkSweep.setFullSweepStatusForExternal("Đã hoàn tất điều tra sâu trên máy"); postToast("Đã kiểm tra sâu toàn bộ mạng!"); return@launch
                }
                _aiBusy.value = true; _liveAiToolEvents.value = emptyList(); networkSweep.setAutopilotProgressForExternal(0.80f)
                val redacted = buildRedactedSnapshotAsync(epoch); val adv = repo.aiAdvancedSettings.value; val toolsLog = mutableListOf<AiToolExecutionRecord>()
                val aiRes = AiNetworkAnalyzer.runTwoPassDeepInvestigation(
                    aiCfg, redacted, cleanReq, autoFixOn, adv, { o, n, r -> handleAiModelAutoSwitched(o, n, r, epoch) },
                    buildRedactedAppStateSummary(), { executeAiLiveTool(it, epoch) }, { rec -> toolsLog += rec; _liveAiToolEvents.update { (it + rec).takeLast(64) } },
                    { repo.aiConfig.value to repo.aiAdvancedSettings.value }
                ) { st -> networkSweep.setFullSweepStatusForExternal(st); if (st.contains("Vòng 2")) networkSweep.setAutopilotProgressForExternal(0.89f) }
                if (epoch != repo.currentProfileEpoch()) return@launch
                if (aiRes.success) finalizeAutopilotInvestigation(cleanReq, aiRes, sweep, adv, autoFixOn, toolsLog, startedAtMs)
                else {
                    repo.updateFinalUserReport(stampUserReportIdentity(AiUserReportParser.buildLocalFallbackUserReport(cleanReq, repo.localNetwork.value, repo.wanTelemetry.value, repo.devices.value, repo.wifiScan.value, sweep.correlation, sweep.forensicsReport, sweep.meshReport, sweep.deepAuditReport, true, aiRes.error.orEmpty(), repo.alerts.value, repo.activeShieldPacks.value), epoch), expectedEpoch = epoch)
                    networkSweep.setFullSweepStatusForExternal("AI tạm lỗi (${aiRes.error})"); postToast("AI tạm lỗi: ${aiRes.error}")
                }
            } finally {
                if (networkSweep.getFullSweepJobRef() === currentCoroutineContext()[Job]) { networkSweep.clearLanScanningFlag(); _aiBusy.value = false; networkSweep.setFullSweepBusyForExternal(false) }
            }
        }
        networkSweep.getFullSweepJobRef()?.cancel(); networkSweep.setFullSweepJobRef(newJob); newJob.start()
    }

    private suspend fun finalizeAutopilotInvestigation(
        cleanReq: String, aiRes: AiNetworkAnalyzer.AiCallResult, sweep: NetworkSweepOrchestrator.UnifiedSweepResult,
        adv: AiAdvancedSettings, autoFixOn: Boolean, toolsLog: List<AiToolExecutionRecord>, startedAtMs: Long
    ) {
        val epoch = sweep.epoch; val autoLog = mutableListOf<String>(); val appliedRules = mutableListOf<AiSuggestedRule>()
        val succeededActions = mutableListOf<AiRouterAction>(); val succeededAppCmds = mutableListOf<AiAppCommand>()
        val rid = sweep.primaryRouter?.id.orEmpty(); val effAuth = if (!autoFixOn) AiAuthorityLevel.ADVISORY_ONLY else adv.authorityLevel
        val (autoRaw, remRaw) = AiUserReportParser.splitActionsByAuthority(aiRes.content, effAuth)
        val (autoAppRaw, confirmAppRaw) = AiCommandOsEngine.splitAppCommandsByAuthority(aiRes.content, effAuth)
        val autoActions = autoRaw.map { stampRouterActionIdentity(it, epoch) }; val autoAppCmds = autoAppRaw.map { stampCommandIdentity(it, epoch, if (it.target in ROUTER_HIGH_RISK_TARGETS) rid else "") }
        val pendingActions = remRaw.map { stampRouterActionIdentity(it, epoch) }.toMutableList(); val pendingRules = aiRes.suggestedRules.toMutableList()
        val pendingAppCmds = confirmAppRaw.map { stampCommandIdentity(it, epoch, if (it.target in ROUTER_HIGH_RISK_TARGETS) rid else "") }.also { l -> l.filter { it.requiresExplicitConfirm }.forEach { repo.enqueuePendingHighRiskCommand(it, expectedEpoch = epoch) } }.toMutableList()
        var prevRouterDns: String? = null

        if (effAuth != AiAuthorityLevel.ADVISORY_ONLY) {
            networkSweep.setAutopilotProgressForExternal(0.93f); pendingRules.clear()
            for (r in aiRes.suggestedRules) {
                if (repo.addFirewallRule(r.type, r.value, "[AI Tự xử lý] ${r.reason}", expectedEpoch = epoch)) {
                    appliedRules += r
                    val cid = repo.rules.value.firstOrNull { it.type == r.type && it.value.equals(r.value.trim(), true) }?.id.orEmpty()
                    autoLog += "Đã bật chặn ${r.value}"
                    recordAiAudit(AiCommandSubsystem.SECURITY_VPN, "APP_FIREWALL_RULE", "${r.type.name}:${r.value}", "Bật ${r.value}", true, autoExecuted = true, undoToken = if (cid.isNotBlank()) "APP_FIREWALL_RULE_ID:$cid" else "APP_FIREWALL_RULE:${r.value.trim()}", epoch = epoch)
                } else pendingRules += r
            }
            for (c in autoAppCmds) {
                if (epoch != repo.currentProfileEpoch()) break
                val (okApp, msgApp, _) = executeAiAppCommandInternal(c, epoch, true)
                if (okApp) { succeededAppCmds += c; autoLog += "Đã thực hiện: ${AiCommandOsEngine.toPlainVietnameseAppCommandLabel(c)} ($msgApp)" } else pendingAppCmds.add(0, c)
            }
            if (sweep.primaryRouter != null && autoActions.any { it.target != RouterCommandTarget.LOCAL_DPI_RULE }) routerOps.captureAutoBackup(sweep.primaryRouter, "Auto-Backup trước AI Autopilot", epoch)
            if (sweep.primaryRouter?.connectorType == RouterConnectorType.MIKROTIK_REST_HTTPS && autoActions.any { it.target == RouterCommandTarget.MIKROTIK_DNS_HARDEN }) {
                prevRouterDns = MikroTikRestClient.fetchDnsServers(sweep.primaryRouter.urlOrHost, sweep.primaryRouter.username, sweep.primaryRouter.password, sweep.primaryRouter.allowSelfSignedLan, sweep.primaryRouter.pinnedCertSha256).getOrNull()
            }
            for (act in autoActions) {
                if (epoch != repo.currentProfileEpoch() || !isValidCurrentExecutionIdentity(act)) { pendingActions.add(0, act); continue }
                if (act.target == RouterCommandTarget.LOCAL_DPI_RULE || sweep.primaryRouter != null) {
                    RouterAutomationEngine.executeAction(act, sweep.primaryRouter, onApplyLocalDpiRuleChecked = { t, v, d -> repo.addFirewallRule(t, v, d, expectedEpoch = epoch) }).fold(
                        onSuccess = { out -> succeededActions += act; val lbl = AiUserReportParser.toPlainVietnameseActionLabel(act); autoLog += "Đã thực hiện: $lbl"; repo.addRouterExecutionLog(sweep.primaryRouter?.name ?: "Tường lửa máy", "[AI ${effAuth.labelVi}] $lbl", true, out, act.rollbackHint, expectedEpoch = epoch) },
                        onFailure = { err -> repo.addRouterExecutionLog(sweep.primaryRouter?.name ?: "Tường lửa máy", "[AI] ${act.description}", false, err.message ?: "Lỗi", act.rollbackHint, expectedEpoch = epoch); pendingActions.add(0, act) }
                    )
                } else pendingActions.add(0, act)
            }
        } else { pendingActions.addAll(0, autoActions); pendingAppCmds.addAll(0, autoAppCmds) }

        val verified = verifyStage3PostFix(sweep, appliedRules, succeededActions, succeededAppCmds, toolsLog, prevRouterDns, startedAtMs)
        if (epoch != repo.currentProfileEpoch()) return
        val postCorr = recomputeCorrelationOffMain(epoch); val score = minOf(repo.computeSecurityScore(), postCorr.healthScore).coerceIn(0, 100)
        val status = when { postCorr.findings.any { it.severity == AlertSeverity.CRITICAL } || score < 55 -> SimpleHealthStatus.NGUY_HIEM; postCorr.findings.isNotEmpty() || score < 85 -> SimpleHealthStatus.CAN_CHU_Y; else -> SimpleHealthStatus.AN_TOAN }
        val finalReport = AiUserReportParser.parseFinalUserReport(aiRes.content, cleanReq, aiRes.modelUsed, autoLog, pendingActions, pendingRules, repo.devices.value.size, repo.wifiScan.value.accessPoints.size, status, aiRes.deepDossier, sweep.forensicsReport, verified, score, aiRes.toolHistory, pendingAppCmds.distinctBy { it.id })
        repo.updateFinalUserReport(finalReport, expectedEpoch = epoch)
        repo.appendAiMessage("user", cleanReq, "Trợ lý AI", expectedEpoch = epoch)
        repo.appendAiMessage("assistant", "**${finalReport.headline}**\n\n${finalReport.plainSummary}", "AI Tự xử lý • ${aiRes.latencyMs}ms", aiRes.modelUsed, pendingRules, pendingActions, pendingAppCmds.distinctBy { it.id }, epoch)
        if (finalReport.status == SimpleHealthStatus.NGUY_HIEM) postAlertNotif("Cảnh báo Mạng: ${finalReport.headline}", finalReport.plainSummary, BackgroundWatchdogService.NOTIF_AUTOPILOT_ALERT, epoch)
        networkSweep.setAutopilotProgressForExternal(1f); networkSweep.setFullSweepStatusForExternal("Hoàn tất! Đã kiểm tra xong toàn bộ mạng."); postToast(finalReport.headline)
    }

    private suspend fun verifyStage3PostFix(
        sweep: NetworkSweepOrchestrator.UnifiedSweepResult, appliedRules: List<AiSuggestedRule>,
        succeededActions: List<AiRouterAction>, succeededAppCmds: List<AiAppCommand>,
        toolsLog: List<AiToolExecutionRecord>, prevDns: String?, startedAtMs: Long
    ): List<String> {
        val out = mutableListOf<String>(); val epoch = sweep.epoch; val targets = succeededActions.map { it.target }.toSet()
        if (appliedRules.isNotEmpty() || RouterCommandTarget.LOCAL_DPI_RULE in targets || succeededAppCmds.any { it.target == AiAppCommandTarget.APP_FIREWALL_RULE }) {
            val active = repo.rules.value.filter { it.enabled }.map { it.value.lowercase() }.toSet()
            val expected = (appliedRules.map { it.value.trim().lowercase() } + succeededActions.filter { it.target == RouterCommandTarget.LOCAL_DPI_RULE }.map { it.payload.trim().lowercase() }).filter { it.isNotBlank() }
            val missing = expected.filter { it !in active }
            if (missing.isNotEmpty()) {
                missing.forEach { m -> MainViewModel.findFirewallRuleAuditForRollback(repo.aiCommandAuditLogs.value, m, startedAtMs)?.let { aud -> performRollbackByUndoToken(aud.undoToken); repo.markAiCommandAuditUndone(aud.id, expectedEpoch = epoch) } }
                out += "✗ Phát hiện ${missing.size} luật DPI chưa kích hoạt đúng — đã tự hoàn tác"
            } else if (expected.isNotEmpty()) out += "Đã xác nhận ${expected.size} luật chặn DPI đang hoạt động"
        }
        if (RouterCommandTarget.MIKROTIK_DNS_HARDEN in targets) {
            val (ok, note) = WanMonitorEngine.verifyDnsIntegrity(sweep.snap.dnsServers.firstOrNull())
            if (!ok && prevDns != null && sweep.primaryRouter?.connectorType == RouterConnectorType.MIKROTIK_REST_HTTPS) {
                val rb = MikroTikRestClient.configureSecureDns(sweep.primaryRouter.urlOrHost, sweep.primaryRouter.username, sweep.primaryRouter.password, prevDns, sweep.primaryRouter.allowSelfSignedLan, null, sweep.primaryRouter.pinnedCertSha256)
                out += if (rb.isSuccess) "✗ DNS lỗi ($note) — đã hoàn tác về '$prevDns'" else "✗ DNS lỗi ($note) — hoàn tác thất bại"
            } else out += if (ok) "Kiểm chứng DNS OK ($note)" else "✗ Kiểm chứng DNS thất bại: $note"
        }
        val touchedPorts = targets.any { it == RouterCommandTarget.MIKROTIK_DISABLE_SERVICE || it == RouterCommandTarget.MIKROTIK_FIREWALL_DROP_PORT || it == RouterCommandTarget.MIKROTIK_BLOCK_IP }
        val mkRtr = sweep.primaryRouter?.takeIf { it.connectorType == RouterConnectorType.MIKROTIK_REST_HTTPS && succeededActions.any { a -> a.target != RouterCommandTarget.LOCAL_DPI_RULE } }
        val reprobe = if (touchedPorts && sweep.snap.gatewayIp.isNotBlank()) DeepNetworkForensicsEngine.probeGatewayHardwareSignature(sweep.snap.gatewayIp) else null
        var postMk: MikroTikRestSnapshot? = null
        if (mkRtr != null) MainViewModel.runSuspendCatching {
            postMk = MikroTikRestClient.fetchRouterSnapshot(mkRtr.urlOrHost, mkRtr.username, mkRtr.password, mkRtr.allowSelfSignedLan, mkRtr.pinnedCertSha256)
            postMk?.takeIf { it.error == null && epoch == repo.currentProfileEpoch() }?.let { routerOps.updateMikroTikRestSnapshotFromVerification(it); repo.updateMikroTikRestSnapshot(it, expectedEpoch = epoch) }
        }
        if (touchedPorts || mkRtr != null) out += MainViewModel.evaluateRouterPostFixVerification(succeededActions, reprobe, postMk, mkRtr != null)
        if ((toolsLog.any { it.success && it.toolName.startsWith("AI_MODEL_") } || succeededAppCmds.any { it.target.subsystem == AiCommandSubsystem.AI_MODEL }) && repo.aiConfig.value.isConfigured) {
            val t = AiNetworkAnalyzer.testProviderConnection(repo.aiConfig.value)
            out += if (t.success) "Kiểm chứng Model AI (${repo.aiConfig.value.selectedModel}): OK (${t.latencyMs}ms)" else "✗ Kiểm chứng Model AI lỗi: ${t.error}"
        }
        succeededAppCmds.filter { it.target.subsystem == AiCommandSubsystem.APP_CONTROL && !toolbox.verifyServiceControlPostState(it) }.forEach { bad ->
            repo.aiCommandAuditLogs.value.firstOrNull { it.timestampMs >= startedAtMs && !it.undone && it.commandName == bad.target.name && it.undoToken.isNotBlank() }?.let { aud ->
                if (performRollbackByUndoToken(aud.undoToken).first) repo.markAiCommandAuditUndone(aud.id, expectedEpoch = epoch)
            }
            out += "✗ Trạng thái ${bad.target.name} không đạt — đã tự hoàn tác"
        }
        return out
    }

    /** Important #9: Passes `meshReport` AND `deepAudit` into `computePostureFingerprint`. */
    fun runFull360SweepAndAiObserve(triggerAi: Boolean = true) {
        if (networkSweep.fullSweepBusy.value) return
        val newJob = scope.launch(start = CoroutineStart.LAZY) {
            val myJob = currentCoroutineContext()[Job]; networkSweep.setFullSweepBusyForExternal(true)
            try {
                val sweep = networkSweep.performUnified360Sweep(myJob, syncLatencyTargets = false, isAutopilot = false) ?: return@launch
                val epoch = sweep.epoch; val aiCfg = repo.aiConfig.value
                if (triggerAi && aiCfg.isConfigured) {
                    _aiBusy.value = true; networkSweep.setFullSweepStatusForExternal("5/5 • AI Guardian tổng hợp 10 tầng cảm biến...")
                    val aiRes = AiNetworkAnalyzer.analyzeSnapshot(aiCfg, AiAnalysisMode.DEEP_ROOT_CAUSE_FIX, buildRedactedSnapshotAsync(epoch), emptyList(), AiAutoSentinelEngine.buildAutonomousObserverPrompt("Quét 360°"), repo.aiAdvancedSettings.value, { o, n, r -> handleAiModelAutoSwitched(o, n, r, epoch) }, buildRedactedAppStateSummary())
                    if (epoch != repo.currentProfileEpoch()) return@launch
                    if (aiRes.success) {
                        val fbSev = when { sweep.correlation.findings.any { it.severity == AlertSeverity.CRITICAL } -> AlertSeverity.CRITICAL; sweep.correlation.findings.any { it.severity == AlertSeverity.HIGH } -> AlertSeverity.HIGH; sweep.correlation.findings.isNotEmpty() -> AlertSeverity.WARNING; else -> AlertSeverity.INFO }
                        val rawV = AiAutoSentinelEngine.parseExecutiveVerdict(aiRes.content, aiRes.modelUsed, fbSev); val rid = sweep.primaryRouter?.id.orEmpty()
                        val verdict = rawV.copy(suggestedRouterActions = rawV.suggestedRouterActions.filter { it.riskLevel != CommandRiskLevel.BLOCKED }.map { stampRouterActionIdentity(it, epoch) }, suggestedAppCommands = rawV.suggestedAppCommands.filter { it.riskLevel != CommandRiskLevel.BLOCKED }.map { stampCommandIdentity(it, epoch, if (it.target in ROUTER_HIGH_RISK_TARGETS) rid else "") })
                        val fp = AiAutoSentinelEngine.computePostureFingerprint(repo.localNetwork.value, repo.devices.value, repo.alerts.value, sweep.correlation, repo.dlpStats.value, repo.wanTelemetry.value, sweep.forensicsReport, meshReport = sweep.meshReport, deepAudit = sweep.deepAuditReport)
                        repo.updateAiExecutiveVerdict(verdict, expectedEpoch = epoch)
                        repo.updateAiAutoObserver(repo.aiAutoObserver.value.copy(lastObservedFingerprint = fp, lastRunEpochMs = System.currentTimeMillis()))
                        repo.appendAiMessage("assistant", "**[AI Guardian 360° • ${verdict.severity.labelVi}]** ${verdict.headline}\n\n${verdict.summary}", "AI 360° • ${aiRes.latencyMs}ms", aiRes.modelUsed, verdict.suggestedRules, verdict.suggestedRouterActions, verdict.suggestedAppCommands, epoch)
                        if (verdict.severity == AlertSeverity.HIGH || verdict.severity == AlertSeverity.CRITICAL) {
                            repo.addAlert(verdict.severity, AlertCategory.VULNERABILITY, "AI Guardian: ${verdict.headline}", verdict.immediateAction, expectedEpoch = epoch)
                            postAlertNotif("AI Guardian: ${verdict.headline}", verdict.immediateAction, BackgroundWatchdogService.NOTIF_AI_GUARDIAN, epoch)
                        }
                        networkSweep.setFullSweepStatusForExternal("Hoàn tất 360° + AI Guardian (${aiRes.latencyMs}ms)"); postToast("AI Guardian 360° xong: ${verdict.headline}")
                    } else { networkSweep.setFullSweepStatusForExternal("Quét 360° xong • AI lỗi: ${aiRes.error}"); postToast("AI lỗi: ${aiRes.error}") }
                    _aiBusy.value = false
                } else {
                    networkSweep.setFullSweepStatusForExternal("Quét 360° hoàn tất (${repo.devices.value.count { it.isOnline }} máy)")
                    postToast(if (triggerAi && !aiCfg.isConfigured) "Đã quét 360°! Nhập API Key để AI đánh giá." else "Hoàn tất quét 360°")
                }
            } finally { if (networkSweep.getFullSweepJobRef() === currentCoroutineContext()[Job]) { networkSweep.clearLanScanningFlag(); _aiBusy.value = false; networkSweep.setFullSweepBusyForExternal(false) } }
        }
        networkSweep.getFullSweepJobRef()?.cancel(); networkSweep.setFullSweepJobRef(newJob); newJob.start()
    }

    fun analyzeSpecificAlertWithAi(alert: SecurityAlert) = runAiNetworkAnalysis(AiAnalysisMode.THREAT_HUNT, "Phân tích cảnh báo [${alert.severity.labelVi}] ${alert.title}: ${alert.detail} (src=${alert.sourceIp}, dst=${alert.targetIp})")
    fun diagnoseSpecificDeviceWithAi(device: NetworkDevice) = runAiNetworkAnalysis(AiAnalysisMode.DEEP_ROOT_CAUSE_FIX, "Phân tích ${device.displayName} (${device.ip}, ${device.vendor}, ports=${device.openPorts.joinToString { "${it.port}/${it.service}" }})")

    fun toggleAiAutoObserver(enabled: Boolean) {
        if (enabled && !repo.aiConfig.value.isConfigured) { postToast("Hãy nhập API Key trong Cài đặt trước!"); return }
        val curr = repo.aiAutoObserver.value; repo.updateAiAutoObserver(curr.copy(enabled = enabled))
        if (enabled) {
            if (!repo.watchdogRunning.value) toolbox.toggleWatchdogService()
            postToast("Đã bật AI Guardian (${curr.cooldownMinutes} phút)")
            if (repo.aiExecutiveVerdict.value == null && !networkSweep.fullSweepBusy.value) runFull360SweepAndAiObserve(true)
        } else postToast("Đã tắt AI Guardian tự động")
    }
    fun setAiAutoCooldown(minutes: Int) { val c = minutes.coerceIn(2, 120); repo.updateAiAutoObserver(repo.aiAutoObserver.value.copy(cooldownMinutes = c)); postToast("Chu kỳ AI Guardian: $c phút") }
    fun toggleAiAutoNotify(notify: Boolean) { repo.updateAiAutoObserver(repo.aiAutoObserver.value.copy(notifyOnHighRisk = notify)) }
    fun toggleAiAutoFixSafe(enabled: Boolean) {
        repo.updateAiAutoObserver(repo.aiAutoObserver.value.copy(aiAutoFixSafeEnabled = enabled))
        val curAdv = repo.aiAdvancedSettings.value; val nextAuth = if (enabled) if (curAdv.authorityLevel == AiAuthorityLevel.ADVISORY_ONLY) AiAuthorityLevel.SAFE_AUTO else curAdv.authorityLevel else AiAuthorityLevel.ADVISORY_ONLY
        repo.updateAiAdvancedSettings(curAdv.copy(authorityLevel = nextAuth))
        postToast(if (enabled) "AI tự động xử lý: ${nextAuth.labelVi}" else "AI: Chỉ tư vấn")
    }
    fun updateAiAdvancedSettings(settings: AiAdvancedSettings) {
        repo.updateAiAdvancedSettings(settings); val on = settings.authorityLevel != AiAuthorityLevel.ADVISORY_ONLY
        if (repo.aiAutoObserver.value.aiAutoFixSafeEnabled != on) repo.updateAiAutoObserver(repo.aiAutoObserver.value.copy(aiAutoFixSafeEnabled = on))
    }
    fun selectAiModelQuick(model: String) { model.trim().takeIf { it.isNotBlank() }?.let { repo.updateAiConfig(repo.aiConfig.value.copy(selectedModel = it)); postToast("Đã chuyển Model AI: $it") } }
    fun wipeAllEncryptedCredentials() { repo.wipeAllVaultCredentials(); _aiStatusNote.value = "Đã xóa sạch credential Keystore."; postToast("Đã xóa sạch credential mã hóa!") }

    fun togglePlaybook(playbookId: String, enabled: Boolean? = null): Boolean {
        val target = repo.playbooks.value.firstOrNull { it.id == playbookId } ?: return false
        val next = enabled ?: !target.enabled
        return repo.setPlaybookEnabled(playbookId, next, expectedEpoch = repo.currentProfileEpoch()).also { if (it) postToast("${if (next) "Bật" else "Tắt"} Playbook '${target.name}'") }
    }
    fun undoPlaybookRun(runId: String): Boolean {
        val epoch = repo.currentProfileEpoch(); val run = repo.playbookRuns.value.firstOrNull { it.id == runId } ?: return false
        val plan = AutomationPlaybookEngine.buildUndoPlan(run, repo.activeProfileId.value) ?: return false
        plan.removeRuleId?.let { repo.deleteFirewallRule(it) }; plan.disablePackId?.let { repo.setShieldPackEnabled(it, false, expectedEpoch = epoch) }
        if (plan.stopPcap && repo.vpnRunning.value && repo.pcapRecording.value) toolbox.togglePcapRecording()
        return repo.markPlaybookRunUndone(run.id, expectedEpoch = epoch).also { if (it) postToast("Đã hoàn tác Playbook (${run.id})") }
    }

    private suspend fun buildRedactedSnapshotAsync(epoch: Long): String = withContext(Dispatchers.Default) {
        AiNetworkAnalyzer.buildRedactedSnapshot(
            repo.activeSite()?.name.orEmpty(), repo.localNetwork.value, repo.wanTelemetry.value, repo.wifiScan.value, repo.roamingHistory.value,
            recomputeCorrelationOffMain(epoch), repo.devices.value, repo.alerts.value, repo.dlpStats.value,
            repo.packets.value.filter { it.action != PacketAction.ALLOWED || it.risk.weight >= RiskLevel.MEDIUM.weight || it.protocol == PacketProtocol.SYSLOG },
            repo.pingTargets.value, routerOps.mikrotikRestState.value, routerOps.mikrotikState.value, routerOps.enterpriseConnectorState.value,
            repo.routers.value, repo.activeProfileId.value, repo.activeProfile()?.name.orEmpty(),
            repo.lastForensicsReport.value, repo.lastMeshReport.value, repo.lastDeepAuditReport.value
        )
    }

    fun buildRedactedAppStateSummary(): String =
        "- Mode=${repo.appMode.value.name} | AI=${repo.aiConfig.value.selectedModel}(${repo.aiAdvancedSettings.value.authorityLevel.name}) | VPN=${repo.vpnRunning.value} | Watchdog=${repo.watchdogRunning.value} | Profile=${repo.activeProfile()?.name ?: "-"} | Rules=${repo.rules.value.count { it.enabled }}/${repo.rules.value.size}"

    fun isValidCurrentExecutionIdentity(sessionId: String, profileId: String, profileEpoch: Long): Boolean =
        MainViewModel.isValidExecutionIdentity(sessionId, profileId, profileEpoch, repo.sessionId, repo.activeProfileId.value, repo.currentProfileEpoch())
    fun isValidCurrentExecutionIdentity(cmd: AiAppCommand): Boolean = isValidCurrentExecutionIdentity(cmd.sessionId, cmd.profileId, cmd.profileEpoch)
    fun isValidCurrentExecutionIdentity(act: AiRouterAction): Boolean = isValidCurrentExecutionIdentity(act.sessionId, act.profileId, act.profileEpoch)
    private fun stampCommandIdentity(cmd: AiAppCommand, epoch: Long, rid: String = ""): AiAppCommand = cmd.copy(sessionId = repo.sessionId, profileId = repo.activeProfileId.value, profileEpoch = epoch, targetRouterId = cmd.targetRouterId.ifBlank { rid })
    private fun stampRouterActionIdentity(act: AiRouterAction, epoch: Long): AiRouterAction = act.copy(sessionId = repo.sessionId, profileId = repo.activeProfileId.value, profileEpoch = epoch)
    private fun stampUserReportIdentity(r: AiFinalUserReport, epoch: Long): AiFinalUserReport = MainViewModel.stampOfflineReportIdentity(r, repo.sessionId, repo.activeProfileId.value, epoch, repo.findMatchingRouterForCurrentNetwork()?.id.orEmpty())

    private fun handleAiModelAutoSwitched(oldModel: String, newModel: String, reason: String, epoch: Long?) {
        val clean = newModel.trim().takeIf { it.isNotBlank() } ?: return
        val curr = repo.aiConfig.value
        if (curr.apiKey.isNotBlank() && curr.selectedModel != clean) {
            repo.updateAiConfig(curr.copy(selectedModel = clean, availableModels = (listOf(clean) + curr.availableModels).distinct(), lastTestedMs = System.currentTimeMillis(), lastTestStatus = "Auto-Fallback -> $clean"))
        }
        recordAiAudit(AiCommandSubsystem.AI_MODEL, "AI_MODEL_AUTO_FALLBACK", clean, "Chuyển sang '$clean': ${reason.take(100)}", true, autoExecuted = true, undoToken = if (oldModel.isNotBlank()) "AI_MODEL_SELECT:$oldModel" else "", epoch = epoch)
    }

    private fun recordAiAudit(sub: AiCommandSubsystem, name: String, label: String, summary: String, ok: Boolean, risk: CommandRiskLevel = CommandRiskLevel.SAFE, autoExecuted: Boolean = false, requiresConfirm: Boolean = false, rollback: String = "", undoToken: String = "", durationMs: Long = 0L, epoch: Long? = repo.currentProfileEpoch()) {
        repo.addAiCommandAuditEntry(AiCommandAuditEntry("aud-${UUID.randomUUID().toString().take(8)}", profileId = repo.activeProfileId.value, subsystem = sub, commandName = name, targetLabel = label, summary = summary.take(260), success = ok, riskLevel = risk, autoExecuted = autoExecuted, requiresConfirm = requiresConfirm, rollbackHint = rollback, undoToken = undoToken, durationMs = durationMs), expectedEpoch = epoch)
    }

    fun runAiModelDiagnosticsAndFallback() {
        if (_aiBusy.value || _appCommandBusy.value) return
        val cfg = repo.aiConfig.value
        if (!cfg.isConfigured) { postToast("Chưa nhập API Key AI!"); emitUiEvent(AiUiEvent(tabName = if (repo.appMode.value == AppExperienceMode.SIMPLE) "SETTINGS" else "WAN_TOOLS", subTab = if (repo.appMode.value == AppExperienceMode.IT_PRO) 0 else null)); return }
        val newJob = scope.launch(start = CoroutineStart.LAZY) {
            _aiBusy.value = true; _appCommandBusy.value = true; val epoch = repo.currentProfileEpoch()
            try {
                val disc = AiNetworkAnalyzer.fetchAvailableModels(cfg.baseUrl, cfg.apiKey).getOrDefault(cfg.availableModels)
                val fb = AiNetworkAnalyzer.probeAndSelectWorkingModel(cfg.copy(availableModels = disc)); val lat = repo.aiConfig.value
                if (fb.success && MainViewModel.canCommitPostAwaitAiConfig(lat)) {
                    val prev = lat.selectedModel
                    repo.updateAiConfig(lat.copy(availableModels = disc.ifEmpty { lat.availableModels }, selectedModel = fb.selectedModel, lastTestedMs = System.currentTimeMillis(), lastTestStatus = "Auto-Probe OK (${fb.latencyMs}ms)"))
                    recordAiAudit(AiCommandSubsystem.AI_MODEL, "AI_MODEL_AUTO_FALLBACK", fb.selectedModel, "Auto-Probe -> ${fb.selectedModel}", true, undoToken = if (prev.isNotBlank() && prev != fb.selectedModel) "AI_MODEL_SELECT:$prev" else "", epoch = epoch)
                    postToast("Model '${fb.selectedModel}' sẵn sàng (${fb.latencyMs}ms)!")
                } else postToast("Lỗi dò Model: ${fb.error}")
            } finally {
                val me = currentCoroutineContext()[Job]
                if (appCommandJob === me) { val clr = MainViewModel.shouldClearAiBusyOnAppCommandFinally(me, appCommandJob, aiAnalysisJob, networkSweep.getFullSweepJobRef()); appCommandJob = null; if (appCommandAiJob === me) appCommandAiJob = null; _appCommandBusy.value = false; if (clr) _aiBusy.value = false }
            }
        }
        appCommandJob?.cancel(); appCommandJob = newJob; appCommandAiJob = newJob; newJob.start()
    }

    fun executeAiAppCommand(cmd: AiAppCommand) {
        if (!isValidCurrentExecutionIdentity(cmd)) { val m = "Lệnh AI không hợp lệ hoặc sai Profile/phiên"; recordAiAudit(cmd.target.subsystem, cmd.target.name, cmd.payload.take(60), m, false, cmd.riskLevel, requiresConfirm = cmd.requiresExplicitConfirm); _aiStatusNote.value = m; postToast(m); return }
        val cls = AiCommandOsEngine.classifyAppCommand(cmd.target, cmd.action, cmd.payload)
        if (cls.riskLevel == CommandRiskLevel.BLOCKED) { postToast(cls.safetyReason); return }
        val epoch = repo.currentProfileEpoch()
        if (cmd.requiresExplicitConfirm || cls.requiresExplicitConfirm) {
            val rid = if (cmd.target in ROUTER_HIGH_RISK_TARGETS) repo.findMatchingRouterForCurrentNetwork()?.id.orEmpty() else ""
            repo.enqueuePendingHighRiskCommand(cmd.copy(riskLevel = CommandRiskLevel.HIGH_IMPACT, requiresExplicitConfirm = true, safetyReason = cmd.safetyReason.ifBlank { cls.safetyReason }, rollbackHint = cmd.rollbackHint.ifBlank { cls.defaultRollbackHint }, targetRouterId = cmd.targetRouterId.ifBlank { rid }), expectedEpoch = epoch)
            postToast("Thao tác rủi ro cao đã đưa vào cổng xác nhận!"); return
        }
        if (_appCommandBusy.value) return
        val newJob = scope.launch(start = CoroutineStart.LAZY) {
            _appCommandBusy.value = true
            try { val (ok, msg, _) = executeAiAppCommandInternal(cmd, epoch, false); _aiStatusNote.value = msg; postToast(if (ok) msg else "Lỗi: $msg") }
            finally { if (appCommandJob === currentCoroutineContext()[Job]) { appCommandJob = null; _appCommandBusy.value = false } }
        }
        appCommandJob?.cancel(); appCommandJob = newJob; newJob.start()
    }

    private suspend fun executeAiAppCommandInternal(cmd: AiAppCommand, epoch: Long, autoExecuted: Boolean, confirmedByUser: Boolean = false, recordAudit: Boolean = true): Triple<Boolean, String, String> {
        if (!isValidCurrentExecutionIdentity(cmd) || epoch != repo.currentProfileEpoch()) return Triple(false, "Lệnh AI sai Profile/phiên", "")
        val cls = AiCommandOsEngine.classifyAppCommand(cmd.target, cmd.action, cmd.payload)
        if (cls.riskLevel == CommandRiskLevel.BLOCKED) return Triple(false, cls.safetyReason, "")
        if (MainViewModel.shouldRequireConfirmationGate(cmd.requiresExplicitConfirm, cls, confirmedByUser)) {
            val rid = if (cmd.target in ROUTER_HIGH_RISK_TARGETS) repo.findMatchingRouterForCurrentNetwork()?.id.orEmpty() else ""
            repo.enqueuePendingHighRiskCommand(cmd.copy(riskLevel = CommandRiskLevel.HIGH_IMPACT, requiresExplicitConfirm = true, targetRouterId = cmd.targetRouterId.ifBlank { rid }), expectedEpoch = epoch)
            return Triple(false, "Thao tác '${cmd.target.labelVi}' cần xác nhận thủ công.", "")
        }
        val t0 = System.nanoTime(); var undo = ""; val svcKey = SERVICE_KEY_BY_TARGET[cmd.target]
        val (ok, msg) = when {
            svcKey != null -> toolbox.setServiceStateIdempotent(svcKey, cmd.payload.ifBlank { cmd.action }).also { undo = it.third }.let { it.first to it.second }
            cmd.target == AiAppCommandTarget.AI_MODEL_SELECT -> cmd.payload.trim().ifBlank { cmd.action.trim() }.let { m -> if (m.isBlank()) false to "Thiếu tên Model" else { val p = repo.aiConfig.value.selectedModel; selectAiModelQuick(m); if (p.isNotBlank() && p != m) undo = "AI_MODEL_SELECT:$p"; true to "Model=$m" } }
            cmd.target == AiAppCommandTarget.AI_MODEL_CONFIGURE -> executeAiAppModelConfigure(cmd.payload.ifBlank { cmd.action }, confirmedByUser).also { undo = it.third }.let { it.first to it.second }
            cmd.target == AiAppCommandTarget.APP_SET_EXPERIENCE_MODE -> MainViewModel.parseExperienceModeTarget(cmd.payload, cmd.action)?.let { m -> val p = repo.appMode.value; if (p != m) { repo.setAppMode(m); undo = "APP_SET_EXPERIENCE_MODE:${p.name}" }; emitUiEvent(AiUiEvent(experienceMode = m)); true to "Chế độ ${m.labelVi}" } ?: (false to "Chế độ không hợp lệ")
            cmd.target == AiAppCommandTarget.APP_NAVIGATE -> cmd.payload.split(":", "|", limit = 2).let { navigateByAi(it.getOrNull(0).orEmpty().ifBlank { cmd.action }, it.getOrNull(1)) }
            cmd.target == AiAppCommandTarget.APP_OPEN_MODEM_BROWSER -> openModemBrowserByAi(cmd.payload.ifBlank { cmd.action })
            cmd.target == AiAppCommandTarget.APP_VPN_CONTROL -> toolbox.controlVpnIdempotent(cmd.payload.ifBlank { cmd.action }).also { undo = it.third }.let { it.first to it.second }
            cmd.target == AiAppCommandTarget.APP_FIREWALL_RULE -> handleFirewallAppCommand(cmd, epoch).also { undo = it.third }.let { it.first to it.second }
            cmd.target == AiAppCommandTarget.APP_SLA_TARGET -> toolbox.manageSlaTargetByAi(cmd.payload.ifBlank { cmd.action }).also { undo = it.third }.let { it.first to it.second }
            cmd.target == AiAppCommandTarget.APP_VPS_SYNC -> fleetSync.executeVpsCommandByAi(cmd.payload.ifBlank { cmd.action }, true, epoch)
            cmd.target == AiAppCommandTarget.PROFILE_SWITCH -> profileCoordinator.manageProfileByAi("SWITCH:${cmd.payload}", epoch, true) { c, e -> stampCommandIdentity(c, e) }.also { undo = it.third }.let { it.first to it.second }
            cmd.target == AiAppCommandTarget.PROFILE_CREATE -> profileCoordinator.manageProfileByAi("CREATE:${cmd.payload}", epoch, true) { c, e -> stampCommandIdentity(c, e) }.also { undo = it.third }.let { it.first to it.second }
            cmd.target == AiAppCommandTarget.PROFILE_RENAME -> profileCoordinator.manageProfileByAi("RENAME:${cmd.payload}", epoch, true) { c, e -> stampCommandIdentity(c, e) }.also { undo = it.third }.let { it.first to it.second }
            cmd.target == AiAppCommandTarget.SITE_MANAGE -> profileCoordinator.manageSiteByAi(cmd.payload.ifBlank { cmd.action }, true)
            cmd.target == AiAppCommandTarget.PLAYBOOK_LIST -> true to formatPlaybookListSummary()
            cmd.target == AiAppCommandTarget.PLAYBOOK_MANAGE -> managePlaybookByAi(cmd.action, cmd.payload, epoch, true).also { undo = it.third }.let { it.first to it.second }
            else -> false to "Thao tác không thuộc nhóm tự động"
        }
        val finalUndo = if (ok) undo else ""
        if (recordAudit) recordAiAudit(cmd.target.subsystem, cmd.target.name, cmd.payload.take(60), msg, ok, cls.riskLevel, autoExecuted, false, cmd.rollbackHint.ifBlank { cls.defaultRollbackHint }, finalUndo, (System.nanoTime() - t0) / 1_000_000L, repo.currentProfileEpoch())
        return Triple(ok, msg, finalUndo)
    }

    private fun handleFirewallAppCommand(cmd: AiAppCommand, epoch: Long): Triple<Boolean, String, String> {
        val raw = cmd.payload.trim(); val typeStr = raw.substringBefore("::", cmd.action).trim().uppercase(); val valStr = raw.substringAfter("::", raw).trim()
        val rType = when (typeStr) { "BLOCK_DOMAIN", "DOMAIN" -> RuleType.BLOCK_DOMAIN; "BLOCK_PORT", "PORT" -> RuleType.BLOCK_PORT; else -> RuleType.BLOCK_IP }
        val verb = when { cmd.action.equals("DISABLE", true) || typeStr == "DISABLE" -> "DISABLE"; cmd.action.equals("DELETE", true) || typeStr == "DELETE" -> "DELETE"; cmd.action.equals("ENABLE", true) || typeStr == "ENABLE" -> "ENABLE"; cmd.action.equals("TOGGLE", true) || typeStr == "TOGGLE" -> "TOGGLE"; else -> "ADD" }
        val ex = repo.rules.value.firstOrNull { it.id == valStr || it.value.equals(valStr, true) }
        return when (verb) {
            "DISABLE", "ENABLE", "TOGGLE" -> if (ex == null) Triple(false, "Không thấy luật '$valStr'", "") else { val on = when (verb) { "ENABLE" -> true; "DISABLE" -> false; else -> !ex.enabled }; repo.setFirewallRuleEnabled(ex.id, on, expectedEpoch = epoch); Triple(true, "Đã cập nhật luật '${ex.value}'", if (on) "APP_FIREWALL_DISABLE:${ex.id}" else "APP_FIREWALL_ENABLE:${ex.id}") }
            "DELETE" -> if (ex == null) Triple(false, "Không thấy luật '$valStr'", "") else { repo.deleteFirewallRule(ex.id); Triple(true, "Đã xóa luật '${ex.value}'", "") }
            else -> if (repo.addFirewallRule(rType, valStr, "[AI] ${cmd.description}", expectedEpoch = epoch)) { val cid = repo.rules.value.firstOrNull { it.type == rType && it.value.equals(valStr, true) }?.id.orEmpty(); Triple(true, "Đã bật luật $valStr", if (cid.isNotBlank()) "APP_FIREWALL_RULE_ID:$cid" else "APP_FIREWALL_RULE:$valStr") } else Triple(false, "Luật '$valStr' đã tồn tại/sai định dạng", "")
        }
    }

    fun approveHighRiskCommand(cmd: AiAppCommand) {
        if (_appCommandBusy.value) return
        val newJob = scope.launch(start = CoroutineStart.LAZY) {
            val myJob = currentCoroutineContext()[Job]; _appCommandBusy.value = true; val epoch = repo.currentProfileEpoch(); val t0 = System.nanoTime()
            try {
                val pending = repo.pendingHighRiskCommands.value.firstOrNull { it.id == cmd.id }
                if (!MainViewModel.isExactHighRiskApprovalMatch(cmd, pending, repo.sessionId, repo.activeProfileId.value, epoch)) {
                    val m = "Từ chối thực thi: yêu cầu xác nhận không khớp hàng đợi hoặc sai Profile/phiên"
                    recordAiAudit(cmd.target.subsystem, cmd.target.name, cmd.payload.take(60), m, false, CommandRiskLevel.HIGH_IMPACT, requiresConfirm = true, epoch = epoch)
                    _aiStatusNote.value = m; postToast(m); return@launch
                }
                val cls = AiCommandOsEngine.classifyAppCommand(cmd.target, cmd.action, cmd.payload)
                if (cls.riskLevel == CommandRiskLevel.BLOCKED) { repo.removePendingHighRiskCommand(cmd.id, expectedEpoch = epoch); postToast(cls.safetyReason); return@launch }
                repo.removePendingHighRiskCommand(cmd.id, expectedEpoch = epoch); var undo = ""
                val (ok, msg) = when (cmd.target) {
                    AiAppCommandTarget.ROUTER_REBOOT, AiAppCommandTarget.ROUTER_FACTORY_RESET, AiAppCommandTarget.ROUTER_WIFI_PASSWORD_CHANGE -> routerOps.executeConfirmedRouterHighRisk(cmd, epoch)
                    AiAppCommandTarget.PROFILE_DELETE, AiAppCommandTarget.PROFILE_RESET_DATA -> profileCoordinator.approveProfileDeleteOrReset(cmd.target, cmd.payload, myJob)
                    AiAppCommandTarget.WIPE_CREDENTIALS -> { wipeAllEncryptedCredentials(); true to "Đã xóa sạch credential Keystore" }
                    AiAppCommandTarget.DISABLE_SECURITY_SHIELD -> { val up = "${cmd.action} ${cmd.payload}".uppercase(); val f = up.contains("FLAG_SECURE") || !up.contains("BIOMETRIC"); val b = up.contains("BIOMETRIC") || up.contains("ALL"); if (f) repo.setFlagSecure(false); if (b) repo.setBiometricLock(false); undo = if (f && b) "DISABLE_SECURITY_SHIELD:ALL" else if (b) "DISABLE_SECURITY_SHIELD:BIOMETRIC" else "DISABLE_SECURITY_SHIELD:FLAG_SECURE"; true to "Đã tắt lá chắn bảo mật" }
                    AiAppCommandTarget.AI_MODEL_CONFIGURE -> executeAiAppModelConfigure(if (cmd.action.equals("CLEAR_API_KEY", true) && cmd.payload.isBlank()) "apiKey=" else cmd.payload.ifBlank { cmd.action }, true).also { undo = it.third }.let { it.first to it.second }
                    else -> executeAiAppCommandInternal(cmd, epoch, false, confirmedByUser = true, recordAudit = false).also { undo = it.third }.let { it.first to it.second }
                }
                recordAiAudit(cmd.target.subsystem, cmd.target.name, cmd.payload.take(60), msg, ok, CommandRiskLevel.HIGH_IMPACT, false, true, cmd.rollbackHint.ifBlank { cls.defaultRollbackHint }, if (ok) undo else "", (System.nanoTime() - t0) / 1_000_000L, repo.currentProfileEpoch())
                _aiStatusNote.value = msg; postToast(msg)
            } finally { if (appCommandJob === currentCoroutineContext()[Job]) { appCommandJob = null; _appCommandBusy.value = false } }
        }
        appCommandJob?.cancel(); appCommandJob = newJob; newJob.start()
    }

    fun rejectHighRiskCommand(cmd: AiAppCommand) {
        val epoch = repo.currentProfileEpoch(); repo.removePendingHighRiskCommand(cmd.id, expectedEpoch = epoch)
        recordAiAudit(cmd.target.subsystem, cmd.target.name, cmd.payload.take(60), "Người dùng đã từ chối: ${cmd.description}", false, CommandRiskLevel.HIGH_IMPACT, requiresConfirm = true, rollback = cmd.rollbackHint, epoch = epoch)
        postToast("Đã bỏ qua thao tác '${AiCommandOsEngine.toPlainVietnameseAppCommandLabel(cmd)}'")
    }

    private suspend fun performRollbackByUndoToken(token: String, fallbackLabel: String = ""): Pair<Boolean, String> {
        val cmdKey = token.substringBefore(":"); val arg = token.substringAfter(":", ""); var ok = true; var msg = "Đã hoàn tác '${fallbackLabel.ifBlank { cmdKey }}'"
        val svc = SERVICE_KEY_BY_TARGET.entries.firstOrNull { it.key.name == cmdKey }?.value
        when {
            svc != null -> toolbox.setServiceStateIdempotent(svc, arg).let { ok = it.first; msg = it.second }
            cmdKey == "AI_MODEL_SELECT" -> if (arg.isNotBlank()) selectAiModelQuick(arg) else ok = false
            cmdKey == "AI_MODEL_CONFIGURE" -> aiConfigSnapshots.get(arg)?.takeIf { it.sessionId == repo.sessionId && it.profileId == repo.activeProfileId.value }?.let { repo.updateAiConfig(it.aiConfig); updateAiAdvancedSettings(it.advancedSettings); aiConfigSnapshots.remove(arg) } ?: run { ok = false; msg = "Không thấy snapshot AI ($arg)" }
            cmdKey == "APP_SET_EXPERIENCE_MODE" -> runCatching { AppExperienceMode.valueOf(arg) }.getOrNull()?.let { profileCoordinator.setAppExperienceMode(it); emitUiEvent(AiUiEvent(experienceMode = it)) } ?: run { ok = false }
            cmdKey == "APP_VPN_CONTROL" -> toolbox.controlVpnIdempotent(arg).let { ok = it.first; msg = it.second }
            cmdKey == "APP_FIREWALL_RULE_ID" || cmdKey == "APP_FIREWALL_RULE" -> repo.rules.value.firstOrNull { it.id == arg || it.value.equals(arg, true) }?.let { repo.deleteFirewallRule(it.id) } ?: run { ok = false }
            cmdKey == "APP_FIREWALL_ENABLE" -> ok = repo.setFirewallRuleEnabled(arg, true)
            cmdKey == "APP_FIREWALL_DISABLE" -> ok = repo.setFirewallRuleEnabled(arg, false)
            cmdKey == "APP_SLA_TARGET" -> toolbox.manageSlaTargetByAi(arg).let { ok = it.first; msg = it.second }
            cmdKey == "PROFILE_SWITCH" -> ok = profileCoordinator.switchNetworkProfileInternal(arg, currentCoroutineContext()[Job]) != null
            cmdKey == "PROFILE_RENAME" -> ok = arg.substringBefore("::").isNotBlank() && arg.substringAfter("::", "").isNotBlank() && repo.renameProfile(arg.substringBefore("::"), arg.substringAfter("::", ""))
            cmdKey == "DISABLE_SECURITY_SHIELD" -> { if (arg != "BIOMETRIC") repo.setFlagSecure(true); if (arg != "FLAG_SECURE") repo.setBiometricLock(true) }
            cmdKey == "PLAYBOOK_MANAGE" -> managePlaybookByAi(arg.substringBefore(':'), arg.substringAfter(':', ""), repo.currentProfileEpoch(), true).let { ok = it.first; msg = it.second }
            else -> { ok = false; msg = "Không hỗ trợ hoàn tác '$cmdKey'" }
        }
        return ok to msg
    }

    fun undoAiCommandAuditEntry(entryId: String) {
        val e = repo.aiCommandAuditLogs.value.firstOrNull { it.id == entryId } ?: return
        if (e.undone || e.undoToken.isBlank()) { postToast("Không hỗ trợ hoàn tác 1 chạm: ${e.rollbackHint}"); return }
        scope.launch {
            val ep = repo.currentProfileEpoch(); val (ok, msg) = performRollbackByUndoToken(e.undoToken, e.targetLabel)
            if (ok) { repo.markAiCommandAuditUndone(entryId, expectedEpoch = ep); recordAiAudit(e.subsystem, "UNDO_${e.commandName}", e.targetLabel, msg, true, epoch = repo.currentProfileEpoch()) }
            postToast(msg)
        }
    }

    private fun executeAiAppModelConfigure(rawSpec: String, confirmedByUser: Boolean): Triple<Boolean, String, String> {
        val prevCfg = repo.aiConfig.value; val prevAdv = repo.aiAdvancedSettings.value
        val res = MainViewModel.applyAiModelConfigureSpec(prevCfg, prevAdv, rawSpec, confirmedByUser)
        if (!res.ok) return Triple(false, res.message, "")
        val undoTok = if (res.changed) UUID.randomUUID().toString().take(8).also { aiConfigSnapshots.put(it, AiConfigSnapshot(repo.activeProfileId.value, repo.sessionId, prevCfg, prevAdv)) }.let { "AI_MODEL_CONFIGURE:$it" } else ""
        if (res.nextConfig != prevCfg) repo.updateAiConfig(res.nextConfig)
        if (res.nextAdvanced != prevAdv) updateAiAdvancedSettings(res.nextAdvanced)
        return Triple(true, res.message, undoTok)
    }

    private fun navigateByAi(rawTarget: String, subTabArg: String?, browserUrlArg: String? = null): Pair<Boolean, String> {
        val rawUrl = browserUrlArg?.trim().orEmpty()
        if (rawUrl.isNotBlank() && !WebViewAiBridge.isAllowlistedBrowserUrl(rawUrl, toolbox.browserUrl.value)) return false to "Từ chối URL ngoài LAN: $rawUrl"
        val norm = rawTarget.trim().uppercase(); val parsedSub = subTabArg?.trim()?.toIntOrNull(); val isSimple = repo.appMode.value == AppExperienceMode.SIMPLE; var resolvedUrl: String? = null
        val (tab, sub) = when (norm) {
            "HOME" -> (if (isSimple) "HOME" to null else "AI_SOC" to (parsedSub ?: 0))
            "MODEM_BROWSER", "BROWSER" -> { if (rawUrl.isNotBlank()) { resolvedUrl = rawUrl; toolbox.setBrowserUrlDirect(rawUrl) }; (if (isSimple) "MODEM_BROWSER" else "BROWSER") to null }
            "DEVICES" -> "DEVICES" to null; "SETTINGS" -> if (isSimple) "SETTINGS" to null else "WAN_TOOLS" to 0
            "AI_SOC", "AI_SIMPLE" -> (if (isSimple) "HOME" else "AI_SOC") to (parsedSub ?: 0)
            "AI_CONSOLE", "CONSOLE" -> { if (isSimple) repo.setAppMode(AppExperienceMode.IT_PRO); "AI_SOC" to 1 }
            "DASHBOARD", "NOC" -> { if (isSimple) repo.setAppMode(AppExperienceMode.IT_PRO); "DASHBOARD" to (parsedSub ?: 0) }
            "PACKETS", "FIREWALL", "IDS", "DPI" -> { if (isSimple) repo.setAppMode(AppExperienceMode.IT_PRO); "DASHBOARD" to 1 }
            "WAN_TOOLS" -> { if (isSimple) repo.setAppMode(AppExperienceMode.IT_PRO); "WAN_TOOLS" to (parsedSub ?: 0) }
            "WAN", "SPEED" -> { if (isSimple) repo.setAppMode(AppExperienceMode.IT_PRO); "WAN_TOOLS" to 1 }
            "TOOLBOX", "TOOLS" -> { if (isSimple) repo.setAppMode(AppExperienceMode.IT_PRO); "WAN_TOOLS" to 2 }
            else -> return false to "Màn hình không hợp lệ: '$rawTarget'"
        }
        emitUiEvent(AiUiEvent(tabName = tab, subTab = sub, browserUrl = resolvedUrl)); return true to "Đã mở $tab"
    }

    private suspend fun openModemBrowserByAi(rawUrlOrGateway: String): Pair<Boolean, String> {
        val raw = rawUrlOrGateway.trim(); val gw = repo.localNetwork.value.gatewayIp.ifBlank { "192.168.1.1" }
        val targetUrl = when {
            raw.isBlank() || raw.equals("gateway", true) || raw.equals("open", true) -> toolbox.probeGatewayDefaultUrl(gw)
            raw.contains("://") || raw.startsWith("javascript:", true) -> raw
            else -> toolbox.probeGatewayDefaultUrl(raw)
        }
        if (!WebViewAiBridge.isAllowlistedBrowserUrl(targetUrl, toolbox.browserUrl.value)) return false to "Từ chối URL ngoài LAN: $targetUrl"
        toolbox.setBrowserUrlDirect(targetUrl)
        emitUiEvent(AiUiEvent(tabName = if (repo.appMode.value == AppExperienceMode.SIMPLE) "MODEM_BROWSER" else "BROWSER", browserUrl = targetUrl))
        return true to "Đã mở Trình duyệt tại $targetUrl"
    }

    private suspend fun executeAiLiveTool(call: AiToolCall, epoch: Long): Pair<Boolean, String> = withContext(Dispatchers.IO) {
        if (epoch != repo.currentProfileEpoch()) return@withContext false to "Đã chuyển sang mạng khác — hủy công cụ"
        val adv = repo.aiAdvancedSettings.value; val autoFixOn = repo.aiAutoObserver.value.aiAutoFixSafeEnabled
        val gate = MainViewModel.evaluateLiveToolAuthority(call.toolName, call.arg1, call.arg2, call.arg3, adv.authorityLevel, autoFixOn, adv.autoRenameDiscoveredDevices)
        when (gate.decision) {
            MainViewModel.LiveToolAuthorityDecision.DENY_BLOCKED, MainViewModel.LiveToolAuthorityDecision.DENY_INSUFFICIENT_AUTHORITY -> return@withContext false to gate.reason
            MainViewModel.LiveToolAuthorityDecision.REQUIRE_EXPLICIT_CONFIRM -> {
                gate.confirmTarget?.let { target ->
                    val rid = if (target in ROUTER_HIGH_RISK_TARGETS) repo.findMatchingRouterForCurrentNetwork()?.id.orEmpty() else ""
                    repo.enqueuePendingHighRiskCommand(stampCommandIdentity(AiAppCommand("cmd-${UUID.randomUUID().toString().take(8)}", target, gate.confirmAction, gate.confirmPayload, gate.confirmDescription, riskLevel = CommandRiskLevel.HIGH_IMPACT, requiresExplicitConfirm = true, safetyReason = gate.reason), epoch, rid), expectedEpoch = epoch)
                }
                return@withContext false to "${gate.reason} Đã đưa vào cổng xác nhận."
            }
            MainViewModel.LiveToolAuthorityDecision.ALLOW -> Unit
        }
        val canMutate = autoFixOn && adv.authorityLevel != AiAuthorityLevel.ADVISORY_ONLY
        when (call.toolName.uppercase()) {
            "AI_MODEL_INSPECT" -> true to "model=${repo.aiConfig.value.selectedModel}, authority=${adv.authorityLevel.name}"
            "AI_MODEL_SCAN" -> AiNetworkAnalyzer.fetchAvailableModels(repo.aiConfig.value.baseUrl, repo.aiConfig.value.apiKey).fold({ models -> val lat = repo.aiConfig.value; if (MainViewModel.canCommitPostAwaitAiConfig(lat)) { val ch = if (lat.selectedModel in models) lat.selectedModel else models.firstOrNull().orEmpty(); repo.updateAiConfig(lat.copy(availableModels = models, selectedModel = ch)); recordAiAudit(AiCommandSubsystem.AI_MODEL, "AI_MODEL_SCAN", "${models.size} models", "Quét /models OK", true, epoch = epoch) }; true to "Models (${models.size}): ${models.take(12)}" }, { false to "${it.message}" })
            "AI_MODEL_SELECT" -> { val m = call.arg1.trim(); val prev = repo.aiConfig.value.selectedModel; selectAiModelQuick(m); recordAiAudit(AiCommandSubsystem.AI_MODEL, "AI_MODEL_SELECT", m, "Chọn $m", true, autoExecuted = true, undoToken = if (prev.isNotBlank() && prev != m) "AI_MODEL_SELECT:$prev" else "", epoch = epoch); true to "Model=$m" }
            "AI_MODEL_TEST" -> AiNetworkAnalyzer.testProviderConnection(repo.aiConfig.value).let { it.success to (if (it.success) "OK ${it.latencyMs}ms" else it.error.orEmpty()) }
            "AI_MODEL_AUTO_FALLBACK" -> AiNetworkAnalyzer.probeAndSelectWorkingModel(repo.aiConfig.value, listOf(call.arg1, call.arg2, call.arg3).filter { it.isNotBlank() && !it.equals("probe", true) }).let { fb -> val lat = repo.aiConfig.value; if (fb.success && canMutate && MainViewModel.canCommitPostAwaitAiConfig(lat) && fb.selectedModel != lat.selectedModel) { val p = lat.selectedModel; repo.updateAiConfig(lat.copy(selectedModel = fb.selectedModel, lastTestedMs = System.currentTimeMillis())); recordAiAudit(AiCommandSubsystem.AI_MODEL, "AI_MODEL_AUTO_FALLBACK", fb.selectedModel, "Winner=${fb.selectedModel}", true, autoExecuted = true, undoToken = if (p.isNotBlank()) "AI_MODEL_SELECT:$p" else "", epoch = epoch) }; fb.success to (if (fb.success) "Winner=${fb.selectedModel}" else fb.error) }
            "AI_MODEL_CONFIGURE" -> executeAiAppModelConfigure(listOf(call.arg1, call.arg2, call.arg3).filter { it.isNotBlank() }.joinToString(","), false).also { recordAiAudit(AiCommandSubsystem.AI_MODEL, "AI_MODEL_CONFIGURE", call.arg1, it.second, it.first, CommandRiskLevel.MODERATE, true, undoToken = if (it.first) it.third else "", epoch = epoch) }.let { it.first to it.second }
            "APP_GET_STATE" -> true to buildRedactedAppStateSummary()
            "APP_SET_MODE" -> MainViewModel.parseExperienceModeTarget(call.arg1)?.let { profileCoordinator.setAppExperienceMode(it); emitUiEvent(AiUiEvent(experienceMode = it)); true to "Mode=${it.name}" } ?: (false to "Mode không hợp lệ")
            "APP_NAVIGATE" -> navigateByAi(call.arg1, call.arg2, call.arg3)
            "APP_CONTROL_VPN" -> toolbox.controlVpnIdempotent(if (call.arg2.isNotBlank()) "${call.arg1}:${call.arg2}" else call.arg1).let { it.first to it.second }
            "APP_CONTROL_SERVICE" -> toolbox.setServiceStateIdempotent(call.arg1, call.arg2).let { it.first to it.second }
            "APP_SLA_TARGET" -> toolbox.manageSlaTargetByAi(if (call.arg2.isNotBlank()) "${call.arg1}:${call.arg2}" else call.arg1).let { it.first to it.second }
            "APP_VPS_SYNC" -> fleetSync.executeVpsCommandByAi(call.arg1, canMutate, epoch)
            "APP_PROFILE_MANAGE" -> profileCoordinator.manageProfileByAi(if (call.arg2.isNotBlank()) "${call.arg1}:${call.arg2}" else call.arg1, epoch, canMutate) { c, e -> stampCommandIdentity(c, e) }.let { it.first to it.second }
            "APP_SITE_MANAGE" -> profileCoordinator.manageSiteByAi(if (call.arg2.isNotBlank()) "${call.arg1}:${call.arg2}" else call.arg1, canMutate)
            "APP_OPEN_MODEM_BROWSER" -> openModemBrowserByAi(call.arg1)
            "MODEM_WEB_INSPECT" -> _browserLastSnapshot.value?.takeIf { it.url.isNotBlank() }?.let { true to "DOM ${it.url}: ${it.visibleText.take(800)}" } ?: repo.localNetwork.value.gatewayIp.trim().let { gw -> if (gw.isBlank()) true to "Trình duyệt Modem đang đóng." else true to "Gateway $gw: HTTP=${DeviceFingerprintEngine.probeHttpIdentity(gw, 80)?.title ?: "-"}" }
            "SCAN_LAN" -> networkSweep.runLanDiscoveryForTool(epoch)
            "SCAN_PORTS", "CUSTOM_PORT_SCAN" -> call.arg1.trim().takeIf { NetworkContextManager.isValidIpv4(it) }?.let { ip -> val found = PortVulnerabilityScanner.scanHost(ip, PortVulnerabilityScanner.parsePortRangeSpec(call.arg2.ifBlank { "1-1024" }, 2048), 260, true); true to "Open ports on $ip: ${found.joinToString { "${it.port}/${it.service}" }}" } ?: (false to "IP không hợp lệ")
            "AUDIT_GATEWAY" -> DeepNetworkForensicsEngine.auditHostGateway(call.arg1.ifBlank { repo.localNetwork.value.gatewayIp }).let { true to "GW ${it.gatewayIp} ports=${it.openMgmtPorts}" }
            "INSPECT_MESH" -> MeshNetworkAnalyzer.analyzeMeshTopology(repo.localNetwork.value, repo.wifiScan.value, repo.devices.value, repo.roamingHistory.value).let { repo.updateMeshReport(it, expectedEpoch = epoch); true to "Mesh nodes=${it.nodeCount}, score=${it.meshHealthScore}" }
            "INSPECT_DEVICE_HTTP" -> call.arg1.trim().let { ip -> true to (DeviceFingerprintEngine.probeHttpIdentity(ip, call.arg2.toIntOrNull() ?: 80)?.title ?: "No HTTP reply") }
            "RUN_FORENSICS" -> DeepNetworkForensicsEngine.runDeepForensics(networkSnapshotProvider(), repo.wanTelemetry.value, repo.wifiScan.value, repo.devices.value, vpnRunning = repo.vpnRunning.value).first.let { repo.updateForensicsReport(it, expectedEpoch = epoch); true to "Forensics: ${it.bottleneckOrigin.labelVi}" }
            "DNS_DIG" -> DnsWhoisSubnetTools.dnsDig(call.arg1.trim(), call.arg2.ifBlank { "A" }, call.arg3.ifBlank { "1.1.1.1" }).let { true to "DNS ${it.rcode} (${it.rttMs}ms): ${it.answers.joinToString { a -> a.value }}" }
            "PING_HOST" -> WanMonitorEngine.pingOnce(call.arg1.trim(), 1).let { true to "Ping ${call.arg1}: ${it}ms" }
            "TRACEROUTE" -> mutableListOf<String>().also { h -> WanMonitorEngine.runTraceroute(call.arg1.ifBlank { "1.1.1.1" }, 10) { h += "${it.ttl}:${it.hopIp}" } }.let { true to it.joinToString(" -> ") }
            "RENAME_DEVICE" -> { val ip = call.arg1.trim(); val n = call.arg2.trim().take(48); repo.updateSingleDevice(ip, expectedEpoch = epoch) { it.copy(customLabel = n) }; true to "Renamed $ip -> $n" }
            "TRUST_DEVICE" -> { val t = call.arg2.equals("true", true); repo.updateSingleDevice(call.arg1.trim(), expectedEpoch = epoch) { it.copy(isTrusted = t) }; true to "Trust=$t" }
            "WAKE_LAN" -> {
                val mac = call.arg1.trim()
                val resolvedIp = call.arg2.trim().ifBlank { repo.devices.value.firstOrNull { it.mac.equals(mac, true) }?.ip.orEmpty() }
                WakeOnLanSender.sendAndVerifyWake(mac, repo.localNetwork.value.subnetCidr, resolvedIp).fold({ true to it }, { false to (it.message ?: "WoL error") })
            }
            "BLOCK_FIREWALL" -> {
                val rType = when (call.arg1.uppercase()) { "BLOCK_DOMAIN" -> RuleType.BLOCK_DOMAIN; "BLOCK_PORT" -> RuleType.BLOCK_PORT; else -> RuleType.BLOCK_IP }; val rVal = call.arg2.trim()
                val okAdd = repo.addFirewallRule(rType, rVal, "[AI Apex] ${call.arg3}", expectedEpoch = epoch)
                if (okAdd) { val cid = repo.rules.value.firstOrNull { it.type == rType && it.value.equals(rVal, true) }?.id.orEmpty(); recordAiAudit(AiCommandSubsystem.SECURITY_VPN, "APP_FIREWALL_RULE", "${rType.name}:$rVal", "Bật $rVal", true, autoExecuted = true, undoToken = if (cid.isNotBlank()) "APP_FIREWALL_RULE_ID:$cid" else "APP_FIREWALL_RULE:$rVal", epoch = epoch) }
                okAdd to if (okAdd) "Đã bật luật $rVal" else "Không thêm được luật"
            }
            "PLAYBOOK_LIST" -> true to formatPlaybookListSummary()
            "PLAYBOOK_MANAGE" -> managePlaybookByAi(call.arg1, call.arg2, epoch, canMutate).also { recordAiAudit(AiCommandSubsystem.SECURITY_VPN, "PLAYBOOK_MANAGE", "${call.arg1}:${call.arg2}", it.second, it.first, undoToken = it.third, epoch = epoch) }.let { it.first to it.second }
            "DEFENSIVE_POSTURE_AUDIT" -> networkSweep.runDefensivePostureAuditInternal(networkSnapshotProvider(), repo.devices.value) {}.let { repo.updateDeepAuditReport(it, expectedEpoch = epoch); true to it.summaryLine }
            "HOST_SERVICE_DIAGNOSTIC" -> true to networkSweep.runHostServiceDiagnosticInternal(call.arg1.ifBlank { repo.localNetwork.value.gatewayIp }, repo.devices.value.firstOrNull { it.ip == call.arg1 }).third
            "UPNP_NAT_DUMP" -> UpnpIgdAuditor.auditGatewayUpnpIgd(call.arg1.ifBlank { repo.localNetwork.value.gatewayIp }).let { true to "UPnP mappings=${it.portMappings.size}" }
            "SNMP_ARP_HARVEST" -> ActiveServiceExploitAuditor.harvestSnmpRouterTables(call.arg1.ifBlank { repo.localNetwork.value.gatewayIp }).let { true to "SNMP comm=${it.matchedCommunity}, macs=${it.arpMacs.size}" }
            "UPSTREAM_MODEM_PROBE" -> ActiveServiceExploitAuditor.probeUpstreamModems(networkSnapshotProvider(), repo.lastForensicsReport.value?.natPathSummary.orEmpty()).let { true to "Upstream modems=${it.size}" }
            "KERNEL_SYS_PROBE" -> kernelProbe().let { true to it.rawDiagnostics.take(1200) }
            "ROUTER_READ" -> routerOps.readOnlyRouterCommandByAi(call.arg1, epoch)
            else -> false to "Công cụ không được hỗ trợ: ${call.toolName}"
        }
    }

    fun formatPlaybookListSummary(): String = buildString {
        appendLine("Playbook tự động (${repo.playbooks.value.size}):")
        repo.playbooks.value.forEach { appendLine("- ${it.id} [${if (it.enabled) "BẬT" else "TẮT"}] | ${it.name}") }
    }.trim()

    suspend fun managePlaybookByAi(action: String, payload: String, epoch: Long, canMutate: Boolean): Triple<Boolean, String, String> {
        val cls = AiCommandOsEngine.classifyAppCommand(AiAppCommandTarget.PLAYBOOK_MANAGE, action, payload)
        if (cls.riskLevel == CommandRiskLevel.BLOCKED) return Triple(false, cls.safetyReason, "")
        if (!canMutate || epoch != repo.currentProfileEpoch()) return Triple(false, "Không được phép hoặc Profile đã đổi", "")
        val (op, arg) = AiCommandOsEngine.parseSafePlaybookOpArg(action, payload)
        return when (op) {
            "ENABLE", "ON", "DISABLE", "OFF", "TOGGLE" -> {
                val pb = repo.playbooks.value.firstOrNull { it.id.equals(arg, true) || it.triggerType.name.equals(arg, true) } ?: return Triple(false, "Không thấy Playbook '$arg'", "")
                val next = when (op) { "ENABLE", "ON" -> true; "DISABLE", "OFF" -> false; else -> !pb.enabled }
                val ok = repo.setPlaybookEnabled(pb.id, next, expectedEpoch = epoch)
                Triple(ok, "Đã ${if (next) "bật" else "tắt"} '${pb.name}'", if (ok) "PLAYBOOK_MANAGE:${if (next) "DISABLE" else "ENABLE"}:${pb.id}" else "")
            }
            "UNDO" -> undoPlaybookRun(arg).let { Triple(it, if (it) "Đã hoàn tác $arg" else "Không thể hoàn tác", "") }
            "ENABLE_PACK", "DISABLE_PACK", "SHIELD_PACK" -> {
                val p = ShieldPackId.entries.firstOrNull { it.name.equals(arg, true) } ?: return Triple(false, "Không thấy Pack '$arg'", "")
                val en = op != "DISABLE_PACK"; val wasOn = p in repo.activeShieldPacks.value
                repo.setShieldPackEnabled(p, en, expectedEpoch = epoch); networkSweep.shieldPackManager.rebuildIndexAsync(repo.rules.value, repo.activeShieldPacks.value); onNotifyVpnRulesChanged()
                Triple(true, "Pack ${p.labelVi}=$en", if (wasOn != en) "PLAYBOOK_MANAGE:${if (en) "DISABLE_PACK" else "ENABLE_PACK"}:${p.name}" else "")
            }
            "CREATE_RULE" -> {
                val rt = when (arg.substringBefore("::", "").trim().uppercase()) { "BLOCK_IP" -> RuleType.BLOCK_IP; "BLOCK_DOMAIN" -> RuleType.BLOCK_DOMAIN; "BLOCK_PORT" -> RuleType.BLOCK_PORT; else -> null } ?: return Triple(false, "Loại luật sai", "")
                val rv = arg.substringAfter("::", "").trim()
                val added = repo.addFirewallRule(rt, rv, "[Playbook AI] $rv", expectedEpoch = epoch, origin = "PLAYBOOK")
                val cid = if (added) repo.rules.value.firstOrNull { it.type == rt && it.value.equals(rv, true) }?.id.orEmpty() else ""
                Triple(added, if (added) "Đã tạo luật $rv" else "Luật không hợp lệ/trùng", if (cid.isNotBlank()) "APP_FIREWALL_RULE_ID:$cid" else "")
            }
            else -> Triple(false, cls.safetyReason, "")
        }
    }

    companion object {
        private val ROUTER_HIGH_RISK_TARGETS = setOf(AiAppCommandTarget.ROUTER_REBOOT, AiAppCommandTarget.ROUTER_FACTORY_RESET, AiAppCommandTarget.ROUTER_WIFI_PASSWORD_CHANGE)
        private val SERVICE_KEY_BY_TARGET = mapOf(
            AiAppCommandTarget.APP_WATCHDOG_CONTROL to "WATCHDOG", AiAppCommandTarget.APP_COLLECTOR_CONTROL to "COLLECTOR",
            AiAppCommandTarget.APP_AI_OBSERVER_CONTROL to "AI_OBSERVER", AiAppCommandTarget.APP_SLA_MONITOR_CONTROL to "SLA_MONITOR",
            AiAppCommandTarget.APP_THEME_CONTROL to "DARK_THEME", AiAppCommandTarget.APP_AUTO_PROFILE_SWITCH to "AUTO_PROFILE_SWITCH",
            AiAppCommandTarget.APP_DLP_THRESHOLD to "DLP_THRESHOLD"
        )
    }
}
