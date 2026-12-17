package com.lanwan.sentinel.ui.coordinators

import com.lanwan.sentinel.data.*
import com.lanwan.sentinel.engine.ai.*
import com.lanwan.sentinel.engine.mgmt.*
import com.lanwan.sentinel.engine.soc.*
import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.MainViewModel
import com.lanwan.sentinel.ui.isOrContainsJob
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.*
import java.util.UUID

/**
 * Single policy-enforced AI Command OS dispatcher:
 * - Strictly enforces `aiAutoFixSafeEnabled` across Autopilot, ReAct Live Tools, and Browser AI (**Important #10**)
 * - Streams via full `AiNetworkAnalyzer.prepareAnalysisPrompt` (`<untrusted_telemetry>`, `ANTI_PROMPT_INJECTION_RULE`,
 *   directive schemas, history, and `AiAdvancedSettings`) and resets `streamingAiText` on error (**Important #2**)
 * - Delegates all 40 live tools to [AiLiveToolExecutor] and Stage 3 verification/rollback to [AiStage3Verifier] (**Important #3**)
 */
class AiCommandOsDispatcher(
    private val repo: SentinelRepository,
    private val scope: CoroutineScope,
    private val profileCoordinator: ProfileLifecycleCoordinator,
    private val networkSweep: NetworkSweepOrchestrator,
    private val routerOps: RouterOpsController,
    private val toolbox: ToolboxDiagnosticsController,
    private val fleetSync: FleetSyncOtaController,
    private val recomputeCorrelationOffMain: suspend (Long) -> CorrelationReport = { ep -> withContext(Dispatchers.Default) { repo.recomputeCorrelation(expectedEpoch = ep) } },
    private val emitUiEvent: (AiUiEvent) -> Unit = {}, private val postToast: (String) -> Unit = {},
    private val postAlertNotif: (title: String, body: String, notifId: Int, epoch: Long) -> Unit = { _, _, _, _ -> },
    private val networkSnapshotProvider: suspend () -> LocalNetworkSnapshot = { repo.localNetwork.value },
    private val scanWifi: suspend (String) -> WifiScanSnapshot = { WifiScanSnapshot() },
    private val kernelProbe: suspend () -> PrivilegedKernelReport = { PrivilegedKernelReport() },
    private val onNotifyVpnRulesChanged: () -> Unit = {},
    private val webAdminAnalyzer: suspend (AiProviderConfig, WebPageSnapshot, String, String, AiAdvancedSettings, (String, String, String) -> Unit) -> AiNetworkAnalyzer.AiCallResult = DEFAULT_WEB_ADMIN_ANALYZER,
    private val streamAnalyzer: suspend (AiHubConfig, String, String, List<Pair<String, String>>, Double, Int, (String) -> Unit, () -> Unit) -> AiNetworkAnalyzer.AiStreamOutcome = { hub, sys, usr, hist, temp, maxTok, onTok, onReset ->
        AiNetworkAnalyzer.streamAnalyzeWithFailover(hubConfig = hub, systemPrompt = sys, userPrompt = usr, onToken = onTok, history = hist, temperature = temp, maxTokens = maxTok, onFailoverReset = onReset)
    },
    private val aiProviderTester: suspend (AiProviderConfig) -> AiNetworkAnalyzer.AiCallResult = DEFAULT_AI_PROVIDER_TESTER,
    private val onBrowserAssistFinished: () -> Unit = {},
    private val pinStore: TofuPinStore = LanTlsPinning.defaultPinStore
) {
    var onStartWatchdogIfDesired: (() -> Unit)? = null
    var onTriggerStartupCycle: (() -> Unit)? = null
    private data class AiConfigSnapshot(val profileId: String, val sessionId: String, val aiConfig: AiProviderConfig, val advancedSettings: AiAdvancedSettings)

    private val _aiBusy = MutableStateFlow(false); val aiBusy: StateFlow<Boolean> = _aiBusy.asStateFlow()
    private val _aiStatusNote = MutableStateFlow(""); val aiStatusNote: StateFlow<String> = _aiStatusNote.asStateFlow()
    private val _appCommandBusy = MutableStateFlow(false); val appCommandBusy: StateFlow<Boolean> = _appCommandBusy.asStateFlow()
    private val _browserAiBusy = MutableStateFlow(false); val browserAiBusy: StateFlow<Boolean> = _browserAiBusy.asStateFlow()
    private val _browserAiReply = MutableStateFlow(""); val browserAiReply: StateFlow<String> = _browserAiReply.asStateFlow()
    private val _browserWebActions = MutableStateFlow<List<WebDomAction>>(emptyList()); val browserWebActions: StateFlow<List<WebDomAction>> = _browserWebActions.asStateFlow()
    private val _browserRouterActions = MutableStateFlow<List<AiRouterAction>>(emptyList()); val browserRouterActions: StateFlow<List<AiRouterAction>> = _browserRouterActions.asStateFlow()
    private val _browserLastSnapshot = MutableStateFlow<WebPageSnapshot?>(null); val browserLastSnapshot: StateFlow<WebPageSnapshot?> = _browserLastSnapshot.asStateFlow()
    private val _liveAiToolEvents = MutableStateFlow<List<AiToolExecutionRecord>>(emptyList()); val liveAiToolEvents: StateFlow<List<AiToolExecutionRecord>> = _liveAiToolEvents.asStateFlow()
    private val _streamingAiText = MutableStateFlow(""); val streamingAiText: StateFlow<String> = _streamingAiText.asStateFlow()

    val aiHubConfig: StateFlow<AiHubConfig> = repo.aiHubConfig
    val playbooks: StateFlow<List<AutomationPlaybook>> = repo.playbooks
    val playbookRuns: StateFlow<List<PlaybookRunRecord>> = repo.playbookRuns

    private val aiConfigSnapshots = MainViewModel.BoundedLruMap<String, AiConfigSnapshot>(maxEntries = 64)
    private var aiAnalysisJob: Job? = null; private var browserAiJob: Job? = null; private var appCommandJob: Job? = null; private var appCommandAiJob: Job? = null

    private val stage3Verifier = AiStage3Verifier(
        repo = repo, routerOps = routerOps, toolbox = toolbox,
        recordAiAudit = ::recordAiAudit, performRollbackByUndoToken = ::performRollbackByUndoToken,
        aiProviderTester = { cfg -> if (aiProviderTester !== DEFAULT_AI_PROVIDER_TESTER) aiProviderTester(cfg) else AiNetworkAnalyzer.testProviderConnection(repo.resolveEffectiveAiHubConfig()) }
    )

    private val liveToolExecutor = AiLiveToolExecutor(
        repo = repo, profileCoordinator = profileCoordinator, networkSweep = networkSweep, routerOps = routerOps, toolbox = toolbox, fleetSync = fleetSync,
        emitUiEvent = emitUiEvent, networkSnapshotProvider = networkSnapshotProvider, scanWifi = scanWifi, kernelProbe = kernelProbe,
        browserLastSnapshotProvider = { _browserLastSnapshot.value }, buildRedactedAppStateSummary = ::buildRedactedAppStateSummary,
        openModemBrowserByAi = ::openModemBrowserByAi, navigateByAi = ::navigateByAi, executeAiAppModelConfigure = ::executeAiAppModelConfigure,
        stampCommandIdentity = ::stampCommandIdentity, formatPlaybookListSummary = ::formatPlaybookListSummary,
        managePlaybookByAi = ::managePlaybookByAi, recordAiAudit = ::recordAiAudit
    )

    fun setAiStatusNote(note: String) { _aiStatusNote.value = note }
    fun setBrowserReply(reply: String) { _browserAiReply.value = reply }

    fun cancelForProfileTransition(callerJob: Job?, cancelFullSweep: Boolean) {
        if (!aiAnalysisJob.isOrContainsJob(callerJob)) { aiAnalysisJob?.cancel(); aiAnalysisJob = null }
        if (!browserAiJob.isOrContainsJob(callerJob)) { browserAiJob = null; _browserAiBusy.value = false }
        if (!appCommandJob.isOrContainsJob(callerJob)) { appCommandJob?.cancel(); appCommandJob = null; appCommandAiJob = null; _appCommandBusy.value = false }
        val sweepJob = networkSweep.getFullSweepJobRef()
        if (sweepJob?.isActive != true && aiAnalysisJob?.isActive != true && appCommandAiJob?.isActive != true) _aiBusy.value = false
        _aiStatusNote.value = ""; if (cancelFullSweep && !sweepJob.isOrContainsJob(callerJob)) _liveAiToolEvents.value = emptyList()
        _browserAiReply.value = ""; _browserWebActions.value = emptyList(); _browserRouterActions.value = emptyList(); _browserLastSnapshot.value = null; _streamingAiText.value = ""
    }
    fun onCleared() { aiAnalysisJob?.cancel(); browserAiJob?.cancel(); appCommandJob?.cancel() }
    fun saveAiHubConfig(config: AiHubConfig): Boolean = repo.updateAiHubConfig(config).also { postToast(if (it) "Đã lưu cấu hình AI Hub (${config.slots.size} provider)" else "Lỗi lưu AI Hub vào Keystore") }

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
                val cfg = repo.aiConfig.value; val res = aiProviderTester(cfg); val latest = repo.aiConfig.value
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

    suspend fun streamAiAnalysis(
        userPrompt: String, systemPrompt: String = "Bạn là chuyên gia an ninh mạng NetSentinel OS.",
        history: List<Pair<String, String>> = emptyList(), temperature: Double = 0.15, maxTokens: Int = 4096,
        hubConfig: AiHubConfig = repo.resolveEffectiveAiHubConfig()
    ): AiNetworkAnalyzer.AiStreamOutcome {
        _streamingAiText.value = ""; val sb = StringBuilder()
        return try {
            val res = streamAnalyzer(
                hubConfig, systemPrompt, userPrompt, history, temperature, maxTokens,
                { tok -> sb.append(tok); _streamingAiText.value = sb.toString() }, { sb.clear(); _streamingAiText.value = "" }
            )
            if (!res.success) _streamingAiText.value = ""
            res
        } catch (ce: CancellationException) { _streamingAiText.value = ""; throw ce
        } catch (t: Throwable) { _streamingAiText.value = ""; AiNetworkAnalyzer.AiStreamOutcome(false, "", error = t.message ?: "Streaming error") }
    }

    fun runAiNetworkAnalysis(mode: AiAnalysisMode, customQuestion: String = "") {
        if (_aiBusy.value) return
        val cfg = repo.aiConfig.value; val hub = repo.resolveEffectiveAiHubConfig(); val hasHubSlot = hub.isConfigured
        if (!repo.isAiConfigured()) { postToast("Chưa cấu hình API Key trong Cài đặt"); return }
        val newJob = profileCoordinator.launchProfileJob(CoroutineStart.LAZY) { epoch ->
            _aiBusy.value = true; _streamingAiText.value = ""
            try {
                val snapshot = buildRedactedSnapshotAsync(epoch)
                if (epoch != repo.currentProfileEpoch()) return@launchProfileJob
                val adv = repo.aiAdvancedSettings.value
                val historyBeforeUser = repo.aiMessages.value
                val userLabel = if (customQuestion.isNotBlank()) "[${mode.labelVi}] $customQuestion" else "Phân tích mạng: ${mode.labelVi}"
                repo.appendAiMessage("user", userLabel, mode.labelVi, expectedEpoch = epoch)
                val res = if (hasHubSlot) {
                    val prepared = AiNetworkAnalyzer.prepareAnalysisPrompt(mode, snapshot, historyBeforeUser, customQuestion, adv, buildRedactedAppStateSummary())
                    val sr = streamAiAnalysis(prepared.userPrompt, prepared.systemPrompt, prepared.historyTurns, adv.temperature.toDouble().coerceIn(0.0, 1.0), adv.maxTokens.coerceIn(512, 16384), hub)
                    if (sr.success) AiNetworkAnalyzer.AiCallResult(
                        success = true, content = sr.content, modelUsed = sr.usedModel, latencyMs = sr.latencyMs,
                        suggestedRules = AiNetworkAnalyzer.extractSuggestedRules(sr.content),
                        suggestedRouterActions = RouterAutomationEngine.extractRouterActions(sr.content).filter { it.riskLevel != CommandRiskLevel.BLOCKED },
                        suggestedAppCommands = AiCommandOsEngine.extractAppCommands(sr.content).filter { it.riskLevel != CommandRiskLevel.BLOCKED }
                    ) else {
                        _streamingAiText.value = ""; AiNetworkAnalyzer.AiCallResult(false, "", error = sr.error)
                    }
                } else {
                    AiNetworkAnalyzer.analyzeSnapshot(cfg, mode, snapshot, historyBeforeUser, customQuestion, adv, { o, n, r -> handleAiModelAutoSwitched(o, n, r, epoch) }, buildRedactedAppStateSummary())
                }
                if (epoch == repo.currentProfileEpoch()) {
                    if (res.success) {
                        val rid = repo.findMatchingRouterForCurrentNetwork()?.id.orEmpty()
                        val rActs = res.suggestedRouterActions.filter { it.riskLevel != CommandRiskLevel.BLOCKED }.map { stampRouterActionIdentity(it, epoch) }
                        val aCmds = res.suggestedAppCommands.filter { it.riskLevel != CommandRiskLevel.BLOCKED }.map { stampCommandIdentity(it, epoch, if (it.target in ROUTER_HIGH_RISK_TARGETS) rid else "") }
                        val cleanTxt = AiUserReportParser.stripAllControlTags(res.content).ifBlank { res.content }
                        repo.appendAiMessage("assistant", cleanTxt, "${mode.labelVi} • ${res.latencyMs}ms", res.modelUsed, res.suggestedRules, rActs, aCmds, epoch)
                        _aiStatusNote.value = "Phân tích xong (${res.latencyMs}ms • ${res.modelUsed})"
                    } else {
                        _streamingAiText.value = ""
                        repo.appendAiMessage("assistant", "⚠ Không thể phân tích AI: ${res.error}", "Lỗi API", expectedEpoch = epoch)
                        _aiStatusNote.value = "Lỗi AI: ${res.error}"
                    }
                }
            } finally {
                if (aiAnalysisJob === currentCoroutineContext()[Job]) { _streamingAiText.value = ""; _aiBusy.value = false }
            }
        }
        aiAnalysisJob?.cancel(); aiAnalysisJob = newJob; newJob.start()
    }

    /** Important #10: Strictly enforces `aiAutoFixSafeEnabled` before allowing ANY auto-execution. */
    fun runBrowserAiAssist(snapshot: WebPageSnapshot, userGoal: String, @Suppress("UNUSED_PARAMETER") onAutoDriveWebActions: (List<WebDomAction>) -> Unit = {}) {
        if (_browserAiBusy.value) return
        val cfg = repo.aiConfig.value; val hub = repo.resolveEffectiveAiHubConfig()
        if (!repo.isAiConfigured()) { postToast("Hãy nhập API Key AI trước!"); return }
        val newJob = profileCoordinator.launchProfileJob(CoroutineStart.LAZY) { epoch ->
            _browserAiBusy.value = true; _browserLastSnapshot.value = snapshot
            try {
                val netCtx = buildRedactedSnapshotAsync(epoch)
                if (epoch != repo.currentProfileEpoch()) return@launchProfileJob
                val adv = repo.aiAdvancedSettings.value
                val autoFixOn = repo.aiAutoObserver.value.aiAutoFixSafeEnabled
                val effectiveAuthority = if (!autoFixOn) AiAuthorityLevel.ADVISORY_ONLY else adv.authorityLevel
                val res = if (webAdminAnalyzer !== DEFAULT_WEB_ADMIN_ANALYZER) webAdminAnalyzer(cfg, snapshot, netCtx, userGoal, adv) { o, n, r -> handleAiModelAutoSwitched(o, n, r, epoch) }
                else AiNetworkAnalyzer.analyzeWebAdminPage(hub, snapshot, netCtx, userGoal, adv, { o, n, r -> handleAiModelAutoSwitched(o, n, r, epoch) }, cfg)
                if (epoch != repo.currentProfileEpoch()) return@launchProfileJob
                if (res.success) {
                    val rid = repo.findMatchingRouterForCurrentNetwork()?.id.orEmpty()
                    val allowWeb = res.suggestedWebActions.filter { WebViewAiBridge.isAllowlistedWebAction(it, snapshot.url) }
                    _browserAiReply.value = AiUserReportParser.stripAllControlTags(res.content).ifBlank { res.content }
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
                val epoch = sweep.epoch; val aiCfg = repo.aiConfig.value; val aiHub = repo.resolveEffectiveAiHubConfig(); val autoFixOn = repo.aiAutoObserver.value.enabled && repo.aiAutoObserver.value.aiAutoFixSafeEnabled
                if (!repo.isAiConfigured()) {
                    networkSweep.setAutopilotProgressForExternal(1f)
                    publishOfflineFallbackReport(cleanReq, sweep, epoch)
                    networkSweep.setFullSweepStatusForExternal("Đã hoàn tất điều tra sâu trên máy"); postToast("Đã kiểm tra sâu toàn bộ mạng!"); return@launch
                }
                _aiBusy.value = true; _liveAiToolEvents.value = emptyList(); networkSweep.setAutopilotProgressForExternal(0.80f)
                val redacted = buildRedactedSnapshotAsync(epoch); val adv = repo.aiAdvancedSettings.value; val toolsLog = mutableListOf<AiToolExecutionRecord>()
                val aiRes = AiNetworkAnalyzer.runTwoPassDeepInvestigation(
                    aiHub, redacted, cleanReq, autoFixOn, adv, { o, n, r -> handleAiModelAutoSwitched(o, n, r, epoch) },
                    buildRedactedAppStateSummary(), { liveToolExecutor.execute(it, epoch) }, { rec -> toolsLog += rec; _liveAiToolEvents.update { (it + rec).takeLast(64) } },
                    { repo.resolveEffectiveAiHubConfig() to repo.aiAdvancedSettings.value },
                    { st -> networkSweep.setFullSweepStatusForExternal(st); if (st.contains("Vòng 2")) networkSweep.setAutopilotProgressForExternal(0.89f) },
                    aiCfg
                )
                if (epoch != repo.currentProfileEpoch()) return@launch
                if (aiRes.success) finalizeAutopilotInvestigation(cleanReq, aiRes, sweep, adv, autoFixOn, toolsLog, startedAtMs)
                else {
                    publishOfflineFallbackReport(cleanReq, sweep, epoch, aiFailed = true, aiError = aiRes.error.orEmpty())
                    networkSweep.setFullSweepStatusForExternal("AI tạm lỗi (${aiRes.error})"); postToast("AI tạm lỗi: ${aiRes.error}")
                }
            } finally {
                if (networkSweep.getFullSweepJobRef() === currentCoroutineContext()[Job]) { networkSweep.clearLanScanningFlag(); _aiBusy.value = false; networkSweep.setFullSweepBusyForExternal(false) }
            }
        }
        networkSweep.getFullSweepJobRef()?.cancel(); networkSweep.setFullSweepJobRef(newJob); newJob.start()
    }

    private fun publishOfflineFallbackReport(req: String, sweep: NetworkSweepOrchestrator.UnifiedSweepResult, epoch: Long, aiFailed: Boolean = false, aiError: String = "") {
        val report = stampUserReportIdentity(AiUserReportParser.buildLocalFallbackUserReport(req, repo.localNetwork.value, repo.wanTelemetry.value, repo.devices.value, repo.wifiScan.value, sweep.correlation, sweep.forensicsReport, sweep.meshReport, sweep.deepAuditReport, aiFailed, aiError, repo.alerts.value, repo.activeShieldPacks.value), epoch)
        repo.updateFinalUserReport(report, expectedEpoch = epoch)
        AutonomyExecutionSupport.enqueueProposalsFromUserReport(repo, report, epoch)
    }

    private suspend fun finalizeAutopilotInvestigation(
        cleanReq: String, aiRes: AiNetworkAnalyzer.AiCallResult, sweep: NetworkSweepOrchestrator.UnifiedSweepResult,
        adv: AiAdvancedSettings, autoFixOn: Boolean, toolsLog: List<AiToolExecutionRecord>, startedAtMs: Long
    ) {
        val epoch = sweep.epoch; val autoLog = mutableListOf<String>(); val appliedRules = mutableListOf<AiSuggestedRule>()
        val succeededActions = mutableListOf<AiRouterAction>(); val succeededAppCmds = mutableListOf<AiAppCommand>()
        val rid = sweep.primaryRouter?.id.orEmpty()
        val effAuth = if (!autoFixOn) AiAuthorityLevel.ADVISORY_ONLY else adv.authorityLevel
        val routerProfileId = sweep.primaryRouter?.networkProfileId?.takeIf { it.isNotBlank() } ?: repo.activeProfileId.value.ifBlank { "default" }
        val (autoRaw, remRaw) = AiUserReportParser.splitActionsByAuthority(aiRes.content, effAuth)
        val (autoAppRaw, confirmAppRaw) = AiCommandOsEngine.splitAppCommandsByAuthority(aiRes.content, effAuth)
        val autoActions = autoRaw.map { stampRouterActionIdentity(it, epoch) }
        val autoAppCmds = autoAppRaw.map { stampCommandIdentity(it, epoch, if (it.target in ROUTER_HIGH_RISK_TARGETS) rid else "") }
        val pendingActions = remRaw.map { stampRouterActionIdentity(it, epoch) }.toMutableList()
        val pendingRules = aiRes.suggestedRules.toMutableList()
        val pendingAppCmds = confirmAppRaw.map { stampCommandIdentity(it, epoch, if (it.target in ROUTER_HIGH_RISK_TARGETS) rid else "") }
            .also { l -> l.filter { it.requiresExplicitConfirm }.forEach { repo.enqueuePendingHighRiskCommand(it, expectedEpoch = epoch) } }.toMutableList()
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
                prevRouterDns = MikroTikRestClient.fetchDnsServers(
                    sweep.primaryRouter.urlOrHost, sweep.primaryRouter.username, sweep.primaryRouter.password,
                    sweep.primaryRouter.allowSelfSignedLan, sweep.primaryRouter.pinnedCertSha256, networkProfileId = routerProfileId
                ).getOrNull()
            }
            for (act in autoActions) {
                if (epoch != repo.currentProfileEpoch() || !isValidCurrentExecutionIdentity(act)) { pendingActions.add(0, act); continue }
                if (act.target == RouterCommandTarget.LOCAL_DPI_RULE || sweep.primaryRouter != null) {
                    RouterAutomationEngine.executeAction(act, sweep.primaryRouter, onApplyLocalDpiRuleChecked = { t, v, d -> repo.addFirewallRule(t, v, d, expectedEpoch = epoch) }).fold(
                        onSuccess = { out ->
                            succeededActions += act; val lbl = AiUserReportParser.toPlainVietnameseActionLabel(act); autoLog += "Đã thực hiện: $lbl"
                            val effRb = if (act.target == RouterCommandTarget.MIKROTIK_DNS_HARDEN && prevRouterDns != null) "/ip dns set servers=${prevRouterDns.ifBlank { "\"\"" }}" else act.rollbackHint
                            repo.addRouterExecutionLog(sweep.primaryRouter?.name ?: "Tường lửa máy", "[AI ${effAuth.labelVi}] $lbl", true, out, effRb, expectedEpoch = epoch)
                            if (act.target == RouterCommandTarget.LOCAL_DPI_RULE) {
                                val cid = repo.rules.value.firstOrNull { it.value.equals(act.payload.trim(), true) }?.id.orEmpty()
                                val ruleUndo = if (cid.isNotBlank()) "APP_FIREWALL_RULE_ID:$cid" else "APP_FIREWALL_RULE:${act.payload.trim()}"
                                recordAiAudit(AiCommandSubsystem.SECURITY_VPN, "APP_FIREWALL_RULE", "${act.action}:${act.payload}", "Tự động áp dụng luật DPI ${act.payload}", true, autoExecuted = true, rollback = act.rollbackHint, undoToken = ruleUndo, epoch = epoch)
                            }
                        },
                        onFailure = { err -> repo.addRouterExecutionLog(sweep.primaryRouter?.name ?: "Tường lửa máy", "[AI] ${act.description}", false, err.message ?: "Lỗi", act.rollbackHint, expectedEpoch = epoch); pendingActions.add(0, act) }
                    )
                } else pendingActions.add(0, act)
            }
        } else { pendingActions.addAll(0, autoActions); pendingAppCmds.addAll(0, autoAppCmds) }

        val verified = stage3Verifier.verifyPostFix(sweep, appliedRules, succeededActions, succeededAppCmds, toolsLog, prevRouterDns, startedAtMs, autoLog)
        if (epoch != repo.currentProfileEpoch()) return
        val postCorr = recomputeCorrelationOffMain(epoch); val score = minOf(repo.computeSecurityScore(), postCorr.healthScore).coerceIn(0, 100)
        val status = when { postCorr.findings.any { it.severity == AlertSeverity.CRITICAL } || score < 55 -> SimpleHealthStatus.NGUY_HIEM; postCorr.findings.isNotEmpty() || score < 85 -> SimpleHealthStatus.CAN_CHU_Y; else -> SimpleHealthStatus.AN_TOAN }
        val activeCfgNow = repo.aiConfig.value
        val modelStatusStr = buildString { append(activeCfgNow.selectedModel.ifBlank { aiRes.modelUsed }); if (activeCfgNow.lastTestStatus.isNotBlank()) append(" • ${activeCfgNow.lastTestStatus}") }
        val finalPendingApp = pendingAppCmds.distinctBy { it.id }
        val finalReport = AiUserReportParser.parseFinalUserReport(aiRes.content, cleanReq, aiRes.modelUsed, autoLog, pendingActions, pendingRules, repo.devices.value.size, repo.wifiScan.value.accessPoints.size, status, aiRes.deepDossier, sweep.forensicsReport, verified, score, aiRes.toolHistory, finalPendingApp, modelStatusStr)
        repo.updateFinalUserReport(finalReport, expectedEpoch = epoch)
        AutonomyExecutionSupport.enqueueProposalsFromUserReport(repo, finalReport, epoch)
        val mappedSev = when (finalReport.status) { SimpleHealthStatus.NGUY_HIEM -> AlertSeverity.CRITICAL; SimpleHealthStatus.CAN_CHU_Y -> AlertSeverity.WARNING; SimpleHealthStatus.AN_TOAN -> AlertSeverity.INFO }
        val fallbackAction = finalReport.foundIssues.firstOrNull()?.howToFix ?: finalReport.bestAdvice.firstOrNull() ?: "Mạng ổn định, không cần thao tác thêm."
        repo.updateAiExecutiveVerdict(AiExecutiveVerdict(finalReport.generatedAtMs, mappedSev, finalReport.headline, finalReport.plainSummary, fallbackAction, aiRes.modelUsed, pendingRules, pendingActions, finalPendingApp), expectedEpoch = epoch)
        repo.appendAiMessage("user", cleanReq, "Trợ lý AI", expectedEpoch = epoch)
        repo.appendAiMessage("assistant", "**${finalReport.headline}**\n\n${finalReport.plainSummary}", "AI Tự xử lý • ${aiRes.latencyMs}ms", aiRes.modelUsed, pendingRules, pendingActions, finalPendingApp, epoch)
        if (finalReport.status == SimpleHealthStatus.NGUY_HIEM) postAlertNotif("Cảnh báo Mạng: ${finalReport.headline}", finalReport.plainSummary, BackgroundWatchdogService.NOTIF_AUTOPILOT_ALERT, epoch)
        networkSweep.setAutopilotProgressForExternal(1f); networkSweep.setFullSweepStatusForExternal("Hoàn tất! Đã kiểm tra xong toàn bộ mạng."); postToast(finalReport.headline)
    }

    /** Important #9: Passes `meshReport` AND `deepAudit` into `computePostureFingerprint`. */
    fun runFull360SweepAndAiObserve(triggerAi: Boolean = true) {
        if (networkSweep.fullSweepBusy.value) return
        val newJob = scope.launch(start = CoroutineStart.LAZY) {
            val myJob = currentCoroutineContext()[Job]; networkSweep.setFullSweepBusyForExternal(true)
            try {
                val sweep = networkSweep.performUnified360Sweep(myJob, syncLatencyTargets = false, isAutopilot = false) ?: return@launch
                val epoch = sweep.epoch; val aiCfg = repo.aiConfig.value; val aiHub = repo.resolveEffectiveAiHubConfig()
                if (triggerAi && repo.isAiConfigured()) {
                    _aiBusy.value = true; networkSweep.setFullSweepStatusForExternal("5/5 • AI Guardian tổng hợp 10 tầng cảm biến...")
                    val aiRes = AiNetworkAnalyzer.analyzeSnapshot(aiHub, AiAnalysisMode.DEEP_ROOT_CAUSE_FIX, buildRedactedSnapshotAsync(epoch), emptyList(), AiAutoSentinelEngine.buildAutonomousObserverPrompt("Quét 360°"), repo.aiAdvancedSettings.value, { o, n, r -> handleAiModelAutoSwitched(o, n, r, epoch) }, buildRedactedAppStateSummary(), aiCfg)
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
                    postToast(if (triggerAi && !repo.isAiConfigured()) "Đã quét 360°! Nhập API Key để AI đánh giá." else "Hoàn tất quét 360°")
                }
            } finally { if (networkSweep.getFullSweepJobRef() === currentCoroutineContext()[Job]) { networkSweep.clearLanScanningFlag(); _aiBusy.value = false; networkSweep.setFullSweepBusyForExternal(false) } }
        }
        networkSweep.getFullSweepJobRef()?.cancel(); networkSweep.setFullSweepJobRef(newJob); newJob.start()
    }

    fun analyzeSpecificAlertWithAi(alert: SecurityAlert) {
        val sTitle = AiNetworkAnalyzer.sanitizeUntrustedPromptField(alert.title, 120)
        val sDetail = AiNetworkAnalyzer.sanitizeUntrustedPromptField(alert.detail, 240)
        val sSrc = AiNetworkAnalyzer.sanitizeUntrustedPromptField(alert.sourceIp, 64)
        val sDst = AiNetworkAnalyzer.sanitizeUntrustedPromptField(alert.targetIp, 64)
        runAiNetworkAnalysis(AiAnalysisMode.THREAT_HUNT, "Phân tích cảnh báo [${alert.severity.labelVi}] $sTitle: $sDetail (src=$sSrc, dst=$sDst)")
    }
    fun diagnoseSpecificDeviceWithAi(device: NetworkDevice) {
        val sName = AiNetworkAnalyzer.sanitizeUntrustedPromptField(device.displayName, 80)
        val sIp = AiNetworkAnalyzer.sanitizeUntrustedPromptField(device.ip, 64)
        val sVendor = AiNetworkAnalyzer.sanitizeUntrustedPromptField(device.vendor, 80)
        val sPorts = device.openPorts.joinToString { "${it.port}/${AiNetworkAnalyzer.sanitizeUntrustedPromptField(it.service, 40)}" }
        runAiNetworkAnalysis(AiAnalysisMode.DEEP_ROOT_CAUSE_FIX, "Phân tích $sName ($sIp, $sVendor, ports=$sPorts)")
    }

    fun toggleAiAutoObserver(enabled: Boolean) {
        val curr = repo.aiAutoObserver.value
        repo.updateAiAutoObserver(curr.copy(enabled = enabled, userCustomizedAutonomy = true))
        if (enabled) {
            if (!repo.watchdogRunning.value && repo.watchdogDesiredEnabled.value) onStartWatchdogIfDesired?.invoke() ?: toolbox.toggleWatchdogService()
            postToast("Đã bật AI Guardian (${curr.cooldownMinutes} phút)")
            if ((repo.activeProfile()?.lastAutonomousCycleMs ?: 0L) <= 0L) {
                onTriggerStartupCycle?.invoke() ?: scope.launch(Dispatchers.IO) {
                    AutonomyExecutionSupport.runStandaloneForegroundCycle(repo, networkSweep.shieldPackManager, { rtr, note, ep -> routerOps.captureAutoBackup(rtr, note, ep) }, onNotifyVpnRulesChanged, pinStore)
                }
            }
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
    suspend fun undoPlaybookRun(runId: String): Boolean {
        val run = repo.playbookRuns.value.firstOrNull { it.id == runId } ?: return false
        val plan = AutomationPlaybookEngine.buildUndoPlan(run, repo.activeProfileId.value) ?: return false
        if (plan.stopPcap && repo.vpnRunning.value && repo.pcapRecording.value) toolbox.togglePcapRecording()
        return AutonomyExecutionSupport.undoPlaybookRunHeadless(repo, networkSweep.shieldPackManager, runId, onNotifyVpnRulesChanged)
            .also { if (it) postToast("Đã hoàn tác Playbook (${run.id})") }
    }

    private suspend fun buildRedactedSnapshotAsync(epoch: Long): String = withContext(Dispatchers.Default) {
        val interestingPackets = repo.packets.value.filter { it.action != PacketAction.ALLOWED || it.risk.weight >= RiskLevel.MEDIUM.weight || it.protocol == PacketProtocol.SYSLOG }
        AiNetworkAnalyzer.buildRedactedSnapshot(
            repo.activeSite()?.name.orEmpty(), repo.localNetwork.value, repo.wanTelemetry.value, repo.wifiScan.value, repo.roamingHistory.value,
            recomputeCorrelationOffMain(epoch), repo.devices.value, repo.alerts.value, repo.dlpStats.value, interestingPackets,
            repo.pingTargets.value, routerOps.mikrotikRestState.value, routerOps.mikrotikState.value, routerOps.enterpriseConnectorState.value,
            repo.routers.value, repo.activeProfileId.value, repo.activeProfile()?.name.orEmpty(),
            repo.lastForensicsReport.value, repo.lastMeshReport.value, repo.lastDeepAuditReport.value
        )
    }

    fun buildRedactedAppStateSummary(): String {
        val activeSlot = repo.resolveEffectiveAiHubConfig().effectiveActiveSlot()
        val rawAi = activeSlot?.let { "${it.model.ifBlank { it.dialect.name }}[${it.dialect.name}]" } ?: repo.aiConfig.value.selectedModel
        val aiSummary = AiNetworkAnalyzer.sanitizeUntrustedPromptField(rawAi, 80)
        val profileName = AiNetworkAnalyzer.sanitizeUntrustedPromptField(repo.activeProfile()?.name ?: "-", 80)
        return "- Mode=${repo.appMode.value.name} | AI=$aiSummary(${repo.aiAdvancedSettings.value.authorityLevel.name}) | VPN=${repo.vpnRunning.value} | Watchdog=${repo.watchdogRunning.value} | Profile=$profileName | Rules=${repo.rules.value.count { it.enabled }}/${repo.rules.value.size}"
    }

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
        val cfg = repo.aiConfig.value; val hub = repo.resolveEffectiveAiHubConfig(); val slot = hub.effectiveActiveSlot()
        if (!repo.isAiConfigured()) { postToast("Chưa nhập API Key AI!"); emitUiEvent(AiUiEvent(tabName = if (repo.appMode.value == AppExperienceMode.SIMPLE) "SETTINGS" else "WAN_TOOLS", subTab = if (repo.appMode.value == AppExperienceMode.IT_PRO) 0 else null)); return }
        val newJob = scope.launch(start = CoroutineStart.LAZY) {
            _aiBusy.value = true; _appCommandBusy.value = true; val epoch = repo.currentProfileEpoch()
            try {
                val disc = if (slot != null) AiNetworkAnalyzer.fetchAvailableModels(slot).getOrDefault(cfg.availableModels) else AiNetworkAnalyzer.fetchAvailableModels(cfg.baseUrl, cfg.apiKey).getOrDefault(cfg.availableModels)
                val fb = if (slot != null && slot.dialect != AiDialect.OPENAI_COMPAT) AiNetworkAnalyzer.probeAndSelectWorkingModel(slot, disc) else AiNetworkAnalyzer.probeAndSelectWorkingModel(cfg.copy(availableModels = disc))
                val lat = repo.aiConfig.value
                if (fb.success && (MainViewModel.canCommitPostAwaitAiConfig(lat) || repo.aiHubConfig.value.isConfigured)) {
                    val prev = lat.selectedModel; repo.updateAiConfig(lat.copy(availableModels = disc.ifEmpty { lat.availableModels }, selectedModel = fb.selectedModel, lastTestedMs = System.currentTimeMillis(), lastTestStatus = "Auto-Probe OK (${fb.latencyMs}ms)"))
                    recordAiAudit(AiCommandSubsystem.AI_MODEL, "AI_MODEL_AUTO_FALLBACK", fb.selectedModel, "Auto-Probe -> ${fb.selectedModel}", true, undoToken = if (prev.isNotBlank() && prev != fb.selectedModel) "AI_MODEL_SELECT:$prev" else "", epoch = epoch)
                    postToast("Model '${fb.selectedModel}' sẵn sàng (${fb.latencyMs}ms)!")
                } else postToast("Lỗi dò Model: ${fb.error}")
            } finally { val me = currentCoroutineContext()[Job]; if (appCommandJob === me) { val clr = MainViewModel.shouldClearAiBusyOnAppCommandFinally(me, appCommandJob, aiAnalysisJob, networkSweep.getFullSweepJobRef()); appCommandJob = null; if (appCommandAiJob === me) appCommandAiJob = null; _appCommandBusy.value = false; if (clr) _aiBusy.value = false } }
        }
        appCommandJob?.cancel(); appCommandJob = newJob; appCommandAiJob = newJob; newJob.start()
    }

    fun executeAiAppCommand(cmd: AiAppCommand) {
        if (!isValidCurrentExecutionIdentity(cmd)) { val m = "Lệnh AI không hợp lệ hoặc sai Profile/phiên"; recordAiAudit(cmd.target.subsystem, cmd.target.name, cmd.payload.take(60), m, false, cmd.riskLevel, requiresConfirm = cmd.requiresExplicitConfirm); _aiStatusNote.value = m; postToast(m); return }
        val cls = AiCommandOsEngine.classifyAppCommand(cmd.target, cmd.action, cmd.payload); if (cls.riskLevel == CommandRiskLevel.BLOCKED) { postToast(cls.safetyReason); return }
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

    internal suspend fun executeAiAppCommandInternal(cmd: AiAppCommand, epoch: Long, autoExecuted: Boolean, confirmedByUser: Boolean = false, recordAudit: Boolean = true): Triple<Boolean, String, String> {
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
            cmd.target in listOf(AiAppCommandTarget.AI_MODEL_SCAN, AiAppCommandTarget.AI_MODEL_TEST, AiAppCommandTarget.AI_MODEL_AUTO_FALLBACK, AiAppCommandTarget.AI_MODEL_SELECT) ->
                executeAiModelControl(cmd).also { undo = it.third }.let { it.first to it.second }
            cmd.target == AiAppCommandTarget.AI_MODEL_CONFIGURE -> executeAiAppModelConfigure(cmd.payload.ifBlank { cmd.action }, confirmedByUser).also { undo = it.third }.let { it.first to it.second }
            cmd.target == AiAppCommandTarget.APP_SET_EXPERIENCE_MODE -> MainViewModel.parseExperienceModeTarget(cmd.payload, cmd.action)?.let { m -> val p = repo.appMode.value; if (p != m) { repo.setAppMode(m); undo = "APP_SET_EXPERIENCE_MODE:${p.name}" }; emitUiEvent(AiUiEvent(experienceMode = m)); true to "Chế độ ${m.labelVi}" } ?: (false to "Chế độ không hợp lệ")
            cmd.target == AiAppCommandTarget.APP_NAVIGATE -> cmd.payload.split(":", "|", limit = 2).let { navigateByAi(it.getOrNull(0).orEmpty().ifBlank { cmd.action }, it.getOrNull(1)) }
            cmd.target == AiAppCommandTarget.APP_OPEN_MODEM_BROWSER -> openModemBrowserByAi(cmd.payload.ifBlank { cmd.action })
            cmd.target == AiAppCommandTarget.APP_VPN_CONTROL -> toolbox.controlVpnIdempotent(cmd.payload.ifBlank { cmd.action }).also { undo = it.third }.let { it.first to it.second }
            cmd.target == AiAppCommandTarget.APP_FIREWALL_RULE -> handleFirewallAppCommand(cmd, epoch).also { undo = it.third }.let { it.first to it.second }
            cmd.target == AiAppCommandTarget.APP_SLA_TARGET -> toolbox.manageSlaTargetByAi(cmd.payload.ifBlank { cmd.action }).also { undo = it.third }.let { it.first to it.second }
            cmd.target == AiAppCommandTarget.APP_VPS_SYNC -> fleetSync.executeVpsCommandByAi(cmd.payload.ifBlank { cmd.action }, true, epoch)
            cmd.target == AiAppCommandTarget.PROFILE_SWITCH || cmd.target == AiAppCommandTarget.PROFILE_CREATE || cmd.target == AiAppCommandTarget.PROFILE_RENAME ->
                profileCoordinator.manageProfileByAi("${cmd.target.name.removePrefix("PROFILE_")}:${cmd.payload}", epoch, true) { c, e -> stampCommandIdentity(c, e) }.also { undo = it.third }.let { it.first to it.second }
            cmd.target == AiAppCommandTarget.SITE_MANAGE -> profileCoordinator.manageSiteByAi(cmd.payload.ifBlank { cmd.action }, true)
            cmd.target == AiAppCommandTarget.PLAYBOOK_LIST -> true to formatPlaybookListSummary()
            cmd.target == AiAppCommandTarget.PLAYBOOK_MANAGE -> managePlaybookByAi(cmd.action, cmd.payload, epoch, true).also { undo = it.third }.let { it.first to it.second }
            else -> false to "Thao tác không thuộc nhóm tự động"
        }
        val finalUndo = if (ok) undo else ""
        if (recordAudit) recordAiAudit(cmd.target.subsystem, cmd.target.name, cmd.payload.take(60), msg, ok, cls.riskLevel, autoExecuted, false, cmd.rollbackHint.ifBlank { cls.defaultRollbackHint }, finalUndo, (System.nanoTime() - t0) / 1_000_000L, repo.currentProfileEpoch())
        return Triple(ok, msg, finalUndo)
    }

    private suspend fun executeAiModelControl(cmd: AiAppCommand): Triple<Boolean, String, String> {
        val cfg = repo.aiConfig.value; val hub = repo.resolveEffectiveAiHubConfig(); val slot = hub.effectiveActiveSlot()
        if (cmd.target != AiAppCommandTarget.AI_MODEL_SELECT && !repo.isAiConfigured()) return Triple(false, "Chưa nhập API Key AI", "")
        return when (cmd.target) {
            AiAppCommandTarget.AI_MODEL_SELECT -> {
                val m = cmd.payload.trim().ifBlank { cmd.action.trim() }; val prev = cfg.selectedModel
                when {
                    m.isBlank() -> Triple(false, "Thiếu tên Model AI cần chọn", "")
                    cfg.availableModels.isNotEmpty() && m !in cfg.availableModels -> Triple(false, "Model '$m' không nằm trong danh sách khả dụng", "")
                    else -> {
                        repo.updateAiConfig(cfg.copy(selectedModel = m, availableModels = (listOf(m) + cfg.availableModels).distinct()))
                        Triple(true, "Đã chuyển sang Model AI '$m'", if (prev.isNotBlank() && prev != m) "AI_MODEL_SELECT:$prev" else "")
                    }
                }
            }
            AiAppCommandTarget.AI_MODEL_SCAN -> (if (slot != null) AiNetworkAnalyzer.fetchAvailableModels(slot) else AiNetworkAnalyzer.fetchAvailableModels(cfg.baseUrl, cfg.apiKey)).fold(
                onSuccess = { models -> val lat = repo.aiConfig.value; if (!MainViewModel.canCommitPostAwaitAiConfig(lat) && !repo.aiHubConfig.value.isConfigured) Triple(false, "API Key đã bị xóa — hủy cập nhật", "") else { val ch = if (lat.selectedModel in models) lat.selectedModel else models.firstOrNull().orEmpty(); repo.updateAiConfig(lat.copy(availableModels = models, selectedModel = ch, lastTestedMs = System.currentTimeMillis(), lastTestStatus = "Quét được ${models.size} model")); Triple(true, "Đã quét ${models.size} Model AI (đang chọn: ${ch.ifBlank { "—" }})", "") } },
                onFailure = { e -> Triple(false, "Lỗi quét Model AI: ${e.message}", "") }
            )
            AiAppCommandTarget.AI_MODEL_TEST -> {
                val m = cmd.payload.trim().takeIf { it.isNotBlank() && !it.equals("current", true) } ?: cfg.selectedModel
                val res = if (aiProviderTester !== DEFAULT_AI_PROVIDER_TESTER) aiProviderTester(cfg.copy(selectedModel = m)) else AiNetworkAnalyzer.testProviderConnection(hub)
                val lat = repo.aiConfig.value
                if (MainViewModel.canCommitPostAwaitAiConfig(lat) || repo.aiHubConfig.value.isConfigured) repo.updateAiConfig(lat.copy(lastTestedMs = System.currentTimeMillis(), lastTestStatus = if (res.success) "OK (${res.latencyMs}ms • ${res.modelUsed})" else "Lỗi: ${res.error}"))
                Triple(res.success, if (res.success) "Model ${res.modelUsed} phản hồi tốt (${res.latencyMs}ms)" else (res.error ?: "Kiểm tra AI thất bại"), "")
            }
            AiAppCommandTarget.AI_MODEL_AUTO_FALLBACK -> {
                val prev = cfg.selectedModel; val fb = if (slot != null && slot.dialect != AiDialect.OPENAI_COMPAT) AiNetworkAnalyzer.probeAndSelectWorkingModel(slot) else AiNetworkAnalyzer.probeAndSelectWorkingModel(cfg); val lat = repo.aiConfig.value
                if (fb.success && (MainViewModel.canCommitPostAwaitAiConfig(lat) || repo.aiHubConfig.value.isConfigured)) { repo.updateAiConfig(lat.copy(selectedModel = fb.selectedModel, availableModels = (listOf(fb.selectedModel) + lat.availableModels).distinct(), lastTestedMs = System.currentTimeMillis(), lastTestStatus = "Auto-Fallback OK (${fb.latencyMs}ms • ${fb.selectedModel})")); Triple(true, "Đã dò & chọn Model khỏe nhất: ${fb.selectedModel} (${fb.latencyMs}ms)", if (prev.isNotBlank() && prev != fb.selectedModel) "AI_MODEL_SELECT:$prev" else "") } else Triple(false, if (fb.success) "API Key đã bị xóa — hủy cập nhật" else fb.error, "")
            }
            else -> Triple(false, "Lệnh AI Model không hợp lệ", "")
        }
    }

    private fun handleFirewallAppCommand(cmd: AiAppCommand, epoch: Long): Triple<Boolean, String, String> {
        val raw = cmd.payload.trim(); val typeStr = raw.substringBefore("::", cmd.action).trim().uppercase(); val valStr = raw.substringAfter("::", raw).trim()
        val rType = when (typeStr) { "BLOCK_DOMAIN", "DOMAIN" -> RuleType.BLOCK_DOMAIN; "BLOCK_PORT", "PORT" -> RuleType.BLOCK_PORT; else -> RuleType.BLOCK_IP }
        val verb = when { cmd.action.equals("DISABLE", true) || typeStr == "DISABLE" -> "DISABLE"; cmd.action.equals("DELETE", true) || typeStr == "DELETE" -> "DELETE"; cmd.action.equals("ENABLE", true) || typeStr == "ENABLE" -> "ENABLE"; cmd.action.equals("TOGGLE", true) || typeStr == "TOGGLE" -> "TOGGLE"; else -> "ADD" }
        val ex = repo.rules.value.firstOrNull { it.id == valStr || it.value.equals(valStr, true) }
        return when (verb) {
            "DISABLE", "ENABLE", "TOGGLE" -> if (ex == null) Triple(false, "Không thấy luật '$valStr'", "") else {
                val nextOn = when (verb) { "ENABLE" -> true; "DISABLE" -> false; else -> !ex.enabled }
                repo.setFirewallRuleEnabled(ex.id, nextOn, expectedEpoch = epoch)
                val undo = if (verb == "TOGGLE") "APP_FIREWALL_TOGGLE:${ex.id}" else if (nextOn) "APP_FIREWALL_DISABLE:${ex.id}" else "APP_FIREWALL_ENABLE:${ex.id}"
                Triple(true, "Đã cập nhật luật '${ex.value}'", undo)
            }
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
                repo.removePendingHighRiskCommand(cmd.id, expectedEpoch = epoch)
                val (ok, msg, undo) = executeConfirmedHighRiskCommand(cmd, epoch, myJob)
                val cls = AiCommandOsEngine.classifyAppCommand(cmd.target, cmd.action, cmd.payload)
                recordAiAudit(cmd.target.subsystem, cmd.target.name, cmd.payload.take(60), msg, ok, CommandRiskLevel.HIGH_IMPACT, false, true, cmd.rollbackHint.ifBlank { cls.defaultRollbackHint }, if (ok) undo else "", (System.nanoTime() - t0) / 1_000_000L, repo.currentProfileEpoch())
                _aiStatusNote.value = msg; postToast(msg)
            } finally { if (appCommandJob === currentCoroutineContext()[Job]) { appCommandJob = null; _appCommandBusy.value = false } }
        }
        appCommandJob?.cancel(); appCommandJob = newJob; newJob.start()
    }

    internal suspend fun executeConfirmedHighRiskCommand(cmd: AiAppCommand, epoch: Long, callerJob: Job? = null): Triple<Boolean, String, String> {
        val cls = AiCommandOsEngine.classifyAppCommand(cmd.target, cmd.action, cmd.payload)
        if (cls.riskLevel == CommandRiskLevel.BLOCKED) return Triple(false, cls.safetyReason, "")
        var undo = ""
        val (ok, msg) = when (cmd.target) {
            AiAppCommandTarget.ROUTER_REBOOT, AiAppCommandTarget.ROUTER_FACTORY_RESET, AiAppCommandTarget.ROUTER_WIFI_PASSWORD_CHANGE -> routerOps.executeConfirmedRouterHighRisk(cmd, epoch)
            AiAppCommandTarget.PROFILE_DELETE, AiAppCommandTarget.PROFILE_RESET_DATA -> profileCoordinator.approveProfileDeleteOrReset(cmd.target, cmd.payload, callerJob)
            AiAppCommandTarget.WIPE_CREDENTIALS -> { wipeAllEncryptedCredentials(); true to "Đã xóa sạch credential Keystore" }
            AiAppCommandTarget.DISABLE_SECURITY_SHIELD -> { val up = "${cmd.action} ${cmd.payload}".uppercase(); val f = up.contains("FLAG_SECURE") || !up.contains("BIOMETRIC"); val b = up.contains("BIOMETRIC") || up.contains("ALL"); if (f) repo.setFlagSecure(false); if (b) repo.setBiometricLock(false); undo = if (f && b) "DISABLE_SECURITY_SHIELD:ALL" else if (b) "DISABLE_SECURITY_SHIELD:BIOMETRIC" else "DISABLE_SECURITY_SHIELD:FLAG_SECURE"; true to "Đã tắt lá chắn bảo mật" }
            AiAppCommandTarget.AI_MODEL_CONFIGURE -> executeAiAppModelConfigure(if (cmd.action.equals("CLEAR_API_KEY", true) && cmd.payload.isBlank()) "apiKey=" else cmd.payload.ifBlank { cmd.action }, true).also { undo = it.third }.let { it.first to it.second }
            else -> executeAiAppCommandInternal(cmd, epoch, false, confirmedByUser = true, recordAudit = false).also { undo = it.third }.let { it.first to it.second }
        }
        return Triple(ok, msg, if (ok) undo else "")
    }

    fun rejectHighRiskCommand(cmd: AiAppCommand) {
        val epoch = repo.currentProfileEpoch(); repo.removePendingHighRiskCommand(cmd.id, expectedEpoch = epoch)
        recordAiAudit(cmd.target.subsystem, cmd.target.name, cmd.payload.take(60), "Người dùng đã từ chối: ${cmd.description}", false, CommandRiskLevel.HIGH_IMPACT, requiresConfirm = true, rollback = cmd.rollbackHint, epoch = epoch)
        postToast("Đã bỏ qua thao tác '${AiCommandOsEngine.toPlainVietnameseAppCommandLabel(cmd)}'")
    }

    internal suspend fun performRollbackByUndoToken(token: String, fallbackLabel: String = ""): Pair<Boolean, String> {
        val cmdKey = token.substringBefore(":"); val arg = token.substringAfter(":", ""); var ok = true; var msg = "Đã hoàn tác '${fallbackLabel.ifBlank { cmdKey }}'"
        val svc = SERVICE_KEY_BY_TARGET.entries.firstOrNull { it.key.name == cmdKey }?.value
        when {
            svc != null -> toolbox.setServiceStateIdempotent(svc, arg).let { ok = it.first; msg = it.second }
            cmdKey in AutonomyExecutionSupport.FIVE_TOKEN_UNDO_KEYS -> return AutonomyExecutionSupport.performFiveTokenRollback(
                repo, token, fallbackLabel, networkSweep.shieldPackManager, onNotifyVpnRulesChanged, ::undoPlaybookRun,
                { m -> m.trim().takeIf { it.isNotBlank() }?.let { repo.updateAiConfig(repo.aiConfig.value.copy(selectedModel = it)) } }, pinStore
            )
            cmdKey == "AI_MODEL_CONFIGURE" -> aiConfigSnapshots.get(arg)?.takeIf { it.sessionId == repo.sessionId && it.profileId == repo.activeProfileId.value }?.let { repo.updateAiConfig(it.aiConfig); updateAiAdvancedSettings(it.advancedSettings); aiConfigSnapshots.remove(arg) } ?: run { ok = false; msg = "Không thấy snapshot AI ($arg)" }
            cmdKey == "APP_SET_EXPERIENCE_MODE" -> runCatching { AppExperienceMode.valueOf(arg) }.getOrNull()?.let { profileCoordinator.setAppExperienceMode(it); emitUiEvent(AiUiEvent(experienceMode = it)) } ?: run { ok = false }
            cmdKey == "APP_VPN_CONTROL" -> toolbox.controlVpnIdempotent(arg).let { ok = it.first; msg = it.second }
            cmdKey == "APP_FIREWALL_ENABLE" -> ok = repo.setFirewallRuleEnabled(arg, true)
            cmdKey == "APP_FIREWALL_DISABLE" -> ok = repo.setFirewallRuleEnabled(arg, false)
            cmdKey == "APP_FIREWALL_TOGGLE" -> repo.rules.value.firstOrNull { it.id == arg }?.let { repo.toggleFirewallRule(arg) } ?: run { ok = false }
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
        val (tab, sub) = if (isSimple) {
            val simpleTarget = resolveSimpleAiNavTarget(norm) ?: return false to "Màn hình không hợp lệ: '$rawTarget'"
            if (simpleTarget == "MODEM_BROWSER" && rawUrl.isNotBlank()) { resolvedUrl = rawUrl; toolbox.setBrowserUrlDirect(rawUrl) }
            simpleTarget to null
        } else {
            when (norm) {
                "HOME", "AI_SOC", "AI_SIMPLE" -> "AI_SOC" to (parsedSub?.coerceIn(0, 2) ?: 0)
                "MODEM_BROWSER", "BROWSER" -> { if (rawUrl.isNotBlank()) { resolvedUrl = rawUrl; toolbox.setBrowserUrlDirect(rawUrl) }; "BROWSER" to null }
                "DEVICES" -> "DEVICES" to null
                "SETTINGS", "AI_HUB", "AI_SETTINGS" -> "AI_SOC" to 2
                else -> (NAV_IT_PRO_ROUTES[norm] ?: return false to "Màn hình không hợp lệ: '$rawTarget'").let { it.first to if (it.second >= 0) it.second else (parsedSub ?: 0) }
            }
        }
        emitUiEvent(AiUiEvent(tabName = tab, subTab = sub, browserUrl = resolvedUrl)); return true to "Đã mở $tab"
    }

    private suspend fun openModemBrowserByAi(rawUrlOrGateway: String): Pair<Boolean, String> {
        val raw = rawUrlOrGateway.trim(); val gw = repo.localNetwork.value.gatewayIp.ifBlank { "192.168.1.1" }
        val targetUrl = when { raw.isBlank() || raw.equals("gateway", true) || raw.equals("open", true) -> toolbox.probeGatewayDefaultUrl(gw); raw.contains("://") || raw.startsWith("javascript:", true) -> raw; else -> toolbox.probeGatewayDefaultUrl(raw) }
        if (!WebViewAiBridge.isAllowlistedBrowserUrl(targetUrl, toolbox.browserUrl.value)) return false to "Từ chối URL ngoài LAN: $targetUrl"
        toolbox.setBrowserUrlDirect(targetUrl); emitUiEvent(AiUiEvent(tabName = if (repo.appMode.value == AppExperienceMode.SIMPLE) "MODEM_BROWSER" else "BROWSER", browserUrl = targetUrl))
        return true to "Đã mở Trình duyệt tại $targetUrl"
    }
    internal suspend fun executeAiLiveToolForTest(call: AiToolCall, epoch: Long = repo.currentProfileEpoch()): Pair<Boolean, String> = liveToolExecutor.execute(call, epoch)
    fun formatPlaybookListSummary(): String = buildString { appendLine("Playbook tự động (${repo.playbooks.value.size}):"); repo.playbooks.value.forEach { appendLine("- ${it.id} [${if (it.enabled) "BẬT" else "TẮT"}] | ${it.name}") } }.trim()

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
        private val DEFAULT_WEB_ADMIN_ANALYZER: suspend (AiProviderConfig, WebPageSnapshot, String, String, AiAdvancedSettings, (String, String, String) -> Unit) -> AiNetworkAnalyzer.AiCallResult = { cfg, page, netCtx, goal, adv, onSw -> AiNetworkAnalyzer.analyzeWebAdminPage(cfg, page, netCtx, goal, adv, onSw) }
        private val DEFAULT_AI_PROVIDER_TESTER: suspend (AiProviderConfig) -> AiNetworkAnalyzer.AiCallResult = { AiNetworkAnalyzer.testProviderConnection(it) }
        private val ROUTER_HIGH_RISK_TARGETS = setOf(AiAppCommandTarget.ROUTER_REBOOT, AiAppCommandTarget.ROUTER_FACTORY_RESET, AiAppCommandTarget.ROUTER_WIFI_PASSWORD_CHANGE)
        private val NAV_IT_PRO_ROUTES = mapOf(
            "AI_CONSOLE" to ("AI_SOC" to 1), "CONSOLE" to ("AI_SOC" to 1), "DASHBOARD" to ("DASHBOARD" to 0), "NOC" to ("DASHBOARD" to 0),
            "PACKETS" to ("DASHBOARD" to 1), "DPI" to ("DASHBOARD" to 1), "FIREWALL" to ("DASHBOARD" to 2), "PROTECTION" to ("DASHBOARD" to 2),
            "SHIELD" to ("DASHBOARD" to 2), "IDS" to ("DASHBOARD" to 3), "ALERTS" to ("DASHBOARD" to 3),
            "WAN_TOOLS" to ("WAN_TOOLS" to 0), "WAN" to ("WAN_TOOLS" to 0), "SPEED" to ("WAN_TOOLS" to 0), "TOOLBOX" to ("WAN_TOOLS" to 1), "TOOLS" to ("WAN_TOOLS" to 1)
        )
        private val SERVICE_KEY_BY_TARGET = mapOf(
            AiAppCommandTarget.APP_WATCHDOG_CONTROL to "WATCHDOG", AiAppCommandTarget.APP_COLLECTOR_CONTROL to "COLLECTOR",
            AiAppCommandTarget.APP_AI_OBSERVER_CONTROL to "AI_OBSERVER", AiAppCommandTarget.APP_SLA_MONITOR_CONTROL to "SLA_MONITOR",
            AiAppCommandTarget.APP_THEME_CONTROL to "DARK_THEME", AiAppCommandTarget.APP_AUTO_PROFILE_SWITCH to "AUTO_PROFILE_SWITCH", AiAppCommandTarget.APP_DLP_THRESHOLD to "DLP_THRESHOLD"
        )

        private val SIMPLE_NAV_TARGETS = mapOf(
            "HOME" to "HOME", "DASHBOARD" to "HOME", "NOC" to "HOME", "AUTOPILOT" to "HOME", "PROPOSALS" to "HOME",
            "ALERTS" to "ALERTS", "IDS" to "ALERTS", "FIREWALL" to "FIREWALL", "PACKETS" to "FIREWALL",
            "PROTECTION" to "PROTECTION", "SHIELD" to "PROTECTION", "PLAYBOOKS" to "PROTECTION", "DPI" to "PROTECTION",
            "AI_HUB" to "AI_HUB", "AI_SETTINGS" to "AI_HUB", "DEVICES" to "DEVICES", "LAN" to "DEVICES", "WIFI" to "DEVICES", "MESH" to "DEVICES",
            "SETTINGS" to "SETTINGS", "WAN_TOOLS" to "SETTINGS", "WAN" to "SETTINGS", "SPEED" to "SETTINGS", "TOOLBOX" to "SETTINGS", "TOOLS" to "SETTINGS", "OTA" to "SETTINGS",
            "AI_SOC" to "AI_SOC", "AI_SIMPLE" to "AI_SOC", "AI_ASK" to "AI_SOC", "AI_CONSOLE" to "AI_SOC", "CONSOLE" to "AI_SOC",
            "MODEM_BROWSER" to "MODEM_BROWSER", "BROWSER" to "MODEM_BROWSER"
        )

        internal fun resolveSimpleAiNavTarget(rawTarget: String): String? = SIMPLE_NAV_TARGETS[rawTarget.trim().uppercase(java.util.Locale.ROOT)]
    }
}
