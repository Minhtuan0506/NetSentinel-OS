package com.lanwan.sentinel.ui.coordinators

import com.lanwan.sentinel.data.SentinelRepository
import com.lanwan.sentinel.data.TofuPinStore
import com.lanwan.sentinel.engine.ai.AiCommandOsEngine
import com.lanwan.sentinel.engine.ai.AiNetworkAnalyzer
import com.lanwan.sentinel.engine.ai.AiUserReportParser
import com.lanwan.sentinel.engine.mgmt.LanTlsPinning
import com.lanwan.sentinel.engine.mgmt.RouterAutomationEngine
import com.lanwan.sentinel.engine.mgmt.WebViewAiBridge
import com.lanwan.sentinel.engine.soc.AiAutonomyOrchestrator
import com.lanwan.sentinel.engine.soc.AutonomyExecutionSupport
import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.MainViewModel
import com.lanwan.sentinel.ui.isOrContainsJob
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.first
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicReference

/**
 * Coordinates v3.1.0 Autonomous AI Network OS lifecycle:
 * - Foreground startup & Android 14+/16 FGS-safe Watchdog bootstrap (`onAppForegrounded`)
 * - Consumer Master Autonomy toggle & keyless AI Observer toggle
 * - Proposal queue approval (fail-closed session/profile/epoch bound for HIGH_IMPACT), secondary action & dismiss
 * - Unified 5-token Undo (`APP_FIREWALL_RULE_ID`, `PACK_ENABLE`, `PLAYBOOK_RUN`, `AI_MODEL_SELECT`, `ROUTER_ROLLBACK`)
 */
class AutonomyCoordinator(
    private val repo: SentinelRepository,
    private val scope: CoroutineScope,
    private val profileCoordinator: ProfileLifecycleCoordinator,
    private val networkSweep: NetworkSweepOrchestrator,
    private val routerOps: RouterOpsController,
    private val toolbox: ToolboxDiagnosticsController,
    private val fleetSync: FleetSyncOtaController,
    private val watchdogStarter: () -> Result<Unit> = { Result.success(Unit) },
    private val watchdogStopper: () -> Result<Unit> = { Result.success(Unit) },
    private val startTimedPcap60s: suspend (Long) -> Boolean = { false },
    private val runTargetedDeepAudit: suspend (Long) -> Unit = { epoch ->
        AutonomyExecutionSupport.runHeadlessTargetedDeepAudit(repo, epoch)
    },
    private val verifyDnsHealthy: suspend () -> Boolean = { AutonomyExecutionSupport.defaultVerifyDnsHealthy(repo) },
    private val pinStore: TofuPinStore = LanTlsPinning.defaultPinStore,
    private val onNotifyVpnRulesChanged: () -> Unit = {},
    private val callCloudObserver: suspend (AiHubConfig, String, String, AiAdvancedSettings) -> AiNetworkAnalyzer.AiCallResult = { hub, snap, prompt, adv ->
        AiNetworkAnalyzer.analyzeSnapshot(hub, AiAnalysisMode.SOC_DIAGNOSIS, snap, emptyList(), prompt, adv)
    },
    private val executeConfirmedHighRiskAppCommand: suspend (AiAppCommand, Long) -> Triple<Boolean, String, String> = { cmd, ep ->
        executeConfirmedAppCommandFallback(repo, profileCoordinator, networkSweep, routerOps, fleetSync, cmd, ep, onNotifyVpnRulesChanged)
    },
    private val undoPlaybookRunFn: suspend (String) -> Boolean = { runId ->
        AutonomyExecutionSupport.undoPlaybookRunHeadless(repo, networkSweep.shieldPackManager, runId, onNotifyVpnRulesChanged)
    },
    private val selectAiModelFn: (String) -> Unit = { model ->
        model.trim().takeIf { it.isNotBlank() }?.let { m ->
            repo.updateAiConfig(repo.aiConfig.value.copy(selectedModel = m))
        }
    },
    private val inDozeProvider: () -> Boolean = { false },
    private val nowMsProvider: () -> Long = { System.currentTimeMillis() },
    private val postToast: (String) -> Unit = {},
    private val isAppInForeground: () -> Boolean = { true }
) {
    private var startupSweepJob: Job? = null
    private val cycleJobRef = AtomicReference<Job?>(null)
    private val supersededCycleJobs = ArrayDeque<Job>()
    private val cycleScheduleLock = Any()
    private var proposalExecJob: Job? = null
    private val proposalExecLock = Any()
    private val inFlightUndoIds = ConcurrentHashMap.newKeySet<String>()

    internal fun awaitProposalExecJob(): Job? = proposalExecJob

    fun cancelForProfileTransition(callerJob: Job?) {
        if (!startupSweepJob.isOrContainsJob(callerJob)) { startupSweepJob?.cancel(); startupSweepJob = null }
        synchronized(cycleScheduleLock) {
            val curCycle = cycleJobRef.get()
            if (!curCycle.isOrContainsJob(callerJob)) {
                curCycle?.cancel()
                cycleJobRef.compareAndSet(curCycle, null)
            }
            val iter = supersededCycleJobs.iterator()
            while (iter.hasNext()) {
                val sup = iter.next()
                if (!sup.isOrContainsJob(callerJob)) {
                    sup.cancel()
                    iter.remove()
                }
            }
        }
        if (!proposalExecJob.isOrContainsJob(callerJob)) { proposalExecJob?.cancel(); proposalExecJob = null }
    }

    fun onCleared() {
        startupSweepJob?.cancel()
        synchronized(cycleScheduleLock) {
            cycleJobRef.getAndSet(null)?.cancel()
            supersededCycleJobs.forEach { it.cancel() }
            supersededCycleJobs.clear()
        }
        proposalExecJob?.cancel()
    }

    internal fun startWatchdogSafely(): Boolean {
        val res = try {
            watchdogStarter()
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            Result.failure(t)
        }
        return if (res.isSuccess) true else {
            repo.setWatchdogRunning(false)
            false
        }
    }

    internal fun stopWatchdogSafely(): Boolean {
        val res = try {
            watchdogStopper()
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            Result.failure(t)
        }
        if (res.isSuccess) repo.setWatchdogRunning(false)
        return res.isSuccess
    }

    fun startWatchdogIfDesiredAndEnabled(): Boolean {
        val obs = repo.aiAutoObserver.value
        return if (obs.enabled && repo.watchdogDesiredEnabled.value && !repo.watchdogRunning.value) {
            startWatchdogSafely()
        } else false
    }

    fun onAppForegrounded() {
        val hydratedNow = repo.isHydrated.value
        if (hydratedNow) {
            val obs = repo.aiAutoObserver.value
            if (obs.enabled && repo.watchdogDesiredEnabled.value && !repo.watchdogRunning.value && isAppInForeground()) {
                startWatchdogSafely()
            }
            if (!obs.enabled || !obs.autonomousStartupSweepEnabled) return
        }
        if (startupSweepJob?.isActive == true) return
        startupSweepJob = scope.launch(Dispatchers.IO) {
            repo.awaitHydrated()
            val latestObs = repo.aiAutoObserver.value
            if (!hydratedNow && latestObs.enabled && repo.watchdogDesiredEnabled.value && !repo.watchdogRunning.value && isAppInForeground()) {
                startWatchdogSafely()
            }
            if (latestObs.enabled && latestObs.autonomousStartupSweepEnabled && isAppInForeground()) {
                profileCoordinator.awaitPendingNetworkRefresh()
                val postRefreshObs = repo.aiAutoObserver.value
                if (postRefreshObs.enabled && postRefreshObs.autonomousStartupSweepEnabled && isAppInForeground()) {
                    runAutonomousCycleIfDue(AiAutonomyOrchestrator.TriggerSource.FOREGROUND_STARTUP, forceRun = false)
                }
            }
        }
    }

    fun toggleAiAutoObserver(enabled: Boolean) {
        val curr = repo.aiAutoObserver.value
        repo.updateAiAutoObserver(curr.copy(enabled = enabled, userCustomizedAutonomy = true))
        if (enabled) {
            startWatchdogIfDesiredAndEnabled()
            postToast("Đã bật AI Guardian (${curr.cooldownMinutes} phút)")
            if ((repo.activeProfile()?.lastAutonomousCycleMs ?: 0L) <= 0L) {
                scheduleAutonomousCycle(AiAutonomyOrchestrator.TriggerSource.FOREGROUND_STARTUP, forceRun = false)
            }
        } else {
            postToast("Đã tắt AI Guardian tự động")
        }
    }

    fun setConsumerAutonomyMasterEnabled(enabled: Boolean) {
        val curr = repo.aiAutoObserver.value
        repo.updateAiAutoObserver(
            curr.copy(
                enabled = enabled,
                aiAutoFixSafeEnabled = enabled,
                userCustomizedAutonomy = true
            )
        )
        repo.setWatchdogDesiredEnabled(enabled)
        if (enabled) {
            if (!repo.watchdogRunning.value) startWatchdogSafely()
        } else {
            if (repo.watchdogRunning.value) stopWatchdogSafely()
        }
        val curStatus = repo.autonomyRuntimeStatus.value
        repo.updateAutonomyRuntimeStatus(
            curStatus.copy(
                active = enabled,
                stageLabelVi = when {
                    !enabled -> "Tự động đang tắt"
                    curStatus.runningCycle -> curStatus.stageLabelVi
                    else -> "AI đang tự bảo vệ 24/7"
                },
                engineMode = if (!enabled) "PAUSED" else if (repo.isAiConfigured()) "CLOUD_HUB" else "OFFLINE_BRAIN"
            )
        )
        postToast(if (enabled) "Đã bật AI tự động bảo vệ 24/7" else "Đã tắt AI tự động — chỉ phân tích khi bạn hỏi")
        if (enabled) {
            scheduleAutonomousCycle(AiAutonomyOrchestrator.TriggerSource.FOREGROUND_STARTUP, forceRun = false)
        }
    }

    fun onNetworkSwitched() {
        if (!repo.aiAutoObserver.value.enabled) return
        scheduleAutonomousCycle(AiAutonomyOrchestrator.TriggerSource.NETWORK_SWITCH, forceRun = false)
    }

    fun runAutonomousCycleNow() {
        scheduleAutonomousCycle(AiAutonomyOrchestrator.TriggerSource.MANUAL_AUTOPILOT, forceRun = true)
    }

    fun scheduleAutonomousCycle(
        trigger: AiAutonomyOrchestrator.TriggerSource,
        forceRun: Boolean = false
    ): Job {
        val next: Job
        val jobsToJoin: List<Job>
        synchronized(cycleScheduleLock) {
            val current = cycleJobRef.get()
            if (!forceRun && current?.isActive == true) return current
            if (forceRun) {
                supersededCycleJobs.removeAll { it.isCompleted }
                if (current != null) {
                    current.cancel()
                    if (!current.isCompleted) {
                        supersededCycleJobs.addLast(current)
                    }
                }
                jobsToJoin = supersededCycleJobs.toList()
            } else {
                jobsToJoin = emptyList()
            }
            next = profileCoordinator.launchProfileJob(CoroutineStart.LAZY) { _ ->
                withContext(Dispatchers.IO) {
                    for (j in jobsToJoin) {
                        j.cancel()
                        j.join()
                    }
                    if (jobsToJoin.isNotEmpty()) {
                        synchronized(cycleScheduleLock) {
                            supersededCycleJobs.removeAll { it.isCompleted }
                        }
                    }
                    runAutonomousCycleIfDue(trigger, forceRun = forceRun)
                }
            }
            cycleJobRef.set(next)
        }
        next.start()
        return next
    }

    suspend fun runAutonomousCycleIfDue(
        trigger: AiAutonomyOrchestrator.TriggerSource,
        forceRun: Boolean = false
    ): AiAutonomyOrchestrator.CycleOutcome = withContext(Dispatchers.IO) {
        repo.awaitHydrated()
        val observer = repo.aiAutoObserver.value
        if (!observer.enabled && !forceRun) {
            return@withContext AiAutonomyOrchestrator.CycleOutcome(
                executed = false,
                skippedReason = "PAUSED",
                engineMode = "PAUSED"
            )
        }
        val inDoze = inDozeProvider()
        if (!forceRun && inDoze) {
            return@withContext AiAutonomyOrchestrator.CycleOutcome(
                executed = false,
                skippedReason = "DOZE_IDLE"
            )
        }
        val nowMs = nowMsProvider()
        val profLastMs = repo.activeProfile()?.lastAutonomousCycleMs ?: 0L
        val cooldownMs = observer.cooldownMinutes.coerceIn(2, 120) * 60_000L
        if (!forceRun &&
            trigger != AiAutonomyOrchestrator.TriggerSource.NETWORK_SWITCH &&
            trigger != AiAutonomyOrchestrator.TriggerSource.MANUAL_AUTOPILOT &&
            profLastMs > 0L &&
            (nowMs - profLastMs) in 0L until cooldownMs
        ) {
            return@withContext AiAutonomyOrchestrator.CycleOutcome(
                executed = false,
                skippedReason = "COOLDOWN"
            )
        }
        val effectiveForce = forceRun || (profLastMs == 0L && observer.enabled)
        val ctx = AiAutonomyOrchestrator.CycleContext(
            trigger = trigger,
            profileId = repo.activeProfileId.value,
            profileEpoch = repo.currentProfileEpoch(),
            sessionId = repo.sessionId,
            allowCloudLlm = true,
            allowAct = observer.enabled && observer.aiAutoFixSafeEnabled,
            inDoze = inDoze,
            forceRun = effectiveForce,
            nowMs = nowMs
        )
        AiAutonomyOrchestrator.executeCycle(repo, ctx, buildOrchestratorDeps())
    }

    private fun buildOrchestratorDeps(): AiAutonomyOrchestrator.Dependencies =
        AiAutonomyOrchestrator.Dependencies(
            callCloudObserver = callCloudObserver,
            rebuildShieldIndex = { rules, packs ->
                networkSweep.shieldPackManager.rebuildIndexAsync(rules, packs)
                onNotifyVpnRulesChanged()
            },
            onStartTimedPcap60s = startTimedPcap60s,
            onRunTargetedDeepAudit = runTargetedDeepAudit,
            onExecuteSafeAppCommand = { cmd, epoch ->
                AutonomyExecutionSupport.executeHeadlessSafeAppCommand(
                    repo = repo,
                    cmd = cmd,
                    epoch = epoch,
                    shieldPackManager = networkSweep.shieldPackManager,
                    onNotifyVpnRulesChanged = onNotifyVpnRulesChanged
                )
            },
            onCaptureAutoBackup = { router, note, epoch ->
                routerOps.captureAutoBackup(router, note, epoch)
            },
            verifyDnsHealthy = verifyDnsHealthy,
            pinStore = pinStore
        )

    fun approveRepairProposal(
        proposal: AiRepairProposal,
        onRequestVpn: (VpnInspectionMode) -> Unit = {},
        onOpenModemBrowser: (String) -> Unit = {}
    ) {
        val epoch = repo.currentProfileEpoch()
        val activeProfileId = repo.activeProfileId.value
        val active = repo.aiProposals.value.firstOrNull {
            it.status == AiProposalStatus.PENDING &&
                (it.id == proposal.id || (activeProfileId.isNotBlank() && it.id == "$activeProfileId::${proposal.id}"))
        }
        if (active == null) {
            if (proposal.isHighImpact) {
                auditHighImpactRejection(proposal, activeProfileId, epoch, "Từ chối đề xuất rủi ro cao: không còn tồn tại trong hàng đợi")
            } else {
                postToast("Đề xuất không còn hiệu lực")
            }
            return
        }
        val effectiveHighImpact = active.isHighImpact || proposal.isHighImpact
        if (effectiveHighImpact) {
            val identityOk = repo.sessionId.isNotBlank() &&
                proposal.sessionId == repo.sessionId &&
                active.sessionId == repo.sessionId &&
                proposal.profileId == activeProfileId &&
                active.profileId == activeProfileId &&
                epoch > 0L &&
                proposal.profileEpoch == epoch &&
                active.profileEpoch == epoch
            if (!identityOk) {
                auditHighImpactRejection(active, activeProfileId, epoch, "Từ chối thực thi đề xuất rủi ro cao: sai phiên hoặc Profile đã thay đổi")
                return
            }
        }

        when (active.kind) {
            AiProposalKind.ENABLE_VPN_SHIELD -> {
                val targetMode = active.targetMode ?: proposal.targetMode ?: VpnInspectionMode.FULL_DPI
                if (repo.vpnRunning.value) {
                    toolbox.setVpnModeAndNotify(targetMode)
                    repo.resolveAiProposal(active.id, AiProposalStatus.APPROVED, expectedEpoch = epoch)
                } else {
                    // Keep PENDING until VPN transitions to running; SentinelRepository.setVpnRunning(true) resolves it.
                    onRequestVpn(targetMode)
                }
            }

            AiProposalKind.OPEN_MODEM_BROWSER -> {
                val url = (active.targetUrl.ifBlank { proposal.targetUrl }).trim()
                if (!WebViewAiBridge.isAllowlistedBrowserUrl(url, toolbox.browserUrl.value)) {
                    postToast("Từ chối URL không nằm trong mạng nội bộ: $url")
                    return
                }
                toolbox.setBrowserUrlDirect(url)
                onOpenModemBrowser(url)
                repo.resolveAiProposal(active.id, AiProposalStatus.APPROVED, expectedEpoch = epoch)
            }

            AiProposalKind.QUARANTINE_STRANGER -> {
                val ip = (active.targetDeviceIp.ifBlank { proposal.targetDeviceIp }).trim()
                if (ip.isBlank() || !SentinelRepository.isValidFirewallRuleValue(RuleType.BLOCK_IP, ip)) {
                    postToast("Địa chỉ IP thiết bị không hợp lệ")
                    return
                }
                val added = repo.addFirewallRule(
                    type = RuleType.BLOCK_IP,
                    value = ip,
                    description = "[Người dùng duyệt] Chặn thiết bị lạ $ip",
                    expectedEpoch = epoch,
                    origin = "USER_APPROVED"
                )
                if (added) {
                    val savedId = repo.rules.value.firstOrNull {
                        it.type == RuleType.BLOCK_IP && it.value.equals(ip, ignoreCase = true)
                    }?.id.orEmpty()
                    profileCoordinator.launchProfileJob {
                        networkSweep.shieldPackManager.rebuildIndexAsync(repo.rules.value, repo.activeShieldPacks.value)
                        onNotifyVpnRulesChanged()
                    }
                    repo.recordAiAutoAction(
                        AiAutoActionRecord(
                            id = "",
                            profileId = activeProfileId,
                            timestampMs = nowMsProvider(),
                            source = "USER_APPROVED",
                            titleVi = "Đã chặn thiết bị lạ $ip",
                            detailVi = active.reasonVi,
                            verifiedOk = true,
                            undoToken = if (savedId.isNotBlank()) "APP_FIREWALL_RULE_ID:$savedId" else "APP_FIREWALL_RULE:$ip",
                            undoPayload = ip
                        ),
                        expectedEpoch = epoch
                    )
                }
                if (!repo.vpnRunning.value || repo.vpnMode.value != VpnInspectionMode.FULL_DPI) {
                    repo.upsertAiProposal(
                        AiRepairProposal(
                            id = "",
                            dedupKey = "VPN_SHIELD:ENABLE",
                            profileId = activeProfileId,
                            kind = AiProposalKind.ENABLE_VPN_SHIELD,
                            severity = AlertSeverity.HIGH,
                            titleVi = if (repo.vpnRunning.value) "Nâng Lá chắn VPN sang Full DPI" else "Bật Lá chắn VPN DPI để thực thi chặn",
                            reasonVi = "Đã thêm luật chặn $ip — chạm 1 lần để kích hoạt Full DPI.",
                            actionLabelVi = if (repo.vpnRunning.value) "Bật Full DPI" else "Bật Lá chắn",
                            targetMode = VpnInspectionMode.FULL_DPI,
                            createdAtMs = nowMsProvider()
                        ),
                        expectedEpoch = epoch
                    )
                }
                repo.resolveAiProposal(active.id, AiProposalStatus.APPROVED, expectedEpoch = epoch)
                postToast(if (added) "Đã chặn thiết bị $ip" else "Luật chặn $ip đã tồn tại")
            }

            AiProposalKind.SUGGESTED_FIREWALL_RULE -> {
                val sug = active.suggestedRule ?: proposal.suggestedRule ?: run {
                    postToast("Thiếu thông tin luật tường lửa")
                    return
                }
                val added = repo.addFirewallRule(
                    type = sug.type,
                    value = sug.value,
                    description = "[Người dùng duyệt] ${sug.reason}",
                    expectedEpoch = epoch,
                    origin = "USER_APPROVED"
                )
                if (added) {
                    val savedId = repo.rules.value.firstOrNull {
                        it.type == sug.type && it.value.equals(sug.value.trim(), ignoreCase = true)
                    }?.id.orEmpty()
                    profileCoordinator.launchProfileJob {
                        networkSweep.shieldPackManager.rebuildIndexAsync(repo.rules.value, repo.activeShieldPacks.value)
                        onNotifyVpnRulesChanged()
                    }
                    repo.recordAiAutoAction(
                        AiAutoActionRecord(
                            id = "",
                            profileId = activeProfileId,
                            timestampMs = nowMsProvider(),
                            source = "USER_APPROVED",
                            titleVi = "Đã bật chặn ${sug.type.labelVi}: ${sug.value}",
                            detailVi = sug.reason,
                            verifiedOk = true,
                            undoToken = if (savedId.isNotBlank()) "APP_FIREWALL_RULE_ID:$savedId" else "APP_FIREWALL_RULE:${sug.value.trim()}",
                            undoPayload = sug.value.trim()
                        ),
                        expectedEpoch = epoch
                    )
                }
                repo.resolveAiProposal(active.id, AiProposalStatus.APPROVED, expectedEpoch = epoch)
                postToast(if (added) "Đã áp dụng luật chặn ${sug.value}" else "Luật ${sug.value} đã có hoặc không hợp lệ")
            }

            AiProposalKind.HIGH_RISK_APP_COMMAND -> approveHighRiskAppCommandProposal(active, proposal, activeProfileId, epoch)
            AiProposalKind.HIGH_RISK_ROUTER_ACTION -> approveHighRiskRouterProposal(active, proposal, activeProfileId, epoch)
        }
    }

    private fun approveHighRiskAppCommandProposal(
        active: AiRepairProposal,
        submitted: AiRepairProposal,
        activeProfileId: String,
        epoch: Long
    ) {
        val cmd = active.appCommand ?: submitted.appCommand ?: run {
            postToast("Thiếu thông tin lệnh ứng dụng")
            return
        }
        val cls = AiCommandOsEngine.classifyAppCommand(cmd.target, cmd.action, cmd.payload)
        if (cls.riskLevel == CommandRiskLevel.BLOCKED) {
            auditHighImpactRejection(active, activeProfileId, epoch, cls.safetyReason)
            return
        }
        val isHighImpactCmd = active.isHighImpact ||
            submitted.isHighImpact ||
            cmd.requiresExplicitConfirm ||
            cmd.riskLevel == CommandRiskLevel.HIGH_IMPACT ||
            cls.requiresExplicitConfirm ||
            cls.riskLevel == CommandRiskLevel.HIGH_IMPACT
        val queued = repo.pendingHighRiskCommands.value.firstOrNull { it.id == cmd.id }
        if (isHighImpactCmd) {
            val cmdIdentityOk = MainViewModel.isValidExecutionIdentity(
                cmd.sessionId, cmd.profileId, cmd.profileEpoch, repo.sessionId, activeProfileId, epoch
            )
            val queueConflict = queued != null && !MainViewModel.isExactHighRiskApprovalMatch(
                cmd, queued, repo.sessionId, activeProfileId, epoch
            )
            if (!cmdIdentityOk || queueConflict) {
                auditHighImpactRejection(active, activeProfileId, epoch, "Từ chối lệnh ứng dụng rủi ro cao: sai danh tính phiên/Profile")
                return
            }
        }
        synchronized(proposalExecLock) {
            if (proposalExecJob?.isActive == true) return
            proposalExecJob = profileCoordinator.launchProfileJob { runEpoch ->
                val currentProfileId = repo.activeProfileId.value
                val effectiveCmd = if (isHighImpactCmd) {
                    cmd
                } else {
                    cmd.copy(sessionId = repo.sessionId, profileId = currentProfileId, profileEpoch = runEpoch)
                }
                if (queued != null) {
                    repo.removePendingHighRiskCommand(effectiveCmd.id, expectedEpoch = runEpoch)
                }
                val (ok, msg, undoTok) = executeConfirmedHighRiskAppCommand(effectiveCmd, runEpoch)
                if (ok && runEpoch == repo.currentProfileEpoch()) {
                    repo.recordAiAutoAction(
                        AiAutoActionRecord(
                            id = "",
                            profileId = currentProfileId,
                            timestampMs = nowMsProvider(),
                            source = "USER_APPROVED",
                            titleVi = AiCommandOsEngine.toPlainVietnameseAppCommandLabel(effectiveCmd),
                            detailVi = msg,
                            verifiedOk = true,
                            undoToken = undoTok,
                            undoPayload = effectiveCmd.payload
                        ),
                        expectedEpoch = runEpoch
                    )
                    repo.resolveAiProposal(active.id, AiProposalStatus.APPROVED, expectedEpoch = runEpoch)
                }
                postToast(msg)
            }
        }
    }

    private fun approveHighRiskRouterProposal(
        active: AiRepairProposal,
        submitted: AiRepairProposal,
        activeProfileId: String,
        epoch: Long
    ) {
        val routerAct = active.routerAction ?: submitted.routerAction ?: run {
            postToast("Thiếu thông tin thao tác Router")
            return
        }
        val (liveRisk, liveReason) = RouterAutomationEngine.classifySafety(
            routerAct.target,
            routerAct.action,
            routerAct.payload
        )
        if (routerAct.riskLevel == CommandRiskLevel.BLOCKED || liveRisk == CommandRiskLevel.BLOCKED) {
            auditHighImpactRejection(active, activeProfileId, epoch, liveReason.ifBlank { "Từ chối thao tác Router bị cấm" })
            return
        }
        val isHighImpactRouterAct = active.isHighImpact ||
            submitted.isHighImpact ||
            routerAct.riskLevel == CommandRiskLevel.HIGH_IMPACT ||
            liveRisk == CommandRiskLevel.HIGH_IMPACT ||
            routerAct.target in HIGH_IMPACT_ROUTER_TARGETS
        if (isHighImpactRouterAct && !MainViewModel.isValidExecutionIdentity(
                routerAct.sessionId, routerAct.profileId, routerAct.profileEpoch, repo.sessionId, activeProfileId, epoch
            )
        ) {
            auditHighImpactRejection(active, activeProfileId, epoch, "Từ chối lệnh Router rủi ro cao: sai danh tính phiên/Profile")
            return
        }
        synchronized(proposalExecLock) {
            if (proposalExecJob?.isActive == true) return
            proposalExecJob = profileCoordinator.launchProfileJob { runEpoch ->
                withTimeoutOrNull(15_000L) {
                    routerOps.routerActionBusy.first { !it }
                }
                if (runEpoch != repo.currentProfileEpoch()) return@launchProfileJob
                val currentProfileId = repo.activeProfileId.value
                val effectiveAct = if (isHighImpactRouterAct) {
                    routerAct
                } else {
                    routerAct.copy(sessionId = repo.sessionId, profileId = currentProfileId, profileEpoch = runEpoch)
                }
                val prevTopLogId = repo.routerExecLogs.value.firstOrNull()?.id
                routerOps.executeAiRouterAction(effectiveAct)
                withTimeoutOrNull(15_000L) {
                    routerOps.awaitableRouterActionJob()?.join()
                }
                val latestLog = repo.routerExecLogs.value.firstOrNull()
                val succeeded = latestLog != null && latestLog.id != prevTopLogId && latestLog.success
                if (succeeded && runEpoch == repo.currentProfileEpoch()) {
                    repo.recordAiAutoAction(
                        AiAutoActionRecord(
                            id = "",
                            profileId = currentProfileId,
                            timestampMs = nowMsProvider(),
                            source = "USER_APPROVED",
                            titleVi = AiUserReportParser.toPlainVietnameseActionLabel(effectiveAct),
                            detailVi = latestLog!!.output,
                            verifiedOk = true,
                            undoToken = "",
                            undoPayload = "${effectiveAct.target.name}::${effectiveAct.payload}"
                        ),
                        expectedEpoch = runEpoch
                    )
                    repo.resolveAiProposal(active.id, AiProposalStatus.APPROVED, expectedEpoch = runEpoch)
                }
            }
        }
    }

    private fun auditHighImpactRejection(
        proposal: AiRepairProposal,
        activeProfileId: String,
        epoch: Long,
        reason: String
    ) {
        repo.addAiCommandAuditEntry(
            AiCommandAuditEntry(
                id = "aud-${UUID.randomUUID().toString().take(8)}",
                profileId = activeProfileId,
                subsystem = AiCommandSubsystem.SECURITY_VPN,
                commandName = "PROPOSAL_${proposal.kind.name}",
                targetLabel = proposal.titleVi.take(60),
                summary = reason,
                success = false,
                riskLevel = CommandRiskLevel.HIGH_IMPACT,
                requiresConfirm = true
            ),
            expectedEpoch = epoch
        )
        postToast(reason)
    }

    fun secondaryActionRepairProposal(proposal: AiRepairProposal) {
        if (proposal.kind != AiProposalKind.QUARANTINE_STRANGER || proposal.targetDeviceIp.isBlank()) return
        val ip = proposal.targetDeviceIp.trim()
        repo.setDeviceTrusted(ip, true)
        repo.resolveAiProposal(proposal.id, AiProposalStatus.APPROVED, expectedEpoch = repo.currentProfileEpoch())
        postToast("Đã đánh dấu là máy nhà mình")
    }

    fun dismissRepairProposal(proposalId: String): Boolean =
        repo.dismissAiProposal(proposalId, expectedEpoch = repo.currentProfileEpoch(), nowMs = nowMsProvider())

    suspend fun undoAutoAction(actionId: String): Boolean {
        val pid = repo.activeProfileId.value
        val record = repo.aiAutoActions.value.firstOrNull {
            it.id == actionId || (pid.isNotBlank() && it.id == "$pid::$actionId")
        }
        if (record == null || record.undone || !AutonomyExecutionSupport.isUndoableToken(record.undoToken)) {
            postToast("Không thể hoàn tác thao tác này")
            return false
        }
        if (!inFlightUndoIds.add(record.id)) return false
        return try {
            val latest = repo.aiAutoActions.value.firstOrNull { it.id == record.id }
            if (latest == null || latest.undone) return false
            val epoch = repo.currentProfileEpoch()
            val (ok, msg) = AutonomyExecutionSupport.performFiveTokenRollback(
                repo = repo,
                token = latest.undoToken,
                fallbackLabel = latest.titleVi,
                shieldPackManager = networkSweep.shieldPackManager,
                onNotifyVpnRulesChanged = onNotifyVpnRulesChanged,
                undoPlaybookRun = undoPlaybookRunFn,
                selectAiModel = selectAiModelFn,
                pinStore = pinStore,
                actionRecordOverride = latest
            )
            if (!ok) {
                postToast(msg)
                return false
            }
            val marked = repo.markAiAutoActionUndone(latest.id, expectedEpoch = epoch)
            postToast(msg)
            marked
        } finally {
            inFlightUndoIds.remove(record.id)
        }
    }

    companion object {
        private val HIGH_IMPACT_ROUTER_TARGETS = setOf(
            RouterCommandTarget.MIKROTIK_ISOLATE_WAN,
            RouterCommandTarget.SSH_CLI,
            RouterCommandTarget.MIKROTIK_REST
        )

        private suspend fun executeConfirmedAppCommandFallback(
            repo: SentinelRepository,
            profileCoordinator: ProfileLifecycleCoordinator,
            networkSweep: NetworkSweepOrchestrator,
            routerOps: RouterOpsController,
            fleetSync: FleetSyncOtaController,
            cmd: AiAppCommand,
            epoch: Long,
            onNotifyVpnRulesChanged: () -> Unit = {}
        ): Triple<Boolean, String, String> = when (cmd.target) {
            AiAppCommandTarget.ROUTER_REBOOT,
            AiAppCommandTarget.ROUTER_FACTORY_RESET,
            AiAppCommandTarget.ROUTER_WIFI_PASSWORD_CHANGE ->
                routerOps.executeConfirmedRouterHighRisk(cmd, epoch).let { Triple(it.first, it.second, "") }
            AiAppCommandTarget.PROFILE_DELETE,
            AiAppCommandTarget.PROFILE_RESET_DATA ->
                profileCoordinator.approveProfileDeleteOrReset(cmd.target, cmd.payload, null).let { Triple(it.first, it.second, "") }
            AiAppCommandTarget.WIPE_CREDENTIALS -> {
                repo.wipeAllVaultCredentials()
                Triple(true, "Đã xóa sạch credential Keystore", "")
            }
            AiAppCommandTarget.DISABLE_SECURITY_SHIELD -> {
                val up = "${cmd.action} ${cmd.payload}".uppercase()
                val f = up.contains("FLAG_SECURE") || !up.contains("BIOMETRIC")
                val b = up.contains("BIOMETRIC") || up.contains("ALL")
                if (f) repo.setFlagSecure(false)
                if (b) repo.setBiometricLock(false)
                val undo = if (f && b) "DISABLE_SECURITY_SHIELD:ALL" else if (b) "DISABLE_SECURITY_SHIELD:BIOMETRIC" else "DISABLE_SECURITY_SHIELD:FLAG_SECURE"
                Triple(true, "Đã tắt lá chắn bảo mật", undo)
            }
            AiAppCommandTarget.APP_VPS_SYNC ->
                fleetSync.executeVpsCommandByAi(cmd.payload.ifBlank { cmd.action }, true, epoch).let { Triple(it.first, it.second, "") }
            else ->
                AutonomyExecutionSupport.executeHeadlessSafeAppCommand(repo, cmd, epoch, networkSweep.shieldPackManager, onNotifyVpnRulesChanged)
        }
    }
}
