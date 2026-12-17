package com.lanwan.sentinel.engine.soc

import com.lanwan.sentinel.data.SentinelRepository
import com.lanwan.sentinel.data.TofuPinStore
import com.lanwan.sentinel.engine.ai.AiCommandOsEngine
import com.lanwan.sentinel.engine.ai.AiNetworkAnalyzer
import com.lanwan.sentinel.engine.ai.AiUserReportParser
import com.lanwan.sentinel.engine.ai.OfflineRemediationEngine
import com.lanwan.sentinel.engine.dpi.ShieldPackManager
import com.lanwan.sentinel.engine.lan.DeepNetworkForensicsEngine
import com.lanwan.sentinel.engine.lan.UpnpIgdAuditor
import com.lanwan.sentinel.engine.mgmt.LanTlsPinning
import com.lanwan.sentinel.engine.mgmt.MikroTikRestClient
import com.lanwan.sentinel.engine.mgmt.RouterAutomationEngine
import com.lanwan.sentinel.engine.vps.VpsSyncClient
import com.lanwan.sentinel.engine.wan.WanMonitorEngine
import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.MainViewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.net.InetAddress

/**
 * Pure SOC/Engine support routines shared across [BackgroundWatchdogService],
 * [com.lanwan.sentinel.ui.coordinators.AutonomyCoordinator], and
 * [com.lanwan.sentinel.ui.coordinators.AiCommandOsDispatcher]:
 * - Unified 5-token Undo (`APP_FIREWALL_RULE_ID`, `PACK_ENABLE`, `PLAYBOOK_RUN`, `AI_MODEL_SELECT`, `ROUTER_ROLLBACK`)
 * - Headless safe app command execution (never emits UI navigation)
 * - Headless targeted deep audit (never writes `lastFinalUserReport`)
 * - Proposal generation from read-only `AiFinalUserReport`
 */
internal object AutonomyExecutionSupport {

    val FIVE_TOKEN_UNDO_KEYS = setOf(
        "APP_FIREWALL_RULE_ID",
        "APP_FIREWALL_RULE",
        "PACK_ENABLE",
        "PLAYBOOK_RUN",
        "AI_MODEL_SELECT",
        "ROUTER_ROLLBACK"
    )

    val SUPPORTED_UNDO_KEYS = FIVE_TOKEN_UNDO_KEYS + setOf(
        "DISABLE_SECURITY_SHIELD",
        "APP_DLP_THRESHOLD",
        "APP_AUTO_PROFILE_SWITCH",
        "APP_SLA_TARGET",
        "PLAYBOOK_MANAGE"
    )

    fun isUndoableToken(token: String): Boolean {
        val clean = token.trim()
        if (clean.isEmpty()) return false
        val key = clean.substringBefore(':').trim()
        if (key !in SUPPORTED_UNDO_KEYS) return false
        return clean.substringAfter(':', "").trim().isNotEmpty()
    }

    suspend fun runStandaloneForegroundCycle(
        repo: SentinelRepository,
        shieldPackManager: ShieldPackManager,
        onCaptureAutoBackup: suspend (RouterProfile, String, Long) -> Unit,
        onNotifyVpnRulesChanged: () -> Unit,
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore
    ): AiAutonomyOrchestrator.CycleOutcome = AiAutonomyOrchestrator.executeCycle(
        repo = repo,
        ctx = AiAutonomyOrchestrator.CycleContext(
            trigger = AiAutonomyOrchestrator.TriggerSource.FOREGROUND_STARTUP,
            profileId = repo.activeProfileId.value,
            profileEpoch = repo.currentProfileEpoch(),
            sessionId = repo.sessionId
        ),
        deps = AiAutonomyOrchestrator.Dependencies(
            rebuildShieldIndex = { rules, packs ->
                shieldPackManager.rebuildIndexAsync(rules, packs)
                onNotifyVpnRulesChanged()
            },
            onExecuteSafeAppCommand = { cmd, ep ->
                executeHeadlessSafeAppCommand(repo, cmd, ep, shieldPackManager, onNotifyVpnRulesChanged)
            },
            onCaptureAutoBackup = onCaptureAutoBackup,
            verifyDnsHealthy = { defaultVerifyDnsHealthy(repo) },
            pinStore = pinStore
        )
    )

    suspend fun performFiveTokenRollback(
        repo: SentinelRepository,
        token: String,
        fallbackLabel: String = "",
        shieldPackManager: ShieldPackManager,
        onNotifyVpnRulesChanged: () -> Unit,
        undoPlaybookRun: suspend (String) -> Boolean,
        selectAiModel: (String) -> Unit,
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore,
        actionRecordOverride: AiAutoActionRecord? = null
    ): Pair<Boolean, String> {
        val cmdKey = token.substringBefore(":")
        val arg = token.substringAfter(":", "")
        val epoch = repo.currentProfileEpoch()
        return when (cmdKey) {
            "APP_FIREWALL_RULE_ID", "APP_FIREWALL_RULE" -> {
                val payloadSpec = actionRecordOverride?.undoPayload
                    ?.takeIf { it.contains("::") }
                    ?.let { AiAutonomyOrchestrator.parseAppFirewallRuleSpec(it) }
                val argSpec = AiAutonomyOrchestrator.parseAppFirewallRuleSpec(arg)
                val expectedType = payloadSpec?.first ?: if (cmdKey == "APP_FIREWALL_RULE") argSpec?.first else null
                val targetValue = argSpec?.second ?: payloadSpec?.second ?: arg

                val byId = repo.rules.value.firstOrNull { it.id == arg }
                val rule = when {
                    byId != null && (expectedType == null || byId.type == expectedType) -> byId
                    byId != null && cmdKey == "APP_FIREWALL_RULE_ID" && payloadSpec == null -> byId
                    else -> repo.rules.value.firstOrNull { r ->
                        r.value.equals(targetValue, ignoreCase = true) &&
                            (expectedType == null || r.type == expectedType)
                    }
                }
                if (rule == null) {
                    false to "Không tìm thấy luật tường lửa '$arg'"
                } else {
                    repo.deleteFirewallRule(rule.id)
                    shieldPackManager.rebuildIndexAsync(repo.rules.value, repo.activeShieldPacks.value)
                    onNotifyVpnRulesChanged()
                    true to "Đã hoàn tác luật tường lửa '${rule.value}'"
                }
            }

            "PACK_ENABLE" -> {
                val pack = ShieldPackId.entries.firstOrNull { it.name.equals(arg, ignoreCase = true) }
                if (pack == null) {
                    false to "Không tìm thấy gói bảo vệ '$arg'"
                } else {
                    repo.setShieldPackEnabled(pack, false, expectedEpoch = epoch)
                    val runIdFromOverride = actionRecordOverride?.undoPayload
                        ?.takeIf { it.contains("::") }
                        ?.substringAfter("::", "")
                        ?.trim()
                        .orEmpty()
                    val matchingRunId = runIdFromOverride.ifBlank {
                        repo.aiAutoActions.value.firstOrNull {
                            it.undoToken.equals(token, ignoreCase = true) && !it.undone && it.undoPayload.contains("::")
                        }?.undoPayload?.substringAfter("::", "")?.trim().orEmpty()
                    }.ifBlank {
                        repo.playbookRuns.value.firstOrNull { run ->
                            !run.undone && run.undoPayload.split(';', ',').any { part ->
                                part.trim().equals("PACK:${pack.name}", ignoreCase = true)
                            }
                        }?.id.orEmpty()
                    }
                    if (matchingRunId.isNotBlank()) {
                        repo.markPlaybookRunUndone(matchingRunId, expectedEpoch = epoch)
                    }
                    shieldPackManager.rebuildIndexAsync(repo.rules.value, repo.activeShieldPacks.value)
                    onNotifyVpnRulesChanged()
                    true to "Đã hoàn tác tắt gói '${pack.labelVi}'"
                }
            }

            "PLAYBOOK_RUN" -> {
                val ok = undoPlaybookRun(arg)
                ok to if (ok) "Đã hoàn tác Playbook ($arg)" else "Không thể hoàn tác Playbook ($arg)"
            }

            "AI_MODEL_SELECT" -> {
                if (arg.isBlank()) {
                    false to "Thiếu tên Model AI để hoàn tác"
                } else {
                    selectAiModel(arg)
                    true to "Đã hoàn tác Model AI về '$arg'"
                }
            }

            "ROUTER_ROLLBACK" -> executeRouterRollbackByActionId(
                repo = repo,
                actionIdArg = arg,
                fullToken = token,
                pinStore = pinStore,
                epoch = epoch,
                recordOverride = actionRecordOverride
            )

            "DISABLE_SECURITY_SHIELD" -> {
                val mode = arg.trim().uppercase()
                when (mode) {
                    "ALL" -> {
                        repo.setFlagSecure(true)
                        repo.setBiometricLock(true)
                    }
                    "BIOMETRIC" -> repo.setBiometricLock(true)
                    "FLAG_SECURE" -> repo.setFlagSecure(true)
                    else -> return false to "Không hỗ trợ hoàn tác lá chắn '$arg'"
                }
                true to "Đã bật lại lá chắn bảo mật ($mode)"
            }

            "APP_DLP_THRESHOLD" -> {
                val mb = arg.trim().toIntOrNull()?.takeIf { it in 1..2048 }
                    ?: return false to "Ngưỡng DLP hoàn tác không hợp lệ '$arg'"
                repo.setDlpThresholdMb(mb)
                true to "Đã hoàn tác ngưỡng DLP về $mb MB"
            }

            "APP_AUTO_PROFILE_SWITCH" -> {
                val wantOn = when (arg.trim().uppercase()) {
                    "ON", "START", "TRUE", "1", "ENABLE" -> true
                    "OFF", "STOP", "FALSE", "0", "DISABLE" -> false
                    else -> return false to "Trạng thái tự chuyển Profile hoàn tác không hợp lệ '$arg'"
                }
                repo.setAutoProfileSwitch(wantOn)
                true to "Đã hoàn tác tự động chuyển Profile = $wantOn"
            }

            "APP_SLA_TARGET" -> {
                val res = executeHeadlessSlaTarget(
                    repo = repo,
                    cmd = AiAppCommand(
                        target = AiAppCommandTarget.APP_SLA_TARGET,
                        action = "RESTORE",
                        payload = arg,
                        description = "Hoàn tác mục tiêu SLA"
                    ),
                    epoch = epoch
                )
                res.first to res.second
            }

            "PLAYBOOK_MANAGE" -> {
                val op = arg.substringBefore(':').trim().uppercase()
                val targetArg = arg.substringAfter(':', "").trim()
                when (op) {
                    "ENABLE", "ON", "DISABLE", "OFF" -> {
                        val pb = repo.playbooks.value.firstOrNull {
                            it.id.equals(targetArg, ignoreCase = true) || it.triggerType.name.equals(targetArg, ignoreCase = true)
                        } ?: return false to "Không thấy Playbook '$targetArg'"
                        val next = op == "ENABLE" || op == "ON"
                        val ok = repo.setPlaybookEnabled(pb.id, next, expectedEpoch = epoch)
                        ok to if (ok) "Đã hoàn tác ${if (next) "bật" else "tắt"} '${pb.name}'" else "Không thể hoàn tác Playbook"
                    }
                    "ENABLE_PACK", "DISABLE_PACK" -> {
                        val pack = ShieldPackId.entries.firstOrNull { it.name.equals(targetArg, ignoreCase = true) }
                            ?: return false to "Không thấy Pack '$targetArg'"
                        val en = op == "ENABLE_PACK"
                        repo.setShieldPackEnabled(pack, en, expectedEpoch = epoch)
                        shieldPackManager.rebuildIndexAsync(repo.rules.value, repo.activeShieldPacks.value)
                        onNotifyVpnRulesChanged()
                        true to "Đã hoàn tác Pack ${pack.labelVi}=$en"
                    }
                    else -> false to "Không hỗ trợ hoàn tác Playbook '$arg'"
                }
            }

            else -> false to "Không hỗ trợ hoàn tác '${fallbackLabel.ifBlank { cmdKey }}'"
        }
    }

    private suspend fun executeRouterRollbackByActionId(
        repo: SentinelRepository,
        actionIdArg: String,
        fullToken: String,
        pinStore: TofuPinStore,
        epoch: Long,
        recordOverride: AiAutoActionRecord?
    ): Pair<Boolean, String> {
        val pid = repo.activeProfileId.value
        val record = recordOverride ?: repo.aiAutoActions.value.firstOrNull {
            it.id == actionIdArg || (pid.isNotBlank() && it.id == "$pid::$actionIdArg") || it.undoToken == fullToken
        } ?: return false to "Không tìm thấy bản ghi Router để hoàn tác"

        val parts = record.undoPayload.trim().split("::", limit = 3)
        val op = parts.getOrNull(0)?.trim()?.uppercase().orEmpty()
        val routerId = parts.getOrNull(1)?.trim().orEmpty()
        val detail = parts.getOrNull(2).orEmpty()
        if (routerId.isBlank()) return false to "Thiếu ID Router trong dữ liệu hoàn tác"

        val router = repo.routers.value.firstOrNull { it.id == routerId }
            ?: return false to "Router ($routerId) không còn trong cấu hình"
        if (router.networkProfileId.isNotBlank() && pid.isNotBlank() && router.networkProfileId != pid) {
            return false to "Từ chối hoàn tác chéo Profile trên Router '${router.name}'"
        }
        val profileScoped = router.networkProfileId.ifBlank { pid }.ifBlank { "default" }

        return when (op) {
            "DNS" -> {
                val res = MikroTikRestClient.setDnsServers(
                    baseUrl = router.urlOrHost,
                    username = router.username,
                    password = router.password,
                    serversCsv = detail,
                    allowSelfSignedLan = router.allowSelfSignedLan,
                    pinnedCertSha256 = router.pinnedCertSha256,
                    networkProfileId = profileScoped,
                    pinStore = pinStore
                )
                res.fold(
                    onSuccess = {
                        val label = detail.ifBlank { "mặc định ISP" }
                        repo.addRouterExecutionLog(router.name, "Hoàn tác DNS Router -> $label", true, it, expectedEpoch = epoch)
                        true to "Đã hoàn tác DNS Router '${router.name}' về '$label'"
                    },
                    onFailure = { err ->
                        val msg = err.message ?: "Không thể khôi phục DNS Router"
                        repo.addRouterExecutionLog(router.name, "Hoàn tác DNS Router -> $detail", false, msg, expectedEpoch = epoch)
                        false to msg
                    }
                )
            }

            "DROP_PORT" -> {
                val commentTag = detail.trim()
                if (commentTag.isBlank()) return false to "Thiếu nhãn rule firewall để hoàn tác"
                val res = MikroTikRestClient.removeFirewallFilterByComment(
                    baseUrl = router.urlOrHost,
                    username = router.username,
                    password = router.password,
                    commentTag = commentTag,
                    allowSelfSignedLan = router.allowSelfSignedLan,
                    pinnedCertSha256 = router.pinnedCertSha256,
                    networkProfileId = profileScoped,
                    pinStore = pinStore
                )
                res.fold(
                    onSuccess = { removedCount ->
                        repo.addRouterExecutionLog(router.name, "Hoàn tác gỡ rule comment=$commentTag", true, "Đã gỡ $removedCount rule", expectedEpoch = epoch)
                        true to "Đã hoàn tác gỡ luật chặn cổng trên '${router.name}' ($removedCount rule)"
                    },
                    onFailure = { err ->
                        val msg = err.message ?: "Không thể gỡ rule firewall Router"
                        repo.addRouterExecutionLog(router.name, "Hoàn tác gỡ rule comment=$commentTag", false, msg, expectedEpoch = epoch)
                        false to msg
                    }
                )
            }

            else -> false to "Không hỗ trợ định dạng hoàn tác Router '$op'"
        }
    }

    suspend fun undoPlaybookRunHeadless(
        repo: SentinelRepository,
        shieldPackManager: ShieldPackManager,
        runId: String,
        onNotifyVpnRulesChanged: () -> Unit
    ): Boolean {
        val epoch = repo.currentProfileEpoch()
        val run = repo.playbookRuns.value.firstOrNull { it.id == runId } ?: return false
        val plan = AutomationPlaybookEngine.buildUndoPlan(run, repo.activeProfileId.value) ?: return false
        var indexDirty = false
        plan.removeRuleId?.let { repo.deleteFirewallRule(it); indexDirty = true }
        plan.disablePackId?.let { repo.setShieldPackEnabled(it, false, expectedEpoch = epoch); indexDirty = true }
        if (indexDirty) {
            shieldPackManager.rebuildIndexAsync(repo.rules.value, repo.activeShieldPacks.value)
            onNotifyVpnRulesChanged()
        }
        return repo.markPlaybookRunUndone(run.id, expectedEpoch = epoch)
    }

    suspend fun defaultVerifyDnsHealthy(repo: SentinelRepository): Boolean = withContext(Dispatchers.IO) {
        val localDns = repo.localNetwork.value.dnsServers.firstOrNull()
        val (integrityOk, _) = WanMonitorEngine.verifyDnsIntegrity(localDns)
        when {
            integrityOk -> true
            localDns.isNullOrBlank() -> runCatching { InetAddress.getAllByName("one.one.one.one").isNotEmpty() }.getOrDefault(false)
            else -> false
        }
    }

    suspend fun runHeadlessTargetedDeepAudit(repo: SentinelRepository, epoch: Long) {
        if (epoch != repo.currentProfileEpoch()) return
        val snap = repo.localNetwork.value
        val isCellular = snap.transportType.equals("CELLULAR", ignoreCase = true)
        val forensicsPair = withTimeoutOrNull(12_000L) {
            DeepNetworkForensicsEngine.runDeepForensics(
                localNet = snap,
                wan = repo.wanTelemetry.value,
                wifiScan = repo.wifiScan.value,
                devices = repo.devices.value,
                vpnRunning = repo.vpnRunning.value
            )
        }
        val upnpProbe = if (!isCellular && snap.gatewayIp.isNotBlank()) {
            withTimeoutOrNull(3_000L) { UpnpIgdAuditor.auditGatewayUpnpIgd(snap.gatewayIp) }
        } else null
        if (epoch != repo.currentProfileEpoch()) return
        if (forensicsPair != null) {
            val (forensicsRes, auditedDevs) = forensicsPair
            if (auditedDevs.isNotEmpty()) repo.upsertDevices(auditedDevs, markMissingOffline = false, expectedEpoch = epoch)
            repo.updateForensicsReport(forensicsRes, expectedEpoch = epoch)
        }
        if (upnpProbe != null && epoch == repo.currentProfileEpoch()) {
            val prev = repo.lastDeepAuditReport.value
            val nextAudit = prev?.copy(
                auditedAtMs = maxOf(prev.auditedAtMs, upnpProbe.auditedAtMs),
                upnpIgdReport = upnpProbe
            ) ?: DeepSystemAuditReport(auditedAtMs = upnpProbe.auditedAtMs, upnpIgdReport = upnpProbe)
            repo.updateDeepAuditReport(nextAudit, expectedEpoch = epoch)
        }
        repo.recomputeCorrelation(expectedEpoch = epoch)
    }

    suspend fun executeHeadlessSafeAppCommand(
        repo: SentinelRepository,
        cmd: AiAppCommand,
        epoch: Long,
        shieldPackManager: ShieldPackManager,
        onNotifyVpnRulesChanged: () -> Unit
    ): Triple<Boolean, String, String> {
        if (epoch != repo.currentProfileEpoch()) return Triple(false, "Profile mạng đã thay đổi", "")
        if (!AiAutonomyOrchestrator.isAllowedInAutonomyAct(cmd)) return Triple(false, "Lệnh không thuộc phạm vi chạy nền an toàn", "")

        return when (cmd.target) {
            AiAppCommandTarget.AI_MODEL_SELECT -> {
                val m = cmd.payload.trim().ifBlank { cmd.action.trim() }
                val cfg = repo.aiConfig.value
                val prev = cfg.selectedModel
                when {
                    m.isBlank() -> Triple(false, "Thiếu tên Model AI", "")
                    cfg.availableModels.isNotEmpty() && m !in cfg.availableModels -> Triple(false, "Model '$m' không khả dụng", "")
                    else -> {
                        repo.updateAiConfig(cfg.copy(selectedModel = m, availableModels = (listOf(m) + cfg.availableModels).distinct()))
                        val undo = if (prev.isNotBlank() && prev != m) "AI_MODEL_SELECT:$prev" else ""
                        Triple(true, "Đã chuyển sang Model AI '$m'", undo)
                    }
                }
            }

            AiAppCommandTarget.AI_MODEL_AUTO_FALLBACK -> {
                val cfg = repo.aiConfig.value
                val prev = cfg.selectedModel
                val hub = repo.resolveEffectiveAiHubConfig()
                val slot = hub.effectiveActiveSlot()
                if (!repo.isAiConfigured()) return Triple(false, "Chưa cấu hình API Key AI", "")
                val fb = if (slot != null && slot.dialect != AiDialect.OPENAI_COMPAT) {
                    AiNetworkAnalyzer.probeAndSelectWorkingModel(slot)
                } else {
                    AiNetworkAnalyzer.probeAndSelectWorkingModel(cfg)
                }
                val latest = repo.aiConfig.value
                if (fb.success && (MainViewModel.canCommitPostAwaitAiConfig(latest) || repo.aiHubConfig.value.isConfigured)) {
                    repo.updateAiConfig(
                        latest.copy(
                            selectedModel = fb.selectedModel,
                            availableModels = (listOf(fb.selectedModel) + latest.availableModels).distinct(),
                            lastTestedMs = System.currentTimeMillis(),
                            lastTestStatus = "Auto-Fallback OK (${fb.latencyMs}ms • ${fb.selectedModel})"
                        )
                    )
                    val undo = if (prev.isNotBlank() && prev != fb.selectedModel) "AI_MODEL_SELECT:$prev" else ""
                    Triple(true, "Đã dò & chọn Model khỏe nhất: ${fb.selectedModel}", undo)
                } else {
                    Triple(false, fb.error.ifBlank { "Không tìm thấy Model khả dụng" }, "")
                }
            }

            AiAppCommandTarget.APP_DLP_THRESHOLD -> {
                val mb = cmd.payload.removeSuffix("MB").removeSuffix("mb").trim().toIntOrNull()?.takeIf { it in 1..2048 }
                    ?: return Triple(false, "Ngưỡng DLP phải trong 1..2048 MB", "")
                val prevMb = repo.dlpThresholdMb.value
                repo.setDlpThresholdMb(mb)
                Triple(true, "Đã đặt ngưỡng DLP = $mb MB", if (prevMb != mb) "APP_DLP_THRESHOLD:$prevMb" else "")
            }

            AiAppCommandTarget.APP_AUTO_PROFILE_SWITCH -> {
                val wantOn = when (cmd.payload.ifBlank { cmd.action }.trim().uppercase()) {
                    "ON", "START", "TRUE", "1", "ENABLE" -> true
                    "OFF", "STOP", "FALSE", "0", "DISABLE" -> false
                    else -> null
                } ?: return Triple(false, "AUTO_PROFILE_SWITCH cần ON/OFF", "")
                val prev = repo.autoProfileSwitchEnabled.value
                repo.setAutoProfileSwitch(wantOn)
                val undo = if (prev != wantOn) "APP_AUTO_PROFILE_SWITCH:${if (prev) "ON" else "OFF"}" else ""
                Triple(true, "Tự động chuyển Profile = $wantOn", undo)
            }

            AiAppCommandTarget.APP_SLA_TARGET -> executeHeadlessSlaTarget(repo, cmd, epoch)

            AiAppCommandTarget.PLAYBOOK_MANAGE -> {
                val (op, arg) = AiCommandOsEngine.parseSafePlaybookOpArg(cmd.action, cmd.payload)
                when (op) {
                    "ENABLE", "ON", "DISABLE", "OFF", "TOGGLE" -> {
                        val pb = repo.playbooks.value.firstOrNull {
                            it.id.equals(arg, ignoreCase = true) || it.triggerType.name.equals(arg, ignoreCase = true)
                        } ?: return Triple(false, "Không thấy Playbook '$arg'", "")
                        val prev = pb.enabled
                        val next = when (op) { "ENABLE", "ON" -> true; "DISABLE", "OFF" -> false; else -> !prev }
                        val ok = repo.setPlaybookEnabled(pb.id, next, expectedEpoch = epoch)
                        val undo = if (ok && prev != next) "PLAYBOOK_MANAGE:${if (next) "DISABLE" else "ENABLE"}:${pb.id}" else ""
                        Triple(ok, "Đã ${if (next) "bật" else "tắt"} '${pb.name}'", undo)
                    }

                    "ENABLE_PACK", "DISABLE_PACK", "SHIELD_PACK" -> {
                        val pack = ShieldPackId.entries.firstOrNull { it.name.equals(arg, ignoreCase = true) }
                            ?: return Triple(false, "Không thấy Pack '$arg'", "")
                        val wasOn = pack in repo.activeShieldPacks.value
                        val en = op != "DISABLE_PACK"
                        repo.setShieldPackEnabled(pack, en, expectedEpoch = epoch)
                        shieldPackManager.rebuildIndexAsync(repo.rules.value, repo.activeShieldPacks.value)
                        onNotifyVpnRulesChanged()
                        val undo = if (wasOn != en) "PLAYBOOK_MANAGE:${if (en) "DISABLE_PACK" else "ENABLE_PACK"}:${pack.name}" else ""
                        Triple(true, "Pack ${pack.labelVi}=$en", undo)
                    }

                    "UNDO" -> {
                        val ok = undoPlaybookRunHeadless(repo, shieldPackManager, arg, onNotifyVpnRulesChanged)
                        Triple(ok, if (ok) "Đã hoàn tác Playbook $arg" else "Không thể hoàn tác $arg", "")
                    }

                    else -> Triple(false, "Thao tác Playbook nền không được hỗ trợ", "")
                }
            }

            AiAppCommandTarget.APP_VPS_SYNC -> {
                val cfg = repo.vpsConfig.value
                when (cmd.payload.ifBlank { cmd.action }.trim().uppercase()) {
                    "TEST_HEALTH", "HEALTH", "TEST" -> VpsSyncClient.testHealth(cfg).let { Triple(it.ok, it.message, "") }
                    "PUSH_SNAPSHOT", "PUSH", "SYNC" -> {
                        val corr = repo.recomputeCorrelation(expectedEpoch = epoch)
                        VpsSyncClient.pushRedactedTelemetry(
                            config = cfg, siteName = repo.activeSite()?.name.orEmpty(), localNet = repo.localNetwork.value,
                            wan = repo.wanTelemetry.value, correlation = corr, devices = repo.devices.value,
                            alerts = repo.alerts.value, wifiScan = repo.wifiScan.value,
                            networkProfileId = repo.activeProfileId.value, networkKey = repo.currentNetworkKey.value
                        ).let { Triple(it.ok, it.message, "") }
                    }
                    else -> Triple(false, "APP_VPS_SYNC nền chỉ hỗ trợ TEST_HEALTH / PUSH_SNAPSHOT", "")
                }
            }

            AiAppCommandTarget.APP_FIREWALL_RULE -> {
                val (rType, parsedVal) = AiAutonomyOrchestrator.parseAppFirewallRuleSpec(cmd.payload, cmd.action)
                    ?: return Triple(false, "Định dạng luật tường lửa không hợp lệ", "")
                val cleanVal = parsedVal.trim()
                val added = repo.addFirewallRule(
                    type = rType,
                    value = cleanVal,
                    description = "[AI Tự động] ${cmd.description}",
                    scopeToCurrentProfile = (rType == RuleType.BLOCK_PORT),
                    expectedEpoch = epoch,
                    origin = "AI_AUTONOMOUS"
                )
                if (added) {
                    val savedId = repo.rules.value.firstOrNull {
                        it.type == rType && it.value.equals(cleanVal, ignoreCase = true)
                    }?.id.orEmpty()
                    shieldPackManager.rebuildIndexAsync(repo.rules.value, repo.activeShieldPacks.value)
                    onNotifyVpnRulesChanged()
                    val undo = if (savedId.isNotBlank()) "APP_FIREWALL_RULE_ID:$savedId" else "APP_FIREWALL_RULE:$cleanVal"
                    Triple(true, "Đã bật luật $cleanVal", undo)
                } else {
                    Triple(false, "Luật '$cleanVal' không hợp lệ hoặc đã có", "")
                }
            }

            else -> Triple(false, "Lệnh không hỗ trợ chạy nền", "")
        }
    }

    private fun executeHeadlessSlaTarget(repo: SentinelRepository, cmd: AiAppCommand, epoch: Long): Triple<Boolean, String, String> {
        val clean = cmd.payload.ifBlank { cmd.action }.trim()
        val up = clean.uppercase()
        return when {
            up.startsWith("ADD:") -> {
                val parts = clean.substringAfter(":").split(":", "|")
                val label = if (parts.size >= 2) parts[0].trim() else clean.substringAfter(":").trim()
                val host = (if (parts.size >= 2) parts[1] else parts.getOrNull(0).orEmpty()).trim()
                when {
                    host.isBlank() || host.startsWith("-") || host.any { it.isWhitespace() || it in ";|&`$" } ->
                        Triple(false, "Host SLA không hợp lệ", "")
                    repo.pingTargets.value.any { it.host.equals(host, ignoreCase = true) } ->
                        Triple(true, "SLA '$host' đã có", "")
                    else -> {
                        repo.updatePingTargets(repo.pingTargets.value + PingTargetStats(label.ifBlank { host }, host), expectedEpoch = epoch)
                        Triple(true, "Đã thêm mục tiêu SLA: $host", "APP_SLA_TARGET:REMOVE:$host")
                    }
                }
            }

            up.startsWith("REMOVE:") -> {
                val host = clean.substringAfter(":").trim()
                val existing = repo.pingTargets.value.firstOrNull { it.host.equals(host, ignoreCase = true) }
                if (existing == null) {
                    Triple(false, "Không thấy SLA '$host'", "")
                } else {
                    val next = repo.pingTargets.value.filterNot { it.host.equals(host, ignoreCase = true) }
                    repo.updatePingTargets(next, expectedEpoch = epoch)
                    Triple(true, "Đã xóa mục tiêu SLA: ${existing.host}", "APP_SLA_TARGET:ADD:${existing.label}:${existing.host}")
                }
            }

            else -> Triple(false, "Cú pháp SLA cần ADD: hoặc REMOVE:", "")
        }
    }

    fun enqueueProposalsFromUserReport(
        repo: SentinelRepository,
        report: AiFinalUserReport,
        epoch: Long,
        nowMs: Long = System.currentTimeMillis()
    ) {
        if (epoch != repo.currentProfileEpoch()) return
        val profileId = repo.activeProfileId.value
        val localNet = repo.localNetwork.value
        val devices = repo.devices.value
        val enabledRules = repo.rules.value.filter { it.enabled }

        val protectedServiceUrls = AiAutonomyOrchestrator.collectProtectedServiceUrls(repo)

        for (rule in report.pendingRules) {
            val cleanVal = rule.value.trim()
            if (!SentinelRepository.isValidFirewallRuleValue(rule.type, cleanVal)) continue
            if (OfflineRemediationEngine.isProtectedServiceTarget(rule.type, cleanVal, protectedServiceUrls)) continue
            if (rule.type == RuleType.BLOCK_DOMAIN && ShieldPackManager.isProtectedCoreDomain(cleanVal)) continue
            if ((rule.type == RuleType.BLOCK_IP || rule.type == RuleType.BLOCK_DOMAIN) &&
                AiAutonomyOrchestrator.isLocalLanOrDeviceTarget(cleanVal, devices, localNet)
            ) {
                val targetIp = cleanVal.substringBefore('/').trim()
                if (targetIp.isNotBlank() && enabledRules.none { it.type == RuleType.BLOCK_IP && it.value == targetIp }) {
                    repo.upsertAiProposal(
                        AiRepairProposal(
                            id = "", dedupKey = "STRANGER:$targetIp", profileId = profileId,
                            kind = AiProposalKind.QUARANTINE_STRANGER, severity = AlertSeverity.HIGH,
                            titleVi = "Thiết bị lạ trong LAN: $targetIp",
                            reasonVi = rule.reason.ifBlank { "Phát hiện thiết bị chưa tin cậy trong mạng nội bộ" },
                            impactVi = "Chặn kết nối của $targetIp trên tường lửa cục bộ",
                            actionLabelVi = "Chặn ngay", secondaryLabelVi = "Là máy nhà mình",
                            targetDeviceIp = targetIp, createdAtMs = nowMs
                        ),
                        expectedEpoch = epoch, nowMs = nowMs
                    )
                }
                continue
            }
            if (enabledRules.any { it.type == rule.type && it.value.equals(cleanVal, ignoreCase = true) }) continue
            repo.upsertAiProposal(
                AiRepairProposal(
                    id = "", dedupKey = "SUGGEST_RULE:${rule.type.name}:${cleanVal.lowercase()}", profileId = profileId,
                    kind = AiProposalKind.SUGGESTED_FIREWALL_RULE, severity = AlertSeverity.HIGH,
                    titleVi = "Đề xuất chặn ${rule.type.labelVi}: $cleanVal", reasonVi = rule.reason,
                    actionLabelVi = "Chặn ngay", suggestedRule = rule.copy(value = cleanVal), createdAtMs = nowMs
                ),
                expectedEpoch = epoch, nowMs = nowMs
            )
        }

        for (act in report.pendingActions) {
            val (liveRisk, liveReason) = RouterAutomationEngine.classifySafety(act.target, act.action, act.payload)
            if (act.riskLevel == CommandRiskLevel.BLOCKED || liveRisk == CommandRiskLevel.BLOCKED) continue
            val isHighImpact = act.riskLevel == CommandRiskLevel.HIGH_IMPACT ||
                liveRisk == CommandRiskLevel.HIGH_IMPACT ||
                act.target == RouterCommandTarget.MIKROTIK_ISOLATE_WAN ||
                act.target == RouterCommandTarget.SSH_CLI ||
                act.target == RouterCommandTarget.MIKROTIK_REST
            val stampedAct = act.copy(
                riskLevel = if (isHighImpact) CommandRiskLevel.HIGH_IMPACT else liveRisk,
                safetyReason = act.safetyReason.ifBlank { liveReason },
                sessionId = repo.sessionId,
                profileId = profileId,
                profileEpoch = epoch
            )
            repo.upsertAiProposal(
                AiRepairProposal(
                    id = "", dedupKey = "HI_RTR:${act.target.name}:${act.payload.lowercase()}", profileId = profileId,
                    kind = AiProposalKind.HIGH_RISK_ROUTER_ACTION,
                    severity = if (isHighImpact) AlertSeverity.HIGH else AlertSeverity.WARNING,
                    titleVi = AiUserReportParser.toPlainVietnameseActionLabel(stampedAct), reasonVi = act.description,
                    impactVi = stampedAct.safetyReason, actionLabelVi = if (isHighImpact) "Xác nhận chạy" else "Áp dụng",
                    requiresBiometric = isHighImpact, isHighImpact = isHighImpact,
                    routerAction = stampedAct,
                    sessionId = if (isHighImpact) repo.sessionId else "",
                    profileEpoch = if (isHighImpact) epoch else 0L, createdAtMs = nowMs
                ),
                expectedEpoch = epoch, nowMs = nowMs
            )
        }

        for (cmd in report.pendingAppCommands) {
            val isHighImpact = cmd.requiresExplicitConfirm || cmd.riskLevel == CommandRiskLevel.HIGH_IMPACT
            repo.upsertAiProposal(
                AiRepairProposal(
                    id = "", dedupKey = "HI_APP:${cmd.target.name}:${cmd.action.uppercase()}:${cmd.payload.lowercase()}", profileId = profileId,
                    kind = AiProposalKind.HIGH_RISK_APP_COMMAND,
                    severity = if (isHighImpact) AlertSeverity.CRITICAL else AlertSeverity.WARNING,
                    titleVi = AiCommandOsEngine.toPlainVietnameseAppCommandLabel(cmd), reasonVi = cmd.description,
                    impactVi = cmd.safetyReason, actionLabelVi = if (isHighImpact) "Xác nhận chạy" else "Áp dụng",
                    requiresBiometric = isHighImpact, isHighImpact = isHighImpact,
                    appCommand = cmd.copy(sessionId = repo.sessionId, profileId = profileId, profileEpoch = epoch),
                    sessionId = if (isHighImpact) repo.sessionId else "",
                    profileEpoch = if (isHighImpact) epoch else 0L, createdAtMs = nowMs
                ),
                expectedEpoch = epoch, nowMs = nowMs
            )
        }
    }
}
