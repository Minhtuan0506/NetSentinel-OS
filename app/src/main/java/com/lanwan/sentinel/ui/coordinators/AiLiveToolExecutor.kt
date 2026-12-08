package com.lanwan.sentinel.ui.coordinators

import com.lanwan.sentinel.data.SentinelRepository
import com.lanwan.sentinel.engine.ai.AiCommandOsEngine
import com.lanwan.sentinel.engine.ai.AiNetworkAnalyzer
import com.lanwan.sentinel.engine.lan.*
import com.lanwan.sentinel.engine.mgmt.WakeOnLanSender
import com.lanwan.sentinel.engine.wan.DnsWhoisSubnetTools
import com.lanwan.sentinel.engine.wan.WanMonitorEngine
import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.MainViewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.UUID

/**
 * Unified ReAct Live Tool executor for all 40 AI Command OS tools across AI_MODEL, APP_CONTROL,
 * PROFILE_SITE, MODEM_ROUTER, LAN_WIFI, WAN_DIAGNOSTICS, and PLAYBOOK subsystems (**Important #3**).
 */
internal class AiLiveToolExecutor(
    private val repo: SentinelRepository,
    private val profileCoordinator: ProfileLifecycleCoordinator,
    private val networkSweep: NetworkSweepOrchestrator,
    private val routerOps: RouterOpsController,
    private val toolbox: ToolboxDiagnosticsController,
    private val fleetSync: FleetSyncOtaController,
    private val emitUiEvent: (AiUiEvent) -> Unit,
    private val networkSnapshotProvider: suspend () -> LocalNetworkSnapshot,
    private val scanWifi: suspend (String) -> WifiScanSnapshot,
    private val kernelProbe: suspend () -> PrivilegedKernelReport,
    private val browserLastSnapshotProvider: () -> WebPageSnapshot?,
    private val buildRedactedAppStateSummary: () -> String,
    private val openModemBrowserByAi: suspend (String) -> Pair<Boolean, String>,
    private val navigateByAi: (String, String?, String?) -> Pair<Boolean, String>,
    private val executeAiAppModelConfigure: (String, Boolean) -> Triple<Boolean, String, String>,
    private val stampCommandIdentity: (AiAppCommand, Long, String) -> AiAppCommand,
    private val formatPlaybookListSummary: () -> String,
    private val managePlaybookByAi: suspend (String, String, Long, Boolean) -> Triple<Boolean, String, String>,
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
    ) -> Unit
) {
    suspend fun execute(call: AiToolCall, epoch: Long): Pair<Boolean, String> = withContext(Dispatchers.IO) {
        if (epoch != repo.currentProfileEpoch()) return@withContext false to "Đã chuyển sang mạng khác — hủy công cụ"
        val adv = repo.aiAdvancedSettings.value
        val autoFixOn = repo.aiAutoObserver.value.aiAutoFixSafeEnabled
        val effectiveAuthority = if (!autoFixOn) AiAuthorityLevel.ADVISORY_ONLY else adv.authorityLevel

        val gate = MainViewModel.evaluateLiveToolAuthority(
            toolName = call.toolName,
            arg1 = call.arg1,
            arg2 = call.arg2,
            arg3 = call.arg3,
            authority = adv.authorityLevel,
            autoFixEnabled = autoFixOn,
            autoRenameEnabled = adv.autoRenameDiscoveredDevices
        )
        when (gate.decision) {
            MainViewModel.LiveToolAuthorityDecision.DENY_BLOCKED,
            MainViewModel.LiveToolAuthorityDecision.DENY_INSUFFICIENT_AUTHORITY -> return@withContext false to gate.reason
            MainViewModel.LiveToolAuthorityDecision.REQUIRE_EXPLICIT_CONFIRM -> {
                val target = gate.confirmTarget
                if (target != null) {
                    val primaryRouterId = if (target in ROUTER_HIGH_RISK_TARGETS) {
                        repo.findMatchingRouterForCurrentNetwork()?.id.orEmpty()
                    } else ""
                    val queued = stampCommandIdentity(
                        AiAppCommand(
                            id = "cmd-${UUID.randomUUID().toString().take(8)}",
                            target = target,
                            action = gate.confirmAction,
                            payload = gate.confirmPayload,
                            description = gate.confirmDescription,
                            riskLevel = CommandRiskLevel.HIGH_IMPACT,
                            requiresExplicitConfirm = true,
                            safetyReason = gate.reason
                        ),
                        epoch,
                        primaryRouterId
                    )
                    repo.enqueuePendingHighRiskCommand(queued, expectedEpoch = epoch)
                    return@withContext false to "${gate.reason} Đã đưa vào cổng xác nhận."
                }
                return@withContext false to gate.reason
            }
            MainViewModel.LiveToolAuthorityDecision.ALLOW -> Unit
        }
        val canMutate = effectiveAuthority != AiAuthorityLevel.ADVISORY_ONLY

        when (call.toolName.uppercase()) {
            "AI_MODEL_INSPECT" -> {
                val cfg = repo.aiConfig.value
                val txt = buildString {
                    appendLine("AI Provider Config (redacted):")
                    appendLine("- baseUrl=${cfg.baseUrl}, apiKeyConfigured=${cfg.apiKey.isNotBlank()}, selectedModel=${cfg.selectedModel.ifBlank { "(chưa chọn)" }}")
                    appendLine("- availableModels (${cfg.availableModels.size}): ${cfg.availableModels.take(20).joinToString(", ")}")
                    appendLine("- lastTestStatus='${cfg.lastTestStatus}', autoFallback=${adv.autoFallbackEnabled}, depth=${adv.reasoningDepth.name}, persona=${adv.persona.name}, authority=${adv.authorityLevel.name}, temp=${adv.temperature}, maxTokens=${adv.maxTokens}")
                }.trim()
                true to txt
            }
            "AI_MODEL_SCAN" -> {
                val cfg = repo.aiConfig.value
                val slot = repo.resolveEffectiveAiHubConfig().effectiveActiveSlot()
                if (!repo.isAiConfigured()) return@withContext false to "Chưa nhập API Key AI"
                val scanRes = if (slot != null) AiNetworkAnalyzer.fetchAvailableModels(slot)
                else AiNetworkAnalyzer.fetchAvailableModels(cfg.baseUrl, cfg.apiKey)
                scanRes.fold(
                    onSuccess = { models ->
                        val latest = repo.aiConfig.value
                        if (!MainViewModel.canCommitPostAwaitAiConfig(latest) && !repo.aiHubConfig.value.isConfigured) {
                            false to "API Key đã bị xóa trong lúc quét /models — hủy cập nhật"
                        } else {
                            val chosen = if (latest.selectedModel in models) latest.selectedModel else models.firstOrNull().orEmpty()
                            repo.updateAiConfig(
                                latest.copy(
                                    availableModels = models,
                                    selectedModel = chosen,
                                    lastTestedMs = System.currentTimeMillis(),
                                    lastTestStatus = "Quét được ${models.size} model"
                                )
                            )
                            recordAiAudit(AiCommandSubsystem.AI_MODEL, "AI_MODEL_SCAN", "${models.size} models", "Quét /models thành công: ${models.size} model", true, CommandRiskLevel.SAFE, true, false, "", "", 0L, epoch)
                            true to "Quét /models thành công (${models.size} model, đang chọn='$chosen'): ${models.take(20).joinToString(", ")}"
                        }
                    },
                    onFailure = { e -> false to "Lỗi quét /models: ${e.message}" }
                )
            }
            "AI_MODEL_SELECT" -> {
                val modelId = call.arg1.trim()
                if (modelId.isBlank()) return@withContext false to "Thiếu tên Model AI cần chọn"
                val cfg = repo.aiConfig.value
                if (cfg.availableModels.isNotEmpty() && modelId !in cfg.availableModels) {
                    return@withContext false to "Model '$modelId' không nằm trong danh sách khả dụng (${cfg.availableModels.take(10).joinToString(", ")})"
                }
                val prev = cfg.selectedModel
                repo.updateAiConfig(
                    cfg.copy(
                        selectedModel = modelId,
                        availableModels = (listOf(modelId) + cfg.availableModels).distinct()
                    )
                )
                recordAiAudit(
                    AiCommandSubsystem.AI_MODEL, "AI_MODEL_SELECT", modelId,
                    "Chuyển Model AI từ '${prev.ifBlank { "-" }}' sang '$modelId'", true, CommandRiskLevel.SAFE,
                    true, false, "", if (prev.isNotBlank() && prev != modelId) "AI_MODEL_SELECT:$prev" else "", 0L, epoch
                )
                true to "Đã chuyển sang Model AI '$modelId'"
            }
            "AI_MODEL_TEST" -> {
                val cfg = repo.aiConfig.value
                val hub = repo.resolveEffectiveAiHubConfig()
                if (!repo.isAiConfigured()) return@withContext false to "Chưa nhập API Key AI"
                val explicitModel = call.arg1.trim().takeIf { it.isNotBlank() && !it.equals("current", true) }
                val targetModel = explicitModel ?: cfg.selectedModel
                val res = if (hub.isConfigured) {
                    val activeId = hub.effectiveActiveSlot()?.id
                    val effectiveHub = if (explicitModel != null && activeId != null) {
                        hub.copy(slots = hub.slots.map { if (it.id == activeId) it.copy(model = explicitModel) else it })
                    } else hub
                    AiNetworkAnalyzer.testProviderConnection(effectiveHub)
                } else {
                    AiNetworkAnalyzer.testProviderConnection(cfg.copy(selectedModel = targetModel))
                }
                val latest = repo.aiConfig.value
                if (canMutate && (MainViewModel.canCommitPostAwaitAiConfig(latest) || repo.aiHubConfig.value.isConfigured)) {
                    repo.updateAiConfig(
                        latest.copy(
                            lastTestedMs = System.currentTimeMillis(),
                            lastTestStatus = if (res.success) "OK (${res.latencyMs}ms • ${res.modelUsed})" else "Lỗi: ${res.error}"
                        )
                    )
                }
                if (res.success) true to "AI_MODEL_TEST OK: model=${res.modelUsed}, latency=${res.latencyMs}ms | ${res.content.take(200)}"
                else false to "AI_MODEL_TEST FAIL ($targetModel): ${res.error}"
            }
            "AI_MODEL_AUTO_FALLBACK" -> {
                val cfg = repo.aiConfig.value
                val slot = repo.resolveEffectiveAiHubConfig().effectiveActiveSlot()
                if (!repo.isAiConfigured()) return@withContext false to "Chưa nhập API Key AI"
                val preferred = listOf(call.arg1, call.arg2, call.arg3).map { it.trim() }.filter { it.isNotBlank() && !it.equals("probe", true) }
                val fb = if (slot != null && slot.dialect != AiDialect.OPENAI_COMPAT) {
                    AiNetworkAnalyzer.probeAndSelectWorkingModel(slot, preferred)
                } else {
                    AiNetworkAnalyzer.probeAndSelectWorkingModel(cfg, preferred)
                }
                val testedDesc = fb.testedCandidates.joinToString(", ") { "${it.modelId}:${if (it.ok) "OK(${it.latencyMs}ms)" else "FAIL"}" }
                if (fb.success) {
                    val latest = repo.aiConfig.value
                    if (canMutate && (MainViewModel.canCommitPostAwaitAiConfig(latest) || repo.aiHubConfig.value.isConfigured) && fb.selectedModel != latest.selectedModel) {
                        val prev = latest.selectedModel
                        repo.updateAiConfig(
                            latest.copy(
                                selectedModel = fb.selectedModel,
                                availableModels = (listOf(fb.selectedModel) + latest.availableModels).distinct(),
                                lastTestedMs = System.currentTimeMillis(),
                                lastTestStatus = "Auto-Fallback OK (${fb.latencyMs}ms • ${fb.selectedModel})"
                            )
                        )
                        recordAiAudit(
                            AiCommandSubsystem.AI_MODEL, "AI_MODEL_AUTO_FALLBACK", fb.selectedModel,
                            "Dò & chuyển Model sang '${fb.selectedModel}' (${fb.latencyMs}ms)", true, CommandRiskLevel.SAFE,
                            true, false, "", if (prev.isNotBlank()) "AI_MODEL_SELECT:$prev" else "", fb.latencyMs, epoch
                        )
                    }
                    true to "Auto-Fallback OK: winner=${fb.selectedModel} (${fb.latencyMs}ms) | Đã thử: $testedDesc"
                } else false to "Auto-Fallback FAIL: ${fb.error} | Đã thử: $testedDesc"
            }
            "AI_MODEL_CONFIGURE" -> {
                val raw = listOf(call.arg1, call.arg2, call.arg3).filter { it.isNotBlank() }.joinToString(",")
                val (ok, msg, cUndo) = executeAiAppModelConfigure(raw, false)
                recordAiAudit(AiCommandSubsystem.AI_MODEL, "AI_MODEL_CONFIGURE", raw.take(60), msg, ok, CommandRiskLevel.MODERATE, true, false, "", if (ok) cUndo else "", 0L, epoch)
                ok to msg
            }

            // 9 APP_* tools — ALL emit recordAiAudit for Stage 3 verification & rollback parity
            "APP_GET_STATE" -> true to buildRedactedAppStateSummary()
            "APP_SET_MODE" -> {
                val mode = MainViewModel.parseExperienceModeTarget(call.arg1)
                    ?: return@withContext false to "Chế độ giao diện không hợp lệ: '${call.arg1}'"
                val prev = repo.appMode.value
                profileCoordinator.setAppExperienceMode(mode)
                emitUiEvent(AiUiEvent(experienceMode = mode))
                recordAiAudit(
                    AiCommandSubsystem.APP_CONTROL, "APP_SET_MODE", mode.name,
                    "Chuyển chế độ giao diện sang ${mode.labelVi}", true, CommandRiskLevel.SAFE,
                    true, false, "", if (prev != mode) "APP_SET_EXPERIENCE_MODE:${prev.name}" else "", 0L, epoch
                )
                true to "Đã chuyển sang chế độ ${mode.labelVi} (${mode.name})"
            }
            "APP_NAVIGATE" -> {
                val (ok, msg) = navigateByAi(call.arg1, call.arg2, call.arg3)
                if (ok) recordAiAudit(AiCommandSubsystem.APP_CONTROL, "APP_NAVIGATE", call.arg1, msg, true, CommandRiskLevel.SAFE, true, false, "", "", 0L, epoch)
                ok to msg
            }
            "APP_CONTROL_VPN" -> {
                val op = if (call.arg2.isNotBlank()) "${call.arg1}:${call.arg2}" else call.arg1
                val (ok, msg, undo) = toolbox.controlVpnIdempotent(op)
                recordAiAudit(AiCommandSubsystem.SECURITY_VPN, "APP_CONTROL_VPN", op, msg, ok, CommandRiskLevel.MODERATE, true, false, "", undo, 0L, epoch)
                ok to msg
            }
            "APP_CONTROL_SERVICE" -> {
                val (ok, msg, undo) = toolbox.setServiceStateIdempotent(call.arg1, call.arg2)
                recordAiAudit(AiCommandSubsystem.APP_CONTROL, "APP_CONTROL_SERVICE", "${call.arg1}:${call.arg2}", msg, ok, CommandRiskLevel.SAFE, true, false, "", undo, 0L, epoch)
                ok to msg
            }
            "APP_SLA_TARGET" -> {
                val spec = if (call.arg2.isNotBlank()) "${call.arg1}:${call.arg2}${if (call.arg3.isNotBlank()) ":${call.arg3}" else ""}" else call.arg1
                val (ok, msg, undo) = toolbox.manageSlaTargetByAi(spec)
                recordAiAudit(AiCommandSubsystem.APP_CONTROL, "APP_SLA_TARGET", spec, msg, ok, CommandRiskLevel.SAFE, true, false, "", undo, 0L, epoch)
                ok to msg
            }
            "APP_VPS_SYNC" -> {
                val (ok, msg) = fleetSync.executeVpsCommandByAi(call.arg1, canMutate = canMutate, epoch = epoch)
                recordAiAudit(AiCommandSubsystem.APP_CONTROL, "APP_VPS_SYNC", call.arg1, msg, ok, CommandRiskLevel.SAFE, true, false, "", "", 0L, epoch)
                ok to msg
            }
            "APP_PROFILE_MANAGE" -> {
                val spec = if (call.arg2.isNotBlank()) "${call.arg1}:${call.arg2}" else call.arg1
                val (ok, msg, undo) = profileCoordinator.manageProfileByAi(spec, epoch, canMutate) { c, e -> stampCommandIdentity(c, e, "") }
                if (!spec.equals("LIST", true)) {
                    recordAiAudit(AiCommandSubsystem.PROFILE_SITE, "APP_PROFILE_MANAGE", spec, msg, ok, CommandRiskLevel.SAFE, true, false, "", undo, 0L, repo.currentProfileEpoch())
                }
                ok to msg
            }
            "APP_SITE_MANAGE" -> {
                val spec = if (call.arg2.isNotBlank()) "${call.arg1}:${call.arg2}${if (call.arg3.isNotBlank()) "::${call.arg3}" else ""}" else call.arg1
                val (ok, msg) = profileCoordinator.manageSiteByAi(spec, canMutate)
                if (!spec.equals("LIST", true)) {
                    recordAiAudit(AiCommandSubsystem.PROFILE_SITE, "APP_SITE_MANAGE", spec, msg, ok, CommandRiskLevel.SAFE, true, false, "", "", 0L, epoch)
                }
                ok to msg
            }
            "APP_OPEN_MODEM_BROWSER" -> {
                val (ok, msg) = openModemBrowserByAi(call.arg1)
                if (ok) recordAiAudit(AiCommandSubsystem.MODEM_ROUTER, "APP_OPEN_MODEM_BROWSER", call.arg1.ifBlank { "gateway" }, msg, true, CommandRiskLevel.SAFE, true, false, "", "", 0L, epoch)
                ok to msg
            }

            "MODEM_WEB_INSPECT" -> inspectModemWebByAi()
            "SCAN_LAN" -> networkSweep.runLanDiscoveryForTool(epoch)
            "SCAN_PORTS" -> {
                val ip = call.arg1.trim()
                if (!NetworkContextManager.isValidIpv4(ip)) return@withContext false to "IP không hợp lệ: $ip"
                val prof = PortVulnerabilityScanner.ScanProfile.entries.firstOrNull { it.name.equals(call.arg2.trim(), true) }
                    ?: PortVulnerabilityScanner.ScanProfile.SMART_TV_IOT_MESH
                val ports = PortVulnerabilityScanner.scanHost(ip, prof.ports, timeoutMs = 320, grabBanner = true)
                if (ports.isNotEmpty() && epoch == repo.currentProfileEpoch()) {
                    val (risk, reasons) = PortVulnerabilityScanner.evaluateDeviceRisk(ports)
                    repo.updateSingleDevice(ip, expectedEpoch = epoch) { dev ->
                        val merged = (dev.openPorts + ports).distinctBy { it.port }.sortedBy { it.port }
                        dev.copy(openPorts = merged, riskLevel = if (risk.weight > dev.riskLevel.weight) risk else dev.riskLevel, riskReasons = (dev.riskReasons + reasons).distinct())
                    }
                }
                if (ports.isEmpty()) true to "Quét cổng $ip (${prof.name}): không thấy cổng TCP mở nào."
                else true to "Cổng mở trên $ip (${ports.size}): " + ports.joinToString("; ") { "${it.port}/${it.service}(${it.risk.name})${if (it.banner.isNotBlank()) " [${it.banner.take(45)}]" else ""}" }
            }
            "AUDIT_GATEWAY" -> {
                val ip = call.arg1.trim().ifBlank { repo.localNetwork.value.gatewayIp }
                if (!NetworkContextManager.isValidIpv4(ip)) return@withContext false to "IP Gateway/Node không hợp lệ: $ip"
                val sig = DeepNetworkForensicsEngine.auditHostGateway(ip)
                true to "Audit $ip: vendor=${sig.vendor.ifBlank { "-" }}, model=${sig.modelHint.ifBlank { "-" }}, ports=${sig.openMgmtPorts}, title='${sig.httpTitle}', server='${sig.httpServer}', tlsSha256='${sig.tlsCertThumbprint.take(16)}', ssh='${sig.sshBanner}', snmp='${sig.snmpSysDescr.take(50)}', tr069=${sig.tr069Exposed}, basicAuth=${sig.httpCleartextBasicAuth}, upnp=${sig.upnpExposed}"
            }
            "INSPECT_MESH" -> {
                val snap = networkSnapshotProvider()
                val wifi = scanWifi(snap.wifiBssid)
                if (epoch != repo.currentProfileEpoch()) return@withContext false to "Đổi mạng giữa chừng"
                repo.updateWifiScan(wifi, expectedEpoch = epoch)
                val mesh = MeshNetworkAnalyzer.analyzeMeshTopology(snap, wifi, repo.devices.value, repo.roamingHistory.value)
                repo.updateMeshReport(mesh, expectedEpoch = epoch)
                val txt = buildString {
                    appendLine("Mesh '${mesh.ssid}': isMesh=${mesh.isMeshDetected}, nodes=${mesh.nodeCount}, radios=${mesh.radioCount}, score=${mesh.meshHealthScore}/100, roaming=${mesh.roamingScore}/100, sticky=${mesh.stickyClientDetected}(+${mesh.stickyClientDeltaDbm}dB), overlap=${mesh.backhaulOverlapCount}, rogue=${mesh.rogueMeshCount}")
                    mesh.nodes.take(10).forEach { n -> appendLine("- ${n.role}: ${n.label} | BSSID=${n.primaryBssid} | LAN=${n.matchedLanIp.ifBlank { "-" }} | ${n.bestRssiDbm}dBm | CH=${n.channels.joinToString(",")} | ${n.wifiStandardLabel}") }
                    mesh.issues.forEach { appendLine("! $it") }
                }
                true to txt.trim()
            }
            "INSPECT_DEVICE_HTTP" -> {
                val ip = call.arg1.trim()
                val port = call.arg2.trim().ifBlank { "80" }.toIntOrNull()
                if (!NetworkContextManager.isValidIpv4(ip)) return@withContext false to "IP không hợp lệ: $ip"
                if (port == null || port !in 1..65535) return@withContext false to "Cổng HTTP không hợp lệ: ${call.arg2}"
                val devPorts = repo.devices.value.firstOrNull { it.ip == ip }?.openPorts?.map { it.port }?.toSet().orEmpty()
                val tvId = DeviceFingerprintEngine.probeSmartTvIdentity(ip, devPorts + setOf(port, 8001, 8008, 8060, 7000))
                val httpId = DeviceFingerprintEngine.probeHttpIdentity(ip, port)
                true to listOfNotNull(
                    tvId?.let { "SmartTV-API: name='${it.friendlyName}', vendor='${it.vendor}', model='${it.modelName}', os='${it.osHint}' (${it.detailNote})" },
                    httpId?.let { "HTTP/$port: title='${it.title}', server='${it.serverHeader}', realm='${it.authRealm}', basicAuth=${it.usesCleartextBasicAuth}" }
                ).joinToString(" | ").ifBlank { "Không có phản hồi HTTP/SmartTV API trên $ip:$port" }
            }
            "RUN_FORENSICS" -> {
                val snap = networkSnapshotProvider()
                val (rep, audited) = DeepNetworkForensicsEngine.runDeepForensics(snap, repo.wanTelemetry.value, repo.wifiScan.value, repo.devices.value, vpnRunning = repo.vpnRunning.value)
                if (epoch == repo.currentProfileEpoch()) {
                    if (audited.isNotEmpty()) repo.upsertDevices(audited, markMissingOffline = false, expectedEpoch = epoch)
                    repo.updateForensicsReport(rep, expectedEpoch = epoch)
                }
                true to "Forensics: bottleneck=${rep.bottleneckOrigin.labelVi}, bufferbloat=${rep.bufferbloatGrade}(+${rep.bufferbloatDeltaMs.toInt()}ms), mtuOk=${rep.mtuProbeOk}, doubleNat=${rep.doubleNatDetected}, dnsHijack=${rep.dnsHijackSuspected}, hiddenFaults=${rep.hiddenFaults.size}"
            }
            "DNS_DIG" -> {
                val domain = call.arg1.trim()
                if (domain.isBlank()) return@withContext false to "Thiếu tên miền"
                val type = call.arg2.trim().ifBlank { "A" }.uppercase()
                val server = call.arg3.trim().ifBlank { "1.1.1.1" }
                val r = DnsWhoisSubnetTools.dnsDig(domain, type, server)
                true to "DNS $domain ($type @ $server): rcode=${r.rcode}, ${r.rttMs}ms, answers=${r.answers.joinToString(", ") { "${it.type}:${it.value}" }.ifBlank { r.error ?: "empty" }}"
            }
            "PING_HOST" -> {
                val host = call.arg1.trim()
                if (host.isBlank() || host.length > 253 || host.startsWith("-") || host.any { it.isWhitespace() || it in ";|&`$" }) {
                    return@withContext false to "Host ping không hợp lệ"
                }
                val rtts = (1..4).map { WanMonitorEngine.pingOnce(host, timeoutSec = 1) }
                val ok = rtts.filter { it >= 0 }
                true to if (ok.isEmpty()) "Ping $host: 100% packet loss (timeout)" else "Ping $host: avg=${ok.average().toInt()}ms, min=${ok.min()}ms, max=${ok.max()}ms, loss=${(4 - ok.size) * 25}%"
            }
            "TRACEROUTE" -> {
                val host = call.arg1.trim().ifBlank { "1.1.1.1" }
                if (host.length > 253 || host.startsWith("-") || host.any { it.isWhitespace() || it in ";|&`$" }) {
                    return@withContext false to "Host traceroute không hợp lệ"
                }
                val hops = mutableListOf<WanMonitorEngine.TracerouteHop>()
                WanMonitorEngine.runTraceroute(host, maxHops = 10) { hops += it }
                true to "Traceroute $host: " + hops.joinToString(" -> ") { "H${it.ttl}:${it.hopIp}(${if (it.rttMs >= 0) "${it.rttMs}ms" else "*"})" }
            }
            "RENAME_DEVICE" -> {
                val ip = call.arg1.trim(); val newName = call.arg2.trim().take(48)
                repo.devices.value.firstOrNull { it.ip == ip } ?: return@withContext false to "Không tìm thấy thiết bị $ip"
                if (newName.isBlank()) return@withContext false to "Tên hiển thị mới rỗng"
                if (epoch != repo.currentProfileEpoch()) return@withContext false to "Đổi mạng giữa chừng"
                repo.updateSingleDevice(ip, expectedEpoch = epoch) { it.copy(customLabel = newName) }
                true to "Đã đặt tên hiển thị cho $ip thành '$newName'"
            }
            "TRUST_DEVICE" -> {
                val ip = call.arg1.trim(); val rawTrust = call.arg2.trim().lowercase()
                if (rawTrust != "true" && rawTrust != "false") {
                    return@withContext false to "Tham số TRUST_DEVICE phải là 'true' hoặc 'false' (nhận được '${call.arg2}')"
                }
                if (epoch != repo.currentProfileEpoch()) return@withContext false to "Đổi mạng giữa chừng"
                val dev = repo.devices.value.firstOrNull { it.ip == ip } ?: return@withContext false to "Không thấy thiết bị $ip"
                val trusted = rawTrust == "true"
                repo.updateSingleDevice(ip, expectedEpoch = epoch) { it.copy(isTrusted = trusted) }
                true to "Đã đánh dấu ${dev.displayName} ($ip) là ${if (trusted) "Tin cậy" else "Máy lạ cần theo dõi"}"
            }
            "WAKE_LAN" -> {
                val mac = call.arg1.trim()
                val resolvedIp = call.arg2.trim().ifBlank { repo.devices.value.firstOrNull { it.mac.equals(mac, true) }?.ip.orEmpty() }
                WakeOnLanSender.sendAndVerifyWake(mac, repo.localNetwork.value.subnetCidr, resolvedIp)
                    .fold({ true to "Đã gửi Magic Packet đánh thức $mac ($it)" }, { false to (it.message ?: "Lỗi WoL") })
            }
            "BLOCK_FIREWALL" -> {
                val rType = when (call.arg1.trim().uppercase()) {
                    "BLOCK_IP" -> RuleType.BLOCK_IP
                    "BLOCK_DOMAIN" -> RuleType.BLOCK_DOMAIN
                    "BLOCK_PORT" -> RuleType.BLOCK_PORT
                    else -> null
                }
                val rVal = call.arg2.trim(); val reason = call.arg3.trim().ifBlank { "AI Apex tự động chặn" }
                if (rType == null || rVal.isBlank()) return@withContext false to "Tham số BLOCK_FIREWALL không hợp lệ"
                val added = repo.addFirewallRule(rType, rVal, "[AI Apex] $reason", expectedEpoch = epoch)
                if (added) {
                    val createdId = repo.rules.value.firstOrNull { it.type == rType && it.value.equals(rVal, ignoreCase = true) }?.id.orEmpty()
                    val ruleUndo = if (createdId.isNotBlank()) "APP_FIREWALL_RULE_ID:$createdId" else "APP_FIREWALL_RULE:$rVal"
                    recordAiAudit(AiCommandSubsystem.SECURITY_VPN, "APP_FIREWALL_RULE", "${rType.name}:$rVal", "Bật $rVal ($reason)", true, CommandRiskLevel.SAFE, true, false, "Xóa/tắt luật '$rVal'", ruleUndo, 0L, epoch)
                    true to "Đã bật luật chặn ${rType.labelVi} = $rVal trên tường lửa DPI"
                } else false to "Không thể thêm luật chặn ${rType.labelVi} = $rVal (sai định dạng hoặc đã tồn tại)"
            }
            "PLAYBOOK_LIST" -> true to formatPlaybookListSummary()
            "PLAYBOOK_MANAGE" -> {
                val (ok, msg, undo) = managePlaybookByAi(call.arg1, call.arg2, epoch, canMutate)
                recordAiAudit(AiCommandSubsystem.SECURITY_VPN, "PLAYBOOK_MANAGE", "${call.arg1}:${call.arg2}".take(60), msg, ok, CommandRiskLevel.SAFE, true, false, "", undo, 0L, epoch)
                ok to msg
            }
            "DEFENSIVE_POSTURE_AUDIT" -> {
                val audit = networkSweep.runDefensivePostureAuditInternal(networkSnapshotProvider(), repo.devices.value) {}
                if (epoch == repo.currentProfileEpoch()) repo.updateDeepAuditReport(audit, expectedEpoch = epoch)
                val txt = buildString {
                    appendLine(audit.summaryLine)
                    audit.exploitFindings.take(12).forEach { f -> appendLine("- [${f.severity.name}] ${f.targetIp}:${f.port} ${f.title} | ${f.wireProof.take(90)}") }
                    audit.upnpIgdReport?.let { u -> appendLine("UPnP IGD: extIp=${u.externalIp}, mappings=${u.portMappings.size} (risky=${u.riskyMappingsCount})") }
                }
                true to txt.trim()
            }
            "HOST_SERVICE_DIAGNOSTIC" -> {
                val ip = call.arg1.trim().ifBlank { repo.localNetwork.value.gatewayIp }
                if (!NetworkContextManager.isValidIpv4(ip)) return@withContext false to "IP không hợp lệ: $ip"
                val (ports, findings, diagSummary) = networkSweep.runHostServiceDiagnosticInternal(ip, repo.devices.value.firstOrNull { it.ip == ip })
                if (epoch == repo.currentProfileEpoch()) {
                    networkSweep.putHostAuditFindings(ip, findings)
                    if (ports.isNotEmpty() || findings.isNotEmpty()) {
                        val (risk, reasons) = PortVulnerabilityScanner.evaluateDeviceRisk(ports)
                        repo.updateSingleDevice(ip, expectedEpoch = epoch) { d ->
                            val mergedPorts = (d.openPorts + ports).distinctBy { it.port }.sortedBy { it.port }
                            val worst = listOfNotNull(d.riskLevel, risk, findings.maxByOrNull { it.severity.weight }?.severity).maxByOrNull { it.weight } ?: d.riskLevel
                            d.copy(openPorts = mergedPorts, riskLevel = worst, riskReasons = (d.riskReasons + reasons).distinct(), detectedFaults = (d.detectedFaults + findings.map { it.title }).distinct())
                        }
                    }
                }
                true to diagSummary
            }
            "CUSTOM_PORT_SCAN" -> {
                val ip = call.arg1.trim()
                if (!NetworkContextManager.isValidIpv4(ip)) return@withContext false to "IP không hợp lệ: $ip"
                val spec = call.arg2.trim().ifBlank { "1-1024" }
                val portList = PortVulnerabilityScanner.parsePortRangeSpec(spec, maxPorts = 2048)
                val open = PortVulnerabilityScanner.scanHost(ip, portList, timeoutMs = 220, grabBanner = true)
                if (epoch == repo.currentProfileEpoch() && open.isNotEmpty()) {
                    repo.updateSingleDevice(ip, expectedEpoch = epoch) { d ->
                        val merged = (d.openPorts + open).distinctBy { it.port }.sortedBy { it.port }
                        val (risk, reasons) = PortVulnerabilityScanner.evaluateDeviceRisk(merged)
                        d.copy(openPorts = merged, riskLevel = if (risk.weight > d.riskLevel.weight) risk else d.riskLevel, riskReasons = (d.riskReasons + reasons).distinct())
                    }
                }
                if (open.isEmpty()) true to "Quét ${portList.size} cổng ($spec) trên $ip: không thấy cổng TCP mở."
                else true to "Quét ${portList.size} cổng trên $ip -> mở ${open.size} cổng: " + open.take(25).joinToString("; ") { "${it.port}/${it.service}(${it.risk.name})${if (it.banner.isNotBlank()) " [${it.banner.take(40)}]" else ""}" }
            }
            "UPNP_NAT_DUMP" -> {
                val gw = call.arg1.trim().takeIf { NetworkContextManager.isValidIpv4(it) } ?: repo.localNetwork.value.gatewayIp
                val rep = UpnpIgdAuditor.auditGatewayUpnpIgd(gw)
                val txt = buildString {
                    appendLine("UPnP IGD $gw: extIp=${rep.externalIp.ifBlank { "-" }}, status=${rep.connectionStatus.ifBlank { "-" }}, mappings=${rep.portMappings.size} (risky=${rep.riskyMappingsCount})")
                    rep.portMappings.take(20).forEach { m -> appendLine("- ${m.protocol} WAN:${m.externalPort} -> ${m.internalClient}:${m.internalPort} ('${m.description}')") }
                }
                true to txt.trim()
            }
            "SNMP_ARP_HARVEST" -> {
                val target = call.arg1.trim().takeIf { NetworkContextManager.isValidIpv4(it) } ?: repo.localNetwork.value.gatewayIp
                val h = ActiveServiceExploitAuditor.harvestSnmpRouterTables(target, walkFullTables = true)
                if (h.matchedCommunity.isBlank()) true to "SNMP $target: không phản hồi community mặc định."
                else true to "SNMP $target (comm='${h.matchedCommunity}'): sysDescr='${h.sysDescr.take(80)}' | ${h.arpMacs.size} MAC & ${h.routes.size} route | " + h.arpMacs.entries.take(12).joinToString(", ") { "${it.key}=${it.value}" }
            }
            "UPSTREAM_MODEM_PROBE" -> {
                val snap = networkSnapshotProvider()
                val found = ActiveServiceExploitAuditor.probeUpstreamModems(snap, repo.lastForensicsReport.value?.natPathSummary.orEmpty())
                if (found.isEmpty()) true to "Không phát hiện Modem GPON/ONT ẩn nào khác phía trước Gateway ${snap.gatewayIp}."
                else true to "Phát hiện ${found.size} Modem tầng trên: " + found.joinToString("; ") { "Hop ${it.hopNumber} ${it.ip} (${it.notes}, TR069=${it.signature.tr069Exposed}, Telnet=${23 in it.signature.openMgmtPorts})" }
            }
            "KERNEL_SYS_PROBE" -> kernelProbe().let { true to it.rawDiagnostics.take(1400) }
            "ROUTER_READ" -> routerOps.readOnlyRouterCommandByAi(call.arg1, epoch)
            else -> false to "Công cụ không được hỗ trợ: ${call.toolName}"
        }
    }

    private suspend fun inspectModemWebByAi(): Pair<Boolean, String> {
        val dom = browserLastSnapshotProvider()
        if (dom != null && dom.url.isNotBlank()) {
            val txt = buildString {
                appendLine("=== DOM TRANG WEB MODEM ĐANG MỞ (ĐÃ ẨN MẬT KHẨU) ===")
                appendLine("URL: ${dom.url} | Title: ${dom.title}")
                if (dom.headings.isNotEmpty()) appendLine("Menu/Headings: ${dom.headings.take(15).joinToString(" | ")}")
                if (dom.inputs.isNotEmpty()) appendLine("Inputs (${dom.inputs.size}): ${dom.inputs.take(20).joinToString("; ")}")
                if (dom.buttons.isNotEmpty()) appendLine("Buttons (${dom.buttons.size}): ${dom.buttons.take(20).joinToString("; ")}")
                if (dom.visibleText.isNotBlank()) appendLine("VisibleText: ${dom.visibleText.take(1200)}")
            }.trim()
            return true to txt
        }
        val snap = repo.localNetwork.value; val gw = snap.gatewayIp.trim()
        if (gw.isBlank() || snap.transportType.equals("CELLULAR", ignoreCase = true)) {
            return true to "Trình duyệt Modem đang đóng và thiết bị chưa kết nối Wi-Fi/LAN có Gateway."
        }
        val httpId = DeviceFingerprintEngine.probeHttpIdentity(gw, 80)
        val gwSig = DeepNetworkForensicsEngine.probeGatewayHardwareSignature(gw)
        return true to "Gateway $gw: HTTP/80='${httpId?.title.orEmpty().ifBlank { gwSig.httpTitle }}', server='${httpId?.serverHeader.orEmpty()}', ports=${gwSig.openMgmtPorts}, tr069=${gwSig.tr069Exposed}, basicAuth=${httpId?.usesCleartextBasicAuth ?: gwSig.httpCleartextBasicAuth}"
    }

    companion object {
        private val ROUTER_HIGH_RISK_TARGETS = setOf(
            AiAppCommandTarget.ROUTER_REBOOT,
            AiAppCommandTarget.ROUTER_FACTORY_RESET,
            AiAppCommandTarget.ROUTER_WIFI_PASSWORD_CHANGE
        )
    }
}
