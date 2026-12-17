package com.lanwan.sentinel.ui.screens

import androidx.compose.animation.core.*
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Send
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.lanwan.sentinel.engine.ai.AiCommandOsEngine
import com.lanwan.sentinel.engine.ai.AiUserReportParser
import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.MainViewModel
import com.lanwan.sentinel.ui.components.*
import com.lanwan.sentinel.ui.theme.HyperColors
import com.lanwan.sentinel.ui.theme.LocalHyperPalette
import kotlinx.coroutines.flow.first
import java.io.File

/**
 * TAB 1 (Consumer 3-Tab Experience — "Trang chủ"):
 * Strictly 4 calm blocks, zero Shield duplication, zero IT jargon:
 *   1) Unified AI Autonomous Status Hero Card
 *   2) "AI đề xuất sửa" Card (when non-empty) + Interactive Q&A Answer Card (when active)
 *   3) "AI vừa tự xử lý cho bạn" Card (top 3 auto-actions + 1-tap Undo + History Sheet)
 *   4) Live SSE Streaming preview + 1-line Ask AI Bar
 */
@Composable
fun ConsumerHomeScreen(
    vm: MainViewModel,
    onRequestBiometricGate: (reason: String, onAuthenticated: () -> Unit) -> Unit,
    onInstallApk: (File) -> Unit,
    onOpenDevicesTab: () -> Unit,
    onOpenModemBrowserWithUrl: (String) -> Unit,
    onToggleVpnRequest: (VpnInspectionMode) -> Unit = {},
    openAiQaSignal: Int = 0,
    openAlertsSheetSignal: Int = 0,
    onConsumeAiQaSignal: () -> Unit = {},
    onConsumeAlertsSheetSignal: () -> Unit = {}
) {
    val p = LocalHyperPalette.current
    val localNet by vm.repo.localNetwork.collectAsStateWithLifecycle()
    val wan by vm.repo.wanTelemetry.collectAsStateWithLifecycle()
    val devices by vm.repo.devices.collectAsStateWithLifecycle()
    val alerts by vm.repo.alerts.collectAsStateWithLifecycle()
    val vpnRunning by vm.repo.vpnRunning.collectAsStateWithLifecycle()
    val vpnMode by vm.repo.vpnMode.collectAsStateWithLifecycle()
    val wifiScan by vm.repo.wifiScan.collectAsStateWithLifecycle()
    val meshReport by vm.repo.lastMeshReport.collectAsStateWithLifecycle()
    val correlation by vm.repo.correlationReport.collectAsStateWithLifecycle()
    val forensics by vm.repo.lastForensicsReport.collectAsStateWithLifecycle()
    val finalReport by vm.repo.lastFinalUserReport.collectAsStateWithLifecycle()
    val aiAutoObserver by vm.repo.aiAutoObserver.collectAsStateWithLifecycle()
    val autonomyStatus by vm.autonomyRuntimeStatus.collectAsStateWithLifecycle()
    val aiProposals by vm.aiProposals.collectAsStateWithLifecycle()
    val aiAutoActions by vm.aiAutoActions.collectAsStateWithLifecycle()
    val networkSwitchNotice by vm.repo.lastNetworkSwitch.collectAsStateWithLifecycle()
    val bioLock by vm.repo.biometricLockEnabled.collectAsStateWithLifecycle()
    val aiBusy by vm.aiBusy.collectAsStateWithLifecycle()
    val streamingAiText by vm.streamingAiText.collectAsStateWithLifecycle()
    val fullSweepBusy by vm.fullSweepBusy.collectAsStateWithLifecycle()
    val autopilotProgress by vm.autopilotProgress.collectAsStateWithLifecycle()
    val routerActionBusy by vm.routerActionBusy.collectAsStateWithLifecycle()
    val appCommandBusy by vm.appCommandBusy.collectAsStateWithLifecycle()
    val speedTestBusy by vm.speedTestBusy.collectAsStateWithLifecycle()
    val meshBusy by vm.meshBusy.collectAsStateWithLifecycle()
    val otaUpdate by vm.otaUpdateInfo.collectAsStateWithLifecycle()
    val otaBusy by vm.otaBusy.collectAsStateWithLifecycle()
    val otaDownloading by vm.otaDownloading.collectAsStateWithLifecycle()
    val otaProgress by vm.otaDownloadProgress.collectAsStateWithLifecycle()
    val routers by vm.repo.routers.collectAsStateWithLifecycle()
    val activeProfileId by vm.repo.activeProfileId.collectAsStateWithLifecycle()

    var userQuestion by rememberSaveable(activeProfileId) { mutableStateOf("") }
    var dismissedReportMs by rememberSaveable(activeProfileId) { mutableLongStateOf(0L) }
    var showAllProposals by rememberSaveable(activeProfileId) { mutableStateOf(false) }
    var showTechDetails by remember(activeProfileId) { mutableStateOf(false) }
    var showWifiSheet by remember(activeProfileId) { mutableStateOf(false) }
    var showSpeedSheet by remember(activeProfileId) { mutableStateOf(false) }
    var showAlertsSheet by remember(activeProfileId) { mutableStateOf(false) }
    var showAutoActionsSheet by remember(activeProfileId) { mutableStateOf(false) }
    var pendingHighRiskRouterAction by remember(activeProfileId) { mutableStateOf<AiRouterAction?>(null) }
    var pendingShieldEnablePrompt by remember(activeProfileId) { mutableStateOf<Pair<String, ConsumerTextFormatter.FirewallRuleFeedback>?>(null) }

    val listState = rememberLazyListState()
    val askFocusRequester = remember { FocusRequester() }

    LaunchedEffect(openAlertsSheetSignal) {
        if (ConsumerDeepLinkSignalGate.consumeIfPending(openAlertsSheetSignal, onConsumeAlertsSheetSignal)) {
            showAlertsSheet = true
        }
    }
    LaunchedEffect(openAiQaSignal) {
        if (openAiQaSignal > 0) {
            val count = snapshotFlow { listState.layoutInfo.totalItemsCount }.first { it > 0 }
            listState.animateScrollToItem(count - 1)
            withFrameNanos { }
            runCatching { askFocusRequester.requestFocus() }
            onConsumeAiQaSignal()
        }
    }

    val (onlineCount, strangerCount) = remember(devices) { devices.count { it.isOnline } to devices.count { it.isOnline && !it.isTrusted } }
    val unackedHighAlerts = remember(alerts) { alerts.count { !it.acknowledged && (it.severity == AlertSeverity.HIGH || it.severity == AlertSeverity.CRITICAL) } }
    val criticalAlerts = remember(alerts) { alerts.count { !it.acknowledged && it.severity == AlertSeverity.CRITICAL } }
    val liveScore = remember(devices, wifiScan, alerts, vpnRunning, correlation) { minOf(vm.repo.computeSecurityScore(), correlation.healthScore).coerceIn(0, 100) }
    val heroState = remember(localNet, liveScore, strangerCount, finalReport, unackedHighAlerts, criticalAlerts) {
        ConsumerHeroStateMapper.resolve(localNet, liveScore, strangerCount, finalReport, unackedHighAlerts, criticalAlerts)
    }
    val pendingProposals = remember(aiProposals) {
        aiProposals.filter { it.status == AiProposalStatus.PENDING }
            .sortedByDescending { when (it.severity) { AlertSeverity.CRITICAL -> 4; AlertSeverity.HIGH -> 3; AlertSeverity.WARNING -> 2; AlertSeverity.INFO -> 1 } }
    }
    val hasMatchingRouter = remember(routers, localNet, activeProfileId) { vm.repo.findMatchingRouterForCurrentNetwork() != null }
    val isChecking = fullSweepBusy || autonomyStatus.runningCycle
    val wifiBadge = remember(localNet, meshReport, forensics, meshBusy) { ConsumerUiCompactLabels.wifiBadge(localNet, meshReport, forensics, meshBusy) }
    val devicesBadge = remember(onlineCount, strangerCount) { ConsumerUiCompactLabels.devicesBadge(onlineCount, strangerCount) }
    val speedBadge = remember(wan, localNet, forensics, speedTestBusy) { ConsumerUiCompactLabels.speedBadge(wan, localNet, forensics, speedTestBusy) }

    LazyColumn(
        state = listState,
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        otaUpdate?.let { upd ->
            item(key = "ota_strip") {
                HyperCard(padding = 12.dp, cornerRadius = 18.dp) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text("Có bản cập nhật mới v${upd.versionName}", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 13.sp, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                        Spacer(Modifier.width(8.dp))
                        HyperPrimaryButton(
                            text = when { otaDownloading && otaProgress >= 0f -> "${(otaProgress * 100).toInt()}%"; otaDownloading -> "Đang tải..."; otaBusy -> "Đang kiểm..."; else -> "Cập nhật" },
                            icon = Icons.Rounded.SystemUpdateAlt, compact = true, enabled = !otaBusy,
                            onClick = { vm.downloadAndInstallOta(onInstallApk) }
                        )
                    }
                    if (otaDownloading) {
                        Spacer(Modifier.height(6.dp))
                        if (otaProgress < 0f) LinearProgressIndicator(modifier = Modifier.fillMaxWidth().height(4.dp).clip(RoundedCornerShape(50)))
                        else LinearProgressIndicator(progress = { otaProgress.coerceIn(0f, 1f) }, modifier = Modifier.fillMaxWidth().height(4.dp).clip(RoundedCornerShape(50)))
                    }
                }
            }
        }

        networkSwitchNotice?.let { sw ->
            item(key = "net_switch_strip") {
                Surface(shape = RoundedCornerShape(16.dp), color = p.emeraldContainer, border = BorderStroke(1.dp, p.emeraldInk.copy(alpha = 0.28f)), modifier = Modifier.fillMaxWidth()) {
                    Row(Modifier.padding(horizontal = 14.dp, vertical = 6.dp), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text("Đã chuyển sang: ${sw.profileName.ifBlank { sw.currentLabel }}", color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 12.5.sp, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                        TextButton(onClick = { vm.repo.dismissNetworkSwitchNotice() }, modifier = Modifier.defaultMinSize(minWidth = 48.dp, minHeight = 48.dp)) {
                            Text("OK", color = p.emeraldInk, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                        }
                    }
                }
            }
        }

        // BLOCK 1: UNIFIED AI AUTONOMOUS STATUS HERO CARD
        item(key = "hero_block") {
            ConsumerHeroBlock(
                heroState, isChecking, fullSweepBusy, autopilotProgress, aiAutoObserver.enabled, autonomyStatus,
                strangerCount, localNet.isConnected, wifiBadge, devicesBadge, speedBadge,
                onOpenWifiSheet = { showWifiSheet = true },
                onOpenDevicesTab = onOpenDevicesTab,
                onOpenSpeedSheet = { showSpeedSheet = true },
                onRunOptimizeNow = { vm.runAutonomousCycleNow() }
            )
        }

        // BLOCK 2: "AI đề xuất sửa" CARD (Only when non-empty)
        if (pendingProposals.isNotEmpty()) {
            item(key = "proposals_block") {
                val visibleProposals = if (showAllProposals) pendingProposals else pendingProposals.take(3)
                HyperCard(padding = 14.dp, cornerRadius = 22.dp) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text("AI đề xuất sửa (${pendingProposals.size})", color = p.textPrimary, fontWeight = FontWeight.ExtraBold, fontSize = 15.5.sp)
                        if (pendingProposals.size > 3) {
                            TextButton(onClick = { showAllProposals = !showAllProposals }, modifier = Modifier.defaultMinSize(minHeight = 48.dp)) {
                                Text(if (showAllProposals) "Thu gọn" else "Xem thêm (+${pendingProposals.size - 3})", color = p.blueInk, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                            }
                        }
                    }
                    Spacer(Modifier.height(6.dp))
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        visibleProposals.forEach { proposal ->
                            ProposalItemCard(
                                proposal = proposal,
                                onApprove = {
                                    val runApprove = { vm.approveRepairProposal(proposal, onToggleVpnRequest, onOpenModemBrowserWithUrl) }
                                    if ((proposal.isHighImpact || proposal.requiresBiometric) && bioLock) {
                                        onRequestBiometricGate("Xác nhận thao tác quan trọng: ${proposal.titleVi}", runApprove)
                                    } else runApprove()
                                },
                                onSecondary = { vm.secondaryActionRepairProposal(proposal) },
                                onDismiss = { vm.dismissRepairProposal(proposal.id) }
                            )
                        }
                    }
                }
            }
        }

        // INTERACTIVE Q&A ANSWER CARD (Only when ConsumerHomeQaState.shouldShowInteractiveQaCard is true)
        val report = finalReport
        if (ConsumerHomeQaState.shouldShowInteractiveQaCard(report, dismissedReportMs) && report != null) {
            item(key = "qa_answer_card") {
                ConsumerInteractiveQaCard(
                    report = report,
                    hasMatchingRouter = hasMatchingRouter,
                    routerActionBusy = routerActionBusy || appCommandBusy,
                    showTechDetails = showTechDetails,
                    isActionValid = { vm.isValidCurrentExecutionIdentity(it) },
                    isCommandValid = { vm.isValidCurrentExecutionIdentity(it) },
                    onClose = { dismissedReportMs = report.generatedAtMs },
                    onToggleTechDetails = { showTechDetails = !showTechDetails },
                    onApproveAction = { act ->
                        if (act.riskLevel == CommandRiskLevel.HIGH_IMPACT) {
                            pendingHighRiskRouterAction = act
                        } else {
                            val run = { vm.executeAiRouterAction(act) }
                            if (bioLock && act.target != RouterCommandTarget.LOCAL_DPI_RULE) {
                                onRequestBiometricGate("Xác thực để AI sửa giúp: ${AiUserReportParser.toPlainVietnameseActionLabel(act)}", run)
                            } else run()
                        }
                    },
                    onApproveRule = { rule ->
                        val added = vm.repo.addFirewallRule(rule.type, rule.value, "[AI Trợ lý] ${rule.reason}")
                        val fb = ConsumerTextFormatter.evaluateFirewallRuleFeedback(rule.type, rule.value, added, vpnRunning, vpnMode)
                        vm.postToast(ConsumerUiCompactLabels.sanitizeConsumerCopy(fb.message))
                        if (added && fb.needsShieldAction) pendingShieldEnablePrompt = rule.value to fb
                    },
                    onExecuteAppCommand = { vm.executeAiAppCommand(it) },
                    onOpenModemBrowser = { onOpenModemBrowserWithUrl("") }
                )
            }
        }

        // BLOCK 3: "AI vừa tự xử lý cho bạn" CARD
        item(key = "auto_actions_block") {
            HyperCard(padding = 14.dp, cornerRadius = 22.dp) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text("AI vừa tự xử lý cho bạn", color = p.textPrimary, fontWeight = FontWeight.ExtraBold, fontSize = 15.5.sp, modifier = Modifier.weight(1f))
                    if (aiAutoActions.size > 3) {
                        TextButton(onClick = { showAutoActionsSheet = true }, modifier = Modifier.defaultMinSize(minHeight = 48.dp)) {
                            Text("Xem tất cả (${aiAutoActions.size})", color = p.blueInk, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                        }
                    }
                }
                Spacer(Modifier.height(6.dp))
                if (aiAutoActions.isEmpty()) {
                    Row(
                        modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(p.emeraldContainer).padding(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Icon(Icons.Rounded.VerifiedUser, null, tint = p.emeraldInk, modifier = Modifier.size(20.dp))
                        Text("AI đang tự động theo dõi 24/7 — mạng ổn định, chưa phát hiện mối nguy nào.", color = p.textPrimary, fontSize = 12.5.sp, lineHeight = 18.sp)
                    }
                } else {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        aiAutoActions.take(3).forEach { action ->
                            ConsumerAutoActionRow(action = action, onUndo = { vm.undoAutoAction(action.id) })
                        }
                    }
                }
            }
        }

        if (streamingAiText.isNotBlank() && (aiBusy || fullSweepBusy)) {
            item(key = "streaming_preview") {
                HyperCard(padding = 14.dp, cornerRadius = 22.dp) {
                    val indigoInk = p.accessibleInk(HyperColors.HyperIndigo)
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        HyperAnimatedScanIcon(scanning = true, icon = Icons.Rounded.AutoAwesome, tint = indigoInk, size = 16.dp)
                        Text("AI đang trả lời trực tiếp...", color = indigoInk, fontWeight = FontWeight.Bold, fontSize = 12.5.sp)
                    }
                    Spacer(Modifier.height(6.dp))
                    HyperRichMarkdownView(markdown = streamingAiText)
                }
            }
        }

        // BLOCK 4: CLEAN 1-LINE ASK AI BAR (Zero 5-chip technical scroll bar!)
        item(key = "ask_ai_bar") {
            HyperCard(padding = 12.dp, cornerRadius = 22.dp) {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = userQuestion,
                        onValueChange = { userQuestion = it },
                        modifier = Modifier.weight(1f).focusRequester(askFocusRequester),
                        placeholder = { Text("Nhắn yêu cầu cho AI...", fontSize = 13.sp) },
                        singleLine = true,
                        shape = RoundedCornerShape(16.dp)
                    )
                    HyperPrimaryButton(
                        text = "Gửi", icon = Icons.AutoMirrored.Rounded.Send, compact = true,
                        enabled = !fullSweepBusy && userQuestion.isNotBlank(),
                        onClick = { val q = userQuestion.trim(); userQuestion = ""; vm.runAiAutopilotRequest(q) }
                    )
                }
            }
        }
    }

    if (showWifiSheet) ConsumerWifiDetailSheet(localNet, wan, meshReport, meshBusy, { vm.runStandaloneMeshAudit() }, { showWifiSheet = false })
    if (showSpeedSheet) ConsumerSpeedDetailSheet(localNet, wan, forensics, speedTestBusy, { vm.runWanSpeedTest() }, { showSpeedSheet = false })
    if (showAlertsSheet) {
        ConsumerBlockedAndAlertsSheet(
            vm = vm, initialTab = 1,
            onAskAiExplainAlert = { alert ->
                showAlertsSheet = false
                vm.runAiAutopilotRequest("Giải thích đơn giản cảnh báo '${alert.title}' (${alert.detail}) và hướng dẫn xử lý an toàn giúp mình")
            },
            onDismiss = { showAlertsSheet = false }
        )
    }
    if (showAutoActionsSheet) {
        ConsumerAutoActionsHistorySheet(aiAutoActions, { vm.undoAutoAction(it) }, { showAutoActionsSheet = false })
    }

    pendingHighRiskRouterAction?.let { act ->
        val matchedRouter = remember(routers, activeProfileId, localNet.gatewayIp) { vm.repo.findMatchingRouterForCurrentNetwork() }
        val targetLabel = matchedRouter?.let { "${it.name} (${it.urlOrHost})" } ?: localNet.gatewayIp.ifBlank { act.target.labelVi }
        AiRouterActionHighImpactDialog(
            action = act, targetRouterLabel = targetLabel, displaySummary = AiUserReportParser.toPlainVietnameseActionLabel(act),
            onConfirm = {
                pendingHighRiskRouterAction = null
                val run = { vm.executeAiRouterAction(act) }
                if (bioLock && act.target != RouterCommandTarget.LOCAL_DPI_RULE) {
                    onRequestBiometricGate("Xác nhận để AI sửa giúp: ${AiUserReportParser.toPlainVietnameseActionLabel(act)}", run)
                } else run()
            },
            onDismiss = { pendingHighRiskRouterAction = null; vm.postToast("Đã hủy thao tác: ${AiUserReportParser.toPlainVietnameseActionLabel(act)}") }
        )
    }

    pendingShieldEnablePrompt?.let { (blockedValue, feedback) ->
        val targetMode = feedback.requiredShieldMode ?: VpnInspectionMode.DNS_GUARD
        AlertDialog(
            onDismissRequest = { pendingShieldEnablePrompt = null },
            title = { Text("Bật Lá chắn bảo vệ?", fontSize = 16.sp, fontWeight = FontWeight.Bold) },
            text = { Column(Modifier.verticalScroll(rememberScrollState())) { Text(ConsumerUiCompactLabels.sanitizeConsumerCopy(feedback.message.ifBlank { "Đã lưu mục chặn '$blockedValue'." }), fontSize = 13.sp, lineHeight = 18.sp) } },
            confirmButton = {
                HyperPrimaryButton(
                    text = if (targetMode == VpnInspectionMode.FULL_DPI) "Bảo vệ toàn diện" else "Bật Lá chắn",
                    icon = Icons.Rounded.VerifiedUser, accentColor = HyperColors.HyperEmerald, compact = true,
                    onClick = {
                        pendingShieldEnablePrompt = null
                        when (ConsumerTextFormatter.resolveShieldActivationAction(vpnRunning, vpnMode, targetMode)) {
                            ConsumerTextFormatter.ShieldActionKind.UPGRADE_MODE -> vm.setVpnModeAndNotify(targetMode)
                            ConsumerTextFormatter.ShieldActionKind.START_VPN -> onToggleVpnRequest(targetMode)
                            ConsumerTextFormatter.ShieldActionKind.NONE -> Unit
                        }
                    }
                )
            },
            dismissButton = { TextButton(onClick = { pendingShieldEnablePrompt = null }) { Text("Để sau") } }
        )
    }
}

@Composable
private fun ConsumerHeroBlock(
    heroState: ConsumerHeroUiState,
    isChecking: Boolean,
    fullSweepBusy: Boolean,
    autopilotProgress: Float,
    autonomyEnabled: Boolean,
    autonomyStatus: AiAutonomyRuntimeStatus,
    strangerCount: Int,
    isConnected: Boolean,
    wifiBadge: String,
    devicesBadge: String,
    speedBadge: String,
    onOpenWifiSheet: () -> Unit,
    onOpenDevicesTab: () -> Unit,
    onOpenSpeedSheet: () -> Unit,
    onRunOptimizeNow: () -> Unit
) {
    val heroBrush = when (heroState.tone) {
        ConsumerHeroTone.DISCONNECTED_SLATE -> Brush.linearGradient(listOf(Color(0xFF475569), Color(0xFF334155)))
        ConsumerHeroTone.CRITICAL_RED -> Brush.linearGradient(listOf(Color(0xFFDC2626), Color(0xFF991B1B)))
        ConsumerHeroTone.CAUTION_AMBER -> Brush.linearGradient(ConsumerHeroPalette.cautionStops)
        ConsumerHeroTone.SAFE_EMERALD -> Brush.linearGradient(ConsumerHeroPalette.safeStops)
        ConsumerHeroTone.HEALTHY_BLUE -> Brush.linearGradient(listOf(Color(0xFF0A66FF), Color(0xFF2563EB)))
    }
    val reducedMotion = rememberReducedMotion()
    val dotScale = if ((autonomyEnabled || isChecking) && !reducedMotion) {
        val anim by rememberInfiniteTransition(label = "heroStatusPulse").animateFloat(
            initialValue = 0.85f, targetValue = 1.25f,
            animationSpec = infiniteRepeatable(tween(900), RepeatMode.Reverse), label = "pulseDot"
        )
        anim
    } else if (autonomyEnabled || isChecking) 1.0f else 0.85f
    val pillLabel = ConsumerHeroPalette.statusPillText(isChecking, autonomyEnabled)
    val rawSummary = if (strangerCount > 0 || !isConnected || heroState.tone == ConsumerHeroTone.CRITICAL_RED) heroState.subtitle
    else autonomyStatus.lastSummaryVi.ifBlank { heroState.subtitle }

    Surface(modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(28.dp)), shape = RoundedCornerShape(28.dp), shadowElevation = 6.dp) {
        Column(modifier = Modifier.fillMaxWidth().background(heroBrush).padding(18.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
            Row(
                modifier = Modifier.clip(RoundedCornerShape(50)).background(Color.White.copy(alpha = 0.18f)).padding(horizontal = 12.dp, vertical = 5.dp),
                verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Box(Modifier.size(8.dp).graphicsLayer { scaleX = dotScale; scaleY = dotScale }.clip(CircleShape).background(if (autonomyEnabled || isChecking) Color(0xFF6EE7B7) else Color.White.copy(alpha = 0.65f)))
                Text(pillLabel, color = Color.White, fontSize = 11.5.sp, fontWeight = FontWeight.Bold, maxLines = 1)
            }
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                ConsumerScoreArcGauge(score = heroState.score, sizeDp = 80.dp)
                Spacer(Modifier.width(14.dp))
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(ConsumerUiCompactLabels.sanitizeConsumerCopy(heroState.title), color = Color.White, fontWeight = FontWeight.ExtraBold, fontSize = 17.sp, lineHeight = 22.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
                    Text(ConsumerUiCompactLabels.sanitizeConsumerCopy(rawSummary), color = Color.White.copy(alpha = 0.90f), fontSize = 12.5.sp, lineHeight = 17.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
                }
            }
            Row(
                modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Color.White.copy(alpha = 0.15f)).padding(horizontal = 6.dp, vertical = 6.dp),
                horizontalArrangement = Arrangement.SpaceEvenly
            ) {
                HeroInlineMetric("Wi-Fi", wifiBadge, Modifier.weight(1f), onOpenWifiSheet)
                HeroInlineMetric("Thiết bị", devicesBadge, Modifier.weight(1f), onOpenDevicesTab)
                HeroInlineMetric("Tốc độ", speedBadge, Modifier.weight(1f), onOpenSpeedSheet)
            }
            Button(
                onClick = onRunOptimizeNow, enabled = !isChecking, modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp), shape = RoundedCornerShape(16.dp),
                colors = ButtonDefaults.buttonColors(Color.White, Color(0xFF0A3D91), Color.White.copy(alpha = 0.78f), Color(0xFF0A3D91)),
                elevation = ButtonDefaults.buttonElevation(defaultElevation = 0.dp)
            ) {
                HyperAnimatedScanIcon(scanning = isChecking, icon = if (isChecking) Icons.Rounded.Sync else Icons.Rounded.AutoAwesome, tint = Color(0xFF0A3D91), size = 19.dp)
                Spacer(Modifier.width(8.dp))
                Text(if (isChecking) "Đang kiểm tra mạng..." else "Quét & tối ưu ngay", fontWeight = FontWeight.ExtraBold, fontSize = 14.5.sp, maxLines = 1)
            }
            if (isChecking) {
                if (fullSweepBusy) {
                    val stepText = when { autopilotProgress < 0.65f -> "Bước 1/3: Đang kiểm tra Wi-Fi và thiết bị trong nhà..."; autopilotProgress < 0.90f -> "Bước 2/3: AI đang tìm nguyên nhân và xử lý..."; else -> "Bước 3/3: Đang kiểm tra lại cho chắc chắn..." }
                    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(stepText, color = Color.White, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, maxLines = 2)
                        LinearProgressIndicator(progress = { autopilotProgress.coerceIn(0.08f, 1f) }, modifier = Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(50)), color = Color.White, trackColor = Color.White.copy(alpha = 0.25f))
                    }
                } else {
                    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(ConsumerUiCompactLabels.sanitizeConsumerCopy(autonomyStatus.stageLabelVi), color = Color.White, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        LinearProgressIndicator(modifier = Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(50)), color = Color.White, trackColor = Color.White.copy(alpha = 0.25f))
                    }
                }
            }
        }
    }
}

@Composable
private fun HeroInlineMetric(label: String, value: String, modifier: Modifier = Modifier, onClick: () -> Unit) {
    Column(
        modifier = modifier.defaultMinSize(minHeight = 48.dp).clip(RoundedCornerShape(12.dp)).clickable(onClick = onClick).padding(horizontal = 4.dp, vertical = 4.dp),
        horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center
    ) {
        Text(label, color = Color.White.copy(alpha = 0.90f), fontSize = 11.sp, maxLines = 1)
        Text(value, color = Color.White, fontWeight = FontWeight.Bold, fontSize = 12.5.sp, maxLines = 1, softWrap = false, overflow = TextOverflow.Ellipsis)
    }
}

@Composable
private fun ProposalItemCard(proposal: AiRepairProposal, onApprove: () -> Unit, onSecondary: () -> Unit, onDismiss: () -> Unit) {
    val p = LocalHyperPalette.current
    val sevColor = severityColor(proposal.severity)
    val hasSecondary = proposal.secondaryLabelVi.isNotBlank()
    Column(
        modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(p.surfaceSubtle).border(1.dp, sevColor.copy(alpha = 0.35f), RoundedCornerShape(16.dp)).padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Box(Modifier.size(9.dp).clip(CircleShape).background(sevColor))
            Text(ConsumerUiCompactLabels.sanitizeConsumerCopy(proposal.titleVi), color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 13.5.sp, maxLines = 2, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
        }
        Text(ConsumerUiCompactLabels.sanitizeConsumerCopy(proposal.reasonVi), color = p.textSecondary, fontSize = 12.sp, lineHeight = 17.sp, maxLines = 3, overflow = TextOverflow.Ellipsis)
        if (proposal.impactVi.isNotBlank()) {
            Text("⚠ ${ConsumerUiCompactLabels.sanitizeConsumerCopy(proposal.impactVi)}", color = if (proposal.isHighImpact) p.crimsonInk else p.amberInk, fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold, maxLines = 2, overflow = TextOverflow.Ellipsis)
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
            HyperPrimaryButton(ConsumerUiCompactLabels.sanitizeConsumerCopy(proposal.actionLabelVi), accentColor = if (proposal.isHighImpact) HyperColors.HyperAmber else HyperColors.HyperBlue, compact = true, maxLines = 2, modifier = Modifier.weight(1f), onClick = onApprove)
            if (hasSecondary) {
                HyperTonalButton(proposal.secondaryLabelVi, accentColor = HyperColors.HyperEmerald, compact = true, maxLines = 2, modifier = Modifier.weight(1f), onClick = onSecondary)
            } else {
                HyperOutlineButton(proposal.dismissLabelVi.ifBlank { "Bỏ qua" }, compact = true, onClick = onDismiss)
            }
        }
        if (hasSecondary) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                TextButton(onClick = onDismiss, modifier = Modifier.defaultMinSize(minWidth = 48.dp, minHeight = 48.dp)) {
                    Text(proposal.dismissLabelVi.ifBlank { "Bỏ qua" }, color = p.textSecondary, fontSize = 12.sp)
                }
            }
        }
    }
}

@Composable
private fun ConsumerInteractiveQaCard(
    report: AiFinalUserReport,
    hasMatchingRouter: Boolean,
    routerActionBusy: Boolean,
    showTechDetails: Boolean,
    isActionValid: (AiRouterAction) -> Boolean,
    isCommandValid: (AiAppCommand) -> Boolean,
    onClose: () -> Unit,
    onToggleTechDetails: () -> Unit,
    onApproveAction: (AiRouterAction) -> Unit,
    onApproveRule: (AiSuggestedRule) -> Unit,
    onExecuteAppCommand: (AiAppCommand) -> Unit,
    onOpenModemBrowser: () -> Unit
) {
    val p = LocalHyperPalette.current
    val statusColor = when (report.status) {
        SimpleHealthStatus.AN_TOAN -> p.emeraldInk
        SimpleHealthStatus.CAN_CHU_Y -> p.amberInk
        SimpleHealthStatus.NGUY_HIEM -> p.crimsonInk
    }

    HyperCard(padding = 14.dp, cornerRadius = 22.dp) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            HyperBadge("Trợ lý AI trả lời", statusColor)
            TextButton(onClick = onClose, modifier = Modifier.defaultMinSize(minWidth = 48.dp, minHeight = 48.dp)) {
                Text("Đóng", color = p.blueInk, fontWeight = FontWeight.Bold, fontSize = 12.5.sp)
            }
        }
        if (report.headline.isNotBlank()) {
            Text(ConsumerUiCompactLabels.sanitizeConsumerCopy(report.headline), color = p.textPrimary, fontWeight = FontWeight.ExtraBold, fontSize = 15.5.sp, lineHeight = 21.sp)
        }
        if (report.plainSummary.isNotBlank()) {
            Spacer(Modifier.height(6.dp))
            Text(ConsumerUiCompactLabels.sanitizeConsumerCopy(report.plainSummary), color = p.textSecondary, fontSize = 13.sp, lineHeight = 19.sp)
        }
        if (report.autoFixedItems.isNotEmpty()) {
            Spacer(Modifier.height(10.dp))
            Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(p.emeraldContainer).padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("AI đã tự xử lý giúp bạn:", color = p.emeraldInk, fontWeight = FontWeight.Bold, fontSize = 12.5.sp)
                report.autoFixedItems.forEach { Text("✓ ${ConsumerUiCompactLabels.sanitizeConsumerCopy(it)}", color = p.textPrimary, fontSize = 12.sp) }
            }
        }
        val proofs = remember(report.verifiedAfterFixItems) {
            report.verifiedAfterFixItems.map { ConsumerTextFormatter.formatVerifiedAfterFixForConsumer(it) }.filter { it.isNotBlank() }
        }
        if (proofs.isNotEmpty()) {
            Spacer(Modifier.height(8.dp))
            Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(p.blueContainer).padding(10.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text("Đã kiểm tra lại sau khi sửa:", color = p.blueInk, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                proofs.forEach { Text("• $it", color = p.textPrimary, fontSize = 12.sp) }
            }
        }
        if (report.foundIssues.isNotEmpty()) {
            Spacer(Modifier.height(10.dp))
            Text("Vấn đề tìm thấy (${report.foundIssues.size})", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
            Spacer(Modifier.height(6.dp))
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                report.foundIssues.forEach { issue ->
                    Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(p.surfaceSubtle).padding(10.dp)) {
                        Text(ConsumerUiCompactLabels.sanitizeConsumerCopy(issue.title), color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                        Text(ConsumerUiCompactLabels.sanitizeConsumerCopy(issue.explanation), color = p.textSecondary, fontSize = 12.sp)
                        Spacer(Modifier.height(4.dp))
                        Text("Cách xử lý: ${ConsumerUiCompactLabels.sanitizeConsumerCopy(issue.howToFix)}", color = p.blueInk, fontSize = 12.sp, fontWeight = FontWeight.Medium)
                    }
                }
            }
        }
        if (report.bestAdvice.isNotEmpty()) {
            Spacer(Modifier.height(10.dp))
            Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(p.surfaceSubtle).padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("Lời khuyên cho bạn", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 12.5.sp)
                report.bestAdvice.forEach { Text("• ${ConsumerUiCompactLabels.sanitizeConsumerCopy(it)}", color = p.textSecondary, fontSize = 12.sp) }
            }
        }
        val executablePending = remember(report.pendingActions) { report.pendingActions.filter { it.riskLevel != CommandRiskLevel.BLOCKED } }
        val safePendingAppCmds = remember(report.pendingAppCommands) {
            report.pendingAppCommands.filter {
                !it.requiresExplicitConfirm && it.riskLevel != CommandRiskLevel.HIGH_IMPACT && it.riskLevel != CommandRiskLevel.BLOCKED
            }
        }
        if (executablePending.isNotEmpty() || report.pendingRules.isNotEmpty() || safePendingAppCmds.isNotEmpty()) {
            Spacer(Modifier.height(10.dp))
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                safePendingAppCmds.forEach { cmd ->
                    val cmdValid = isCommandValid(cmd)
                    val label = ConsumerHomeQaState.actionButtonLabel(
                        ConsumerUiCompactLabels.sanitizeConsumerCopy(AiCommandOsEngine.toPlainVietnameseAppCommandLabel(cmd)),
                        cmdValid
                    )
                    HyperPrimaryButton(label, compact = true, maxLines = 2, enabled = !routerActionBusy && cmdValid, modifier = Modifier.fillMaxWidth(), onClick = { onExecuteAppCommand(cmd) })
                }
                executablePending.forEach { act ->
                    val actValid = isActionValid(act)
                    val canRun = actValid && (act.target == RouterCommandTarget.LOCAL_DPI_RULE || hasMatchingRouter)
                    val label = ConsumerHomeQaState.actionButtonLabel(
                        ConsumerUiCompactLabels.sanitizeConsumerCopy(AiUserReportParser.toPlainVietnameseActionLabel(act)),
                        actValid
                    )
                    HyperPrimaryButton(label, compact = true, maxLines = 2, enabled = !routerActionBusy && canRun, modifier = Modifier.fillMaxWidth(), onClick = { onApproveAction(act) })
                }
                report.pendingRules.forEach { r ->
                    HyperTonalButton("Chặn ${r.value}", accentColor = HyperColors.HyperCrimson, compact = true, maxLines = 2, modifier = Modifier.fillMaxWidth(), onClick = { onApproveRule(r) })
                }
                if (executablePending.any { it.target != RouterCommandTarget.LOCAL_DPI_RULE } && !hasMatchingRouter) {
                    HyperOutlineButton("Mở trang Modem cùng AI", compact = true, accentColor = HyperColors.HyperBlue, modifier = Modifier.fillMaxWidth(), onClick = onOpenModemBrowser)
                }
            }
        }
        if (report.technicalReport.isNotBlank()) {
            Spacer(Modifier.height(6.dp))
            Row(
                modifier = Modifier.fillMaxWidth().defaultMinSize(minHeight = 48.dp).clip(RoundedCornerShape(12.dp)).clickable(onClick = onToggleTechDetails).padding(horizontal = 4.dp),
                horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically
            ) {
                Text(if (showTechDetails) "Ẩn chi tiết kỹ thuật" else "Xem chi tiết bổ sung", color = p.blueInk, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                Icon(if (showTechDetails) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore, contentDescription = null, tint = p.blueInk)
            }
            if (showTechDetails) HyperRichMarkdownView(markdown = report.technicalReport)
        }
    }
}
