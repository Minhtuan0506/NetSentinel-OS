package com.lanwan.sentinel.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Undo
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.lanwan.sentinel.canAuthenticateBiometricOrCredential
import com.lanwan.sentinel.engine.soc.AutonomyExecutionSupport
import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.MainViewModel
import com.lanwan.sentinel.ui.components.*
import com.lanwan.sentinel.ui.theme.HyperColors
import com.lanwan.sentinel.ui.theme.HyperType
import com.lanwan.sentinel.ui.theme.LocalHyperPalette
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ConsumerSheetFrame(
    onDismiss: () -> Unit,
    scrollable: Boolean = false,
    content: @Composable ColumnScope.() -> Unit
) {
    ModalBottomSheet(onDismissRequest = onDismiss) {
        val base = Modifier.fillMaxWidth().let { if (scrollable) it.verticalScroll(rememberScrollState()) else it }
        Column(
            modifier = base.navigationBarsPadding().imePadding().padding(horizontal = 20.dp).padding(bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
            content = content
        )
    }
}

@Composable
internal fun ConsumerDetailKeyValueRow(label: String, value: String) {
    val p = LocalHyperPalette.current
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
        Text(label, color = p.textMuted, fontSize = 12.5.sp)
        Spacer(Modifier.width(12.dp))
        Text(value, color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 12.5.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

@Composable
internal fun ConsumerAutoActionRow(
    action: AiAutoActionRecord,
    onUndo: () -> Unit
) {
    val p = LocalHyperPalette.current
    Row(
        modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(p.surfaceSubtle).padding(10.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(Modifier.weight(1f)) {
            Text(ConsumerUiCompactLabels.sanitizeConsumerCopy(action.titleVi), color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 13.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
            val sub = buildString {
                if (action.detailVi.isNotBlank()) { append(ConsumerUiCompactLabels.sanitizeConsumerCopy(action.detailVi)); append(" • ") }
                append(formatTimestamp(action.timestampMs))
            }
            Text(sub, color = p.textSecondary, fontSize = 11.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
        }
        Spacer(Modifier.width(8.dp))
        if (!action.undone && AutonomyExecutionSupport.isUndoableToken(action.undoToken)) {
            HyperTonalButton(text = "Hoàn tác", icon = Icons.AutoMirrored.Rounded.Undo, accentColor = HyperColors.HyperAmber, compact = true, onClick = onUndo)
        } else if (action.undone) {
            HyperBadge("Đã hoàn tác", p.textMuted)
        }
    }
}

@Composable
fun ConsumerWifiDetailSheet(
    localNet: LocalNetworkSnapshot,
    wan: WanTelemetry,
    meshReport: MeshTopologyReport?,
    meshBusy: Boolean,
    onRunMeshAudit: () -> Unit,
    onDismiss: () -> Unit
) {
    val p = LocalHyperPalette.current
    val isCell = localNet.transportType.equals("CELLULAR", ignoreCase = true)
    val badge = ConsumerUiCompactLabels.wifiBadge(localNet, meshReport, null, meshBusy)
    val badgeColor = when {
        !localNet.isConnected -> p.textMuted
        badge == "Hơi nhiễu" || badge == "Sóng yếu" -> HyperColors.HyperAmber
        else -> HyperColors.HyperEmerald
    }
    ConsumerSheetFrame(onDismiss = onDismiss) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Text(if (isCell) "Kết nối Di động 4G / 5G" else "Chi tiết Sóng Wi-Fi", color = p.textPrimary, fontWeight = FontWeight.ExtraBold, fontSize = 18.sp)
            HyperBadge(text = badge, color = badgeColor)
        }
        if (!localNet.isConnected) {
            Text("Thiết bị hiện chưa kết nối mạng Wi-Fi hay 4G/5G.", color = p.textSecondary, fontSize = 13.sp)
        } else if (isCell) {
            Text("Điện thoại đang dùng dữ liệu di động 4G/5G (không kết nối Wi-Fi nội bộ).", color = p.textSecondary, fontSize = 13.sp)
            ConsumerDetailKeyValueRow("Kiểu mạng", localNet.transportType)
            if (wan.isp.isNotBlank() && wan.isp != "—") ConsumerDetailKeyValueRow("Nhà mạng", wan.isp)
        } else {
            ConsumerDetailKeyValueRow("Tên Wi-Fi", localNet.wifiSsid.ifBlank { "Đang ẩn (bật GPS để hiện SSID)" })
            ConsumerDetailKeyValueRow("Cường độ sóng", if (localNet.rssiDbm != 0) "${localNet.rssiDbm} dBm" else "—")
            ConsumerDetailKeyValueRow("Tốc độ liên kết", if (localNet.linkSpeedMbps > 0) "${localNet.linkSpeedMbps} Mbps" else "—")
            ConsumerDetailKeyValueRow("Tần số", if (localNet.frequencyMhz > 0) "${localNet.frequencyMhz} MHz" else "—")
            meshReport?.takeIf { it.analyzedAtMs > 0L }?.let { mr ->
                ConsumerDetailKeyValueRow("Hệ thống Mesh", if (mr.isMeshDetected) "${mr.nodeCount} cục Mesh (Điểm ${mr.meshHealthScore}/100)" else "1 cục phát đơn")
            }
            HyperPrimaryButton(
                text = if (meshBusy) "Đang kiểm tra sóng Wi-Fi..." else "Đo lại Sóng & Wi-Fi Mesh",
                icon = Icons.Rounded.WifiFind,
                enabled = !meshBusy,
                modifier = Modifier.fillMaxWidth(),
                onClick = onRunMeshAudit
            )
        }
    }
}

@Composable
fun ConsumerSpeedDetailSheet(
    localNet: LocalNetworkSnapshot,
    wan: WanTelemetry,
    forensics: DeepForensicsReport?,
    speedTestBusy: Boolean,
    onRunSpeedTest: () -> Unit,
    onDismiss: () -> Unit
) {
    val p = LocalHyperPalette.current
    val badgeColor = when {
        !localNet.isConnected -> p.textMuted
        forensics?.bottleneckOrigin == BottleneckOrigin.WAN_OFFLINE -> HyperColors.HyperCrimson
        wan.downloadMbps > 0.0 || forensics?.bottleneckOrigin == BottleneckOrigin.HEALTHY -> HyperColors.HyperEmerald
        else -> HyperColors.HyperBlue
    }
    ConsumerSheetFrame(onDismiss = onDismiss) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Text("Tốc độ Mạng Thực tế", color = p.textPrimary, fontWeight = FontWeight.ExtraBold, fontSize = 18.sp)
            HyperBadge(if (localNet.transportType.equals("CELLULAR", true)) "Qua 4G / 5G" else if (localNet.isConnected) "Qua Wi-Fi" else "Chưa nối", badgeColor)
        }
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            HyperCard(modifier = Modifier.weight(1f), padding = 12.dp, cornerRadius = 18.dp) {
                Text("Tải xuống", color = p.textSecondary, fontSize = 11.5.sp)
                Text(if (wan.downloadMbps > 0.0) String.format(Locale.US, "%.1f Mbps", wan.downloadMbps) else "Chưa đo", style = HyperType.metricCompact, color = p.emeraldInk, fontSize = 18.sp)
            }
            HyperCard(modifier = Modifier.weight(1f), padding = 12.dp, cornerRadius = 18.dp) {
                Text("Tải lên", color = p.textSecondary, fontSize = 11.5.sp)
                Text(if (wan.uploadMbps > 0.0) String.format(Locale.US, "%.1f Mbps", wan.uploadMbps) else "Chưa đo", style = HyperType.metricCompact, color = p.blueInk, fontSize = 18.sp)
            }
        }
        Text(wan.speedTestStatus, color = p.textSecondary, fontSize = 12.5.sp)
        forensics?.takeIf { it.capturedAtMs > 0L }?.let { f ->
            ConsumerDetailKeyValueRow("Độ ổn định", f.bottleneckOrigin.labelVi)
            if (f.bufferbloatGrade.isNotBlank()) ConsumerDetailKeyValueRow("Độ trễ khi tải nặng", "Hạng ${f.bufferbloatGrade}")
        }
        HyperPrimaryButton(
            text = if (speedTestBusy) "Đang đo tốc độ..." else "Đo tốc độ mạng ngay",
            icon = Icons.Rounded.Speed,
            enabled = localNet.isConnected && !speedTestBusy,
            modifier = Modifier.fillMaxWidth(),
            onClick = onRunSpeedTest
        )
        if (!localNet.isConnected) Text("Hãy bật Wi-Fi hoặc 4G/5G để đo tốc độ kết nối.", color = p.amberInk, fontSize = 12.sp)
    }
}

@Composable
fun ConsumerDeviceDetailSheet(
    dev: NetworkDevice,
    vm: MainViewModel,
    vpnRunning: Boolean,
    vpnMode: VpnInspectionMode,
    fullSweepBusy: Boolean = false,
    onRequestRename: () -> Unit,
    onAskAiCheck: () -> Unit,
    onToggleVpnRequest: (VpnInspectionMode) -> Unit,
    onDismiss: () -> Unit
) {
    val p = LocalHyperPalette.current
    val friendlyFaults = remember(dev.detectedFaults) {
        dev.detectedFaults.map { ConsumerUiCompactLabels.sanitizeConsumerCopy(ConsumerTextFormatter.formatDeviceFaultForConsumer(it)) }
    }
    val friendlyRisks = remember(dev.riskReasons) {
        dev.riskReasons.map { ConsumerUiCompactLabels.sanitizeConsumerCopy(ConsumerTextFormatter.formatDeviceFaultForConsumer(it)) }
    }
    ConsumerSheetFrame(onDismiss = onDismiss, scrollable = true) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(dev.displayName, color = p.textPrimary, fontWeight = FontWeight.ExtraBold, fontSize = 18.sp)
                Text("${dev.ip} • ${dev.vendor.ifBlank { dev.category.labelVi }}", style = HyperType.codeMono, color = p.textSecondary, fontSize = 11.5.sp)
            }
            Spacer(Modifier.width(8.dp))
            HyperBadge(
                text = when { !dev.isOnline -> "Đang tắt"; dev.isTrusted -> "Quen thuộc"; else -> "Máy lạ" },
                color = when { !dev.isOnline -> p.textMuted; dev.isTrusted -> p.emeraldInk; else -> p.crimsonInk }
            )
        }
        ConsumerDetailKeyValueRow("Trạng thái kết nối", if (dev.isOnline) "Đang kết nối" else if (dev.lastSeenEpochMs > 0L) "Lần cuối: ${formatTimestamp(dev.lastSeenEpochMs)}" else "Đang tắt")
        if (dev.mac.isNotBlank()) ConsumerDetailKeyValueRow("Địa chỉ MAC", dev.mac)
        if (dev.modelName.isNotBlank()) ConsumerDetailKeyValueRow("Dòng thiết bị", dev.modelName)

        if (friendlyFaults.isNotEmpty() || friendlyRisks.isNotEmpty()) {
            HorizontalDivider(color = p.border)
            Text("Chi tiết Vấn đề & Rủi ro (${friendlyFaults.size + friendlyRisks.size})", color = p.amberInk, fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
            friendlyFaults.forEach { Text("• $it", color = p.textPrimary, fontSize = 12.5.sp, lineHeight = 18.sp) }
            friendlyRisks.forEach { Text("• $it", color = p.textSecondary, fontSize = 12.sp, lineHeight = 17.sp) }
        } else {
            Text("Không phát hiện lỗi bảo mật hay cảnh báo nào trên thiết bị này.", color = p.emeraldInk, fontSize = 12.5.sp)
        }

        HorizontalDivider(color = p.border)
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            HyperOutlineButton(text = "Đổi tên", icon = Icons.Rounded.Edit, compact = true, modifier = Modifier.weight(1f), onClick = onRequestRename)
            HyperTonalButton(
                text = if (dev.isTrusted) "Đánh dấu lạ" else "Tin cậy",
                icon = Icons.Rounded.Verified,
                accentColor = if (dev.isTrusted) HyperColors.HyperAmber else HyperColors.HyperEmerald,
                compact = true,
                modifier = Modifier.weight(1f),
                onClick = {
                    val next = !dev.isTrusted
                    vm.repo.setDeviceTrusted(dev.ip, next)
                    vm.postToast(if (next) "Đã đánh dấu quen thuộc" else "Đã đánh dấu máy lạ")
                }
            )
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            HyperPrimaryButton(text = "AI kiểm tra", icon = Icons.Rounded.AutoAwesome, compact = true, enabled = !fullSweepBusy, modifier = Modifier.weight(1f), onClick = onAskAiCheck)
            if (!dev.isLocalDevice && !dev.isGateway) {
                HyperTonalButton(
                    text = "Chặn máy này",
                    icon = Icons.Rounded.Block,
                    accentColor = HyperColors.HyperCrimson,
                    compact = true,
                    modifier = Modifier.weight(1f),
                    onClick = {
                        val added = vm.repo.addFirewallRule(RuleType.BLOCK_IP, dev.ip, "Chặn từ tab Thiết bị")
                        val fb = ConsumerTextFormatter.evaluateFirewallRuleFeedback(RuleType.BLOCK_IP, dev.ip, added, vpnRunning, vpnMode)
                        vm.postToast(ConsumerUiCompactLabels.sanitizeConsumerCopy(fb.message))
                        if (added && fb.needsShieldAction) {
                            val reqMode = fb.requiredShieldMode ?: VpnInspectionMode.FULL_DPI
                            when (ConsumerTextFormatter.resolveShieldActivationAction(vpnRunning, vpnMode, reqMode)) {
                                ConsumerTextFormatter.ShieldActionKind.UPGRADE_MODE -> vm.setVpnModeAndNotify(reqMode)
                                ConsumerTextFormatter.ShieldActionKind.START_VPN -> onToggleVpnRequest(reqMode)
                                ConsumerTextFormatter.ShieldActionKind.NONE -> Unit
                            }
                        }
                    }
                )
            }
        }
    }
}

@Composable
fun ConsumerRenameDeviceDialog(dev: NetworkDevice, onSave: (label: String, trusted: Boolean) -> Unit, onDismiss: () -> Unit) {
    val p = LocalHyperPalette.current
    var labelDraft by remember(dev.ip) { mutableStateOf(dev.customLabel) }
    var trustedDraft by remember(dev.ip) { mutableStateOf(dev.isTrusted) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Tùy chỉnh thiết bị") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedTextField(value = labelDraft, onValueChange = { labelDraft = it }, label = { Text("Tên gợi nhớ (tùy chọn)") }, placeholder = { Text(dev.displayName) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Thiết bị quen thuộc (Tin cậy)", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                        Text("Tắt mục này nếu bạn nghi ngờ máy lạ để AI đánh dấu cảnh báo.", fontSize = 11.sp, color = p.textSecondary)
                    }
                    Spacer(Modifier.width(8.dp))
                    Switch(checked = trustedDraft, onCheckedChange = { trustedDraft = it })
                }
            }
        },
        confirmButton = {
            Button(onClick = { onSave(labelDraft.trim(), trustedDraft) }, enabled = labelDraft.trim() != dev.customLabel || trustedDraft != dev.isTrusted) { Text("Lưu") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Hủy") } }
    )
}

internal enum class AiKeyClearGateDecision {
    ALLOW_DIRECT,
    REQUIRE_BIOMETRIC,
    BLOCKED_NO_AUTH
}

internal fun evaluateAiKeyClearGate(
    bioLockEnabled: Boolean,
    canAuthenticateNow: Boolean
): AiKeyClearGateDecision = when {
    !bioLockEnabled -> AiKeyClearGateDecision.ALLOW_DIRECT
    canAuthenticateNow -> AiKeyClearGateDecision.REQUIRE_BIOMETRIC
    else -> AiKeyClearGateDecision.BLOCKED_NO_AUTH
}

@Composable
fun ConsumerAiKeySheet(
    vm: MainViewModel,
    onRequestBiometricGate: (reason: String, onAuthenticated: () -> Unit) -> Unit,
    onDismiss: () -> Unit
) {
    val ctx = LocalContext.current
    val p = LocalHyperPalette.current
    val bioLock by vm.repo.biometricLockEnabled.collectAsStateWithLifecycle()
    val aiConfig by vm.repo.aiConfig.collectAsStateWithLifecycle()
    val aiHubConfig by vm.aiHubConfig.collectAsStateWithLifecycle()
    val aiBusy by vm.aiBusy.collectAsStateWithLifecycle()
    val aiStatusNote by vm.aiStatusNote.collectAsStateWithLifecycle()
    val aiAutoObserver by vm.repo.aiAutoObserver.collectAsStateWithLifecycle()
    val advSettings by vm.repo.aiAdvancedSettings.collectAsStateWithLifecycle()
    val activeProfileId by vm.repo.activeProfileId.collectAsStateWithLifecycle()

    val aiReady = aiHubConfig.isConfigured || aiConfig.isConfigured
    val activeHubSlot = remember(aiHubConfig) { aiHubConfig.effectiveActiveSlot() }
    val uniqueModels = remember(aiConfig.availableModels) { aiConfig.availableModels.distinct() }

    var providerDraft by remember {
        mutableStateOf(AiProviderDraft(aiConfig.baseUrl.ifBlank { AiProviderConfig.DEFAULT_AI_BASE_URL }, aiConfig.apiKey, aiConfig.selectedModel))
    }
    var providerDirty by remember { mutableStateOf(false) }
    var lastObservedProfileId by remember { mutableStateOf(activeProfileId) }
    var showModelPicker by remember { mutableStateOf(false) }
    var confirmClearAiKey by remember { mutableStateOf(false) }

    LaunchedEffect(aiConfig, activeProfileId) {
        val (nextDraft, nextDirty) = AiDraftGuard.reconcileProviderDraft(providerDraft, providerDirty, aiConfig, activeProfileId, lastObservedProfileId)
        providerDraft = nextDraft; providerDirty = nextDirty; lastObservedProfileId = activeProfileId
    }

    ConsumerSheetFrame(onDismiss = onDismiss, scrollable = true) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Text("Cài đặt Khóa AI", color = p.textPrimary, fontWeight = FontWeight.ExtraBold, fontSize = 18.sp)
            HyperBadge(if (aiReady) "Đã sẵn sàng" else "Tự trị Offline", if (aiReady) p.emeraldInk else p.amberInk)
        }
        Text("Không cần nhập khóa AI vẫn bảo vệ 24/7. Nhập Khóa AI khi bạn muốn Trợ lý giải thích sâu bằng AI Đám mây.", color = p.textSecondary, fontSize = 12.sp, lineHeight = 17.sp)
        OutlinedTextField(
            value = providerDraft.apiKey,
            onValueChange = { providerDraft = providerDraft.copy(apiKey = it); providerDirty = true },
            label = { Text("Khóa AI (API Key)") },
            visualTransformation = PasswordVisualTransformation(),
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp)
        )
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            HyperPrimaryButton(
                text = "Lưu khóa",
                icon = Icons.Rounded.Save,
                compact = true,
                enabled = !aiBusy && providerDraft.apiKey.isNotBlank(),
                modifier = Modifier.weight(1f),
                onClick = {
                    if (vm.saveAiProviderSettings(providerDraft.baseUrl.ifBlank { AiProviderConfig.DEFAULT_AI_BASE_URL }, providerDraft.apiKey, aiConfig.selectedModel)) {
                        val (cleanDraft, cleanDirty) = AiDraftGuard.markSavedProviderDraft(providerDraft)
                        providerDraft = cleanDraft; providerDirty = cleanDirty
                    }
                }
            )
            HyperTonalButton(
                text = if (aiBusy) "Đang dò..." else "Tự dò AI",
                icon = Icons.Rounded.AutoAwesome,
                compact = true,
                enabled = !aiBusy && providerDraft.apiKey.isNotBlank(),
                modifier = Modifier.weight(1f),
                onClick = { vm.scanAiModelsFromApi(providerDraft.baseUrl.ifBlank { AiProviderConfig.DEFAULT_AI_BASE_URL }, providerDraft.apiKey) }
            )
        }
        if (uniqueModels.isNotEmpty() || aiReady) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (uniqueModels.isNotEmpty()) {
                    HyperOutlineButton("Chọn phiên bản AI", compact = true, modifier = Modifier.weight(1f), onClick = { showModelPicker = true })
                }
                if (aiReady) {
                    HyperOutlineButton("Xóa khóa AI", icon = Icons.Rounded.DeleteOutline, accentColor = HyperColors.HyperCrimson, compact = true, enabled = !aiBusy, modifier = Modifier.weight(1f), onClick = { confirmClearAiKey = true })
                }
            }
        }
        val displayModel = activeHubSlot?.model?.takeIf { it.isNotBlank() } ?: aiConfig.selectedModel
        if (displayModel.isNotBlank() || aiReady) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Trí tuệ AI: ${displayModel.ifBlank { "Mặc định" }}", color = p.blueInk, fontWeight = FontWeight.SemiBold, fontSize = 12.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    if (aiConfig.lastTestStatus.isNotBlank()) Text(aiConfig.lastTestStatus, color = p.textSecondary, fontSize = 11.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
                Spacer(Modifier.width(8.dp))
                HyperTonalButton("Kiểm tra", icon = Icons.Rounded.NetworkCheck, compact = true, enabled = !aiBusy, onClick = { vm.runAiModelDiagnosticsAndFallback() })
            }
        }
        if (aiStatusNote.isNotBlank()) Text(ConsumerUiCompactLabels.sanitizeConsumerCopy(aiStatusNote), color = p.textSecondary, fontSize = 11.5.sp)
        HorizontalDivider(color = p.border)
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Text("Tự chuyển AI dự phòng khi quá tải", color = p.textPrimary, fontSize = 13.sp, modifier = Modifier.weight(1f))
            Switch(checked = advSettings.autoFallbackEnabled, onCheckedChange = { vm.updateAiAdvancedSettings(advSettings.copy(autoFallbackEnabled = it)) })
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Text("Cho phép AI tự xử lý lỗi an toàn", color = p.textPrimary, fontSize = 13.sp, modifier = Modifier.weight(1f))
            Switch(checked = aiAutoObserver.aiAutoFixSafeEnabled, onCheckedChange = { vm.toggleAiAutoFixSafe(it) })
        }
    }

    if (showModelPicker) {
        AlertDialog(
            onDismissRequest = { showModelPicker = false },
            title = { Text("Chọn phiên bản Trí tuệ AI") },
            text = {
                LazyColumn(modifier = Modifier.heightIn(max = 320.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    items(uniqueModels, key = { it }) { m ->
                        val selected = m == aiConfig.selectedModel
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = if (selected) p.blueContainer else p.surfaceSubtle,
                            modifier = Modifier.fillMaxWidth().defaultMinSize(minHeight = 48.dp).clip(RoundedCornerShape(12.dp)).clickable { vm.selectAiModelQuick(m); showModelPicker = false }
                        ) {
                            Box(
                                modifier = Modifier.fillMaxWidth().defaultMinSize(minHeight = 48.dp).padding(horizontal = 12.dp, vertical = 10.dp),
                                contentAlignment = Alignment.CenterStart
                            ) {
                                Text(m, color = if (selected) p.blueInk else p.textPrimary, fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal, fontSize = 13.sp)
                            }
                        }
                    }
                }
            },
            confirmButton = { TextButton(onClick = { showModelPicker = false }) { Text("Đóng") } }
        )
    }

    if (confirmClearAiKey) {
        AlertDialog(
            onDismissRequest = { confirmClearAiKey = false },
            title = { Text("Xóa khóa Trợ lý AI?") },
            text = { Text("Khóa AI đang lưu trong bộ nhớ mã hóa sẽ bị xóa. Bạn có thể nhập lại bất cứ lúc nào.") },
            confirmButton = {
                HyperPrimaryButton(
                    text = "Xóa khóa AI",
                    accentColor = HyperColors.HyperCrimson,
                    compact = true,
                    onClick = {
                        confirmClearAiKey = false
                        val executeClear = {
                            val nextUrl = providerDraft.baseUrl.ifBlank { AiProviderConfig.DEFAULT_AI_BASE_URL }
                            if (vm.clearConsumerAiKeys(nextUrl)) {
                                providerDraft = AiProviderDraft(nextUrl, "", ""); providerDirty = false
                                vm.postToast("Đã xóa khóa AI khỏi bộ nhớ mã hóa")
                            } else {
                                vm.postToast("Không thể xóa khóa AI: ${vm.repo.vault.lastVaultError ?: "lỗi Keystore"}")
                            }
                        }
                        when (evaluateAiKeyClearGate(bioLock, canAuthenticateBiometricOrCredential(ctx))) {
                            AiKeyClearGateDecision.ALLOW_DIRECT -> executeClear()
                            AiKeyClearGateDecision.REQUIRE_BIOMETRIC ->
                                onRequestBiometricGate("Xác thực để xóa khóa AI khỏi Vault", executeClear)
                            AiKeyClearGateDecision.BLOCKED_NO_AUTH ->
                                vm.postToast("Khóa sinh trắc học đang bật nhưng thiết bị chưa sẵn sàng xác thực — hãy mở khóa/khôi phục Vault trong Cài đặt IT Pro → Bảo mật Vault")
                        }
                    }
                )
            },
            dismissButton = { TextButton(onClick = { confirmClearAiKey = false }) { Text("Hủy") } }
        )
    }
}

@Composable
fun ConsumerBlockedAndAlertsSheet(
    vm: MainViewModel,
    initialTab: Int = 0,
    onAskAiExplainAlert: (SecurityAlert) -> Unit,
    onDismiss: () -> Unit
) {
    val p = LocalHyperPalette.current
    val rules by vm.repo.rules.collectAsStateWithLifecycle()
    val alerts by vm.repo.alerts.collectAsStateWithLifecycle()
    var selectedTab by rememberSaveable(initialTab) { mutableIntStateOf(initialTab.coerceIn(0, 1)) }
    LaunchedEffect(initialTab) { selectedTab = initialTab.coerceIn(0, 1) }

    ConsumerSheetFrame(onDismiss = onDismiss) {
        Text("Mục đang chặn & Cảnh báo", color = p.textPrimary, fontWeight = FontWeight.ExtraBold, fontSize = 18.sp)
        HyperSinglePillTabs(tabs = listOf("Đang chặn (${rules.size})", "Cảnh báo (${alerts.size})"), selectedIndex = selectedTab, onSelect = { selectedTab = it })
        if (selectedTab == 0) {
            if (rules.isEmpty()) {
                Text("Chưa có mục nào đang bị chặn.", color = p.textSecondary, fontSize = 13.sp, modifier = Modifier.padding(vertical = 8.dp))
            } else {
                LazyColumn(modifier = Modifier.fillMaxWidth().heightIn(max = 400.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    items(rules, key = { it.id }) { rule ->
                        HyperCard(padding = 12.dp, cornerRadius = 18.dp) {
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                Column(Modifier.weight(1f)) {
                                    Text(rule.value, style = HyperType.codeMono, color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 13.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                    Text(ConsumerUiCompactLabels.sanitizeConsumerCopy(rule.description.ifBlank { rule.type.labelVi }), color = p.textSecondary, fontSize = 11.5.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
                                }
                                Spacer(Modifier.width(8.dp))
                                HyperTonalButton("Bỏ chặn", accentColor = HyperColors.HyperBlue, compact = true, onClick = { vm.repo.deleteFirewallRule(rule.id); vm.postToast("Đã bỏ chặn ${rule.value}") })
                            }
                        }
                    }
                }
            }
        } else {
            if (alerts.any { !it.acknowledged }) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                    TextButton(onClick = { vm.repo.acknowledgeAllAlerts() }, modifier = Modifier.defaultMinSize(minHeight = 48.dp)) {
                        Text("Đã xem hết", color = p.blueInk, fontWeight = FontWeight.Bold, fontSize = 12.5.sp)
                    }
                }
            }
            if (alerts.isEmpty()) {
                Text("Mạng đang yên tĩnh, chưa có cảnh báo nào.", color = p.textSecondary, fontSize = 13.sp, modifier = Modifier.padding(vertical = 8.dp))
            } else {
                LazyColumn(modifier = Modifier.fillMaxWidth().heightIn(max = 400.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    items(alerts.take(25), key = { it.id }) { alert ->
                        HyperCard(padding = 12.dp, cornerRadius = 18.dp) {
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                HyperBadge(alert.severity.labelVi, severityColor(alert.severity))
                                Text(formatTimestamp(alert.timestampMs), style = HyperType.codeMono, color = p.textMuted, fontSize = 10.5.sp)
                            }
                            Spacer(Modifier.height(4.dp))
                            Text(alert.title, color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 13.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
                            Text(ConsumerUiCompactLabels.sanitizeConsumerCopy(alert.detail), color = p.textSecondary, fontSize = 12.sp, maxLines = 3, overflow = TextOverflow.Ellipsis)
                            Spacer(Modifier.height(8.dp))
                            HyperTonalButton("Hỏi AI", icon = Icons.Rounded.AutoAwesome, accentColor = HyperColors.HyperIndigo, compact = true, modifier = Modifier.fillMaxWidth(), onClick = { onAskAiExplainAlert(alert) })
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun ConsumerAutoActionsHistorySheet(actions: List<AiAutoActionRecord>, onUndoAction: (String) -> Unit, onDismiss: () -> Unit) {
    val p = LocalHyperPalette.current
    ConsumerSheetFrame(onDismiss = onDismiss) {
        Text("Lịch sử AI đã tự xử lý (${actions.size})", color = p.textPrimary, fontWeight = FontWeight.ExtraBold, fontSize = 18.sp)
        LazyColumn(modifier = Modifier.fillMaxWidth().heightIn(max = 440.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            items(actions, key = { it.id }) { action ->
                ConsumerAutoActionRow(action = action, onUndo = { onUndoAction(action.id) })
            }
        }
    }
}
