package com.lanwan.sentinel.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Undo
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.lanwan.sentinel.BiometricGatePolicy
import com.lanwan.sentinel.BuildConfig
import com.lanwan.sentinel.canAuthenticateBiometricOrCredential
import com.lanwan.sentinel.engine.ai.AiCommandOsEngine
import com.lanwan.sentinel.model.AiAnalysisMode
import com.lanwan.sentinel.model.AiAppCommand
import com.lanwan.sentinel.model.AiAuthorityLevel
import com.lanwan.sentinel.model.AiCommandAuditEntry
import com.lanwan.sentinel.model.AiDialect
import com.lanwan.sentinel.model.AiHubConfig
import com.lanwan.sentinel.model.AiPersona
import com.lanwan.sentinel.model.AiProviderConfig
import com.lanwan.sentinel.model.AiProviderSlot
import com.lanwan.sentinel.model.AiReasoningDepth
import com.lanwan.sentinel.model.AiRouterAction
import com.lanwan.sentinel.model.CommandRiskLevel
import com.lanwan.sentinel.model.RouterCommandTarget
import com.lanwan.sentinel.model.VpnInspectionMode
import com.lanwan.sentinel.model.VpsSyncConfig
import java.util.Locale
import com.lanwan.sentinel.ui.MainViewModel
import com.lanwan.sentinel.ui.components.*
import com.lanwan.sentinel.ui.theme.HyperColors
import com.lanwan.sentinel.ui.theme.HyperType
import com.lanwan.sentinel.ui.theme.LocalHyperPalette
import java.io.File
import java.util.UUID
import kotlin.math.roundToInt

data class AiProviderDraft(
    val baseUrl: String = AiProviderConfig.DEFAULT_AI_BASE_URL,
    val apiKey: String = "",
    val selectedModel: String = ""
)

object AiDraftGuard {
    fun reconcileProviderDraft(
        currentDraft: AiProviderDraft,
        dirty: Boolean,
        incomingConfig: AiProviderConfig,
        incomingProfileId: String,
        lastProfileId: String
    ): Pair<AiProviderDraft, Boolean> {
        val profileChanged = incomingProfileId != lastProfileId
        if (!profileChanged && dirty) return currentDraft to true
        return AiProviderDraft(
            baseUrl = incomingConfig.baseUrl.ifBlank { AiProviderConfig.DEFAULT_AI_BASE_URL },
            apiKey = incomingConfig.apiKey,
            selectedModel = incomingConfig.selectedModel
        ) to false
    }

    fun markSavedProviderDraft(savedDraft: AiProviderDraft): Pair<AiProviderDraft, Boolean> =
        savedDraft to false

    fun reconcileHubDraft(
        currentDraft: AiHubConfig,
        dirty: Boolean,
        incomingConfig: AiHubConfig,
        incomingProfileId: String,
        lastProfileId: String
    ): Pair<AiHubConfig, Boolean> {
        val profileChanged = incomingProfileId != lastProfileId
        if (!profileChanged && dirty) return currentDraft to true
        return incomingConfig to false
    }

    fun markSavedHubDraft(savedHub: AiHubConfig): Pair<AiHubConfig, Boolean> =
        savedHub to false

    fun resolveSelectedSlotId(currentSelectedId: String, hub: AiHubConfig): String {
        if (currentSelectedId.isNotBlank() && hub.slots.any { it.id == currentSelectedId }) {
            return currentSelectedId
        }
        return hub.slots.firstOrNull { it.id == hub.activeSlotId }?.id
            ?: hub.slots.firstOrNull()?.id.orEmpty()
    }
}

@Composable
fun AiAdvisorScreen(
    vm: MainViewModel,
    onRequestBiometricGate: (reason: String, onAuthenticated: () -> Unit) -> Unit,
    onInstallApk: (File) -> Unit,
    selectedSection: Int? = null,
    onNavigateToSection: ((Int) -> Unit)? = null,
    onToggleVpnRequest: (VpnInspectionMode) -> Unit = { mode -> vm.setVpnModeAndNotify(mode); vm.startVpnService() },
    onOpenModemBrowser: (String) -> Unit = { url -> if (url.isNotBlank()) vm.openInAdminBrowser(url) }
) {
    var localSubTab by rememberSaveable { mutableIntStateOf(0) }
    val activeSection = selectedSection ?: localSubTab

    Column(modifier = Modifier.fillMaxSize()) {
        if (selectedSection == null) {
            Box(modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) {
                HyperSinglePillTabs(
                    tabs = listOf("AI Quan sát & SOC", "AI Hub • VPS • Kho"),
                    selectedIndex = localSubTab,
                    onSelect = { localSubTab = it }
                )
            }
        }

        when (activeSection) {
            0 -> AiAnalysisChatTab(
                vm = vm,
                onGoSettings = {
                    if (onNavigateToSection != null) onNavigateToSection(2)
                    else localSubTab = 1
                },
                onRequestBiometricGate = onRequestBiometricGate,
                onToggleVpnRequest = onToggleVpnRequest,
                onOpenModemBrowser = onOpenModemBrowser
            )
            else -> AiSettingsAndVaultTab(
                vm = vm,
                onRequestBiometricGate = onRequestBiometricGate,
                onInstallApk = onInstallApk
            )
        }
    }
}

@Composable
private fun AiAnalysisChatTab(
    vm: MainViewModel,
    onGoSettings: () -> Unit,
    onRequestBiometricGate: (reason: String, onAuthenticated: () -> Unit) -> Unit,
    onToggleVpnRequest: (VpnInspectionMode) -> Unit,
    onOpenModemBrowser: (String) -> Unit
) {
    val p = LocalHyperPalette.current
    val aiConfig by vm.repo.aiConfig.collectAsStateWithLifecycle()
    val aiHubConfig by vm.aiHubConfig.collectAsStateWithLifecycle()
    val aiReady = aiHubConfig.isConfigured || aiConfig.isConfigured
    val activeHubSlot = remember(aiHubConfig) { aiHubConfig.effectiveActiveSlot() }
    val displayEndpoint = activeHubSlot?.baseUrl?.takeIf { it.isNotBlank() } ?: aiConfig.baseUrl
    val displayModel = activeHubSlot?.model?.takeIf { it.isNotBlank() } ?: aiConfig.selectedModel
    val aiAutoObserver by vm.repo.aiAutoObserver.collectAsStateWithLifecycle()
    val aiVerdict by vm.repo.aiExecutiveVerdict.collectAsStateWithLifecycle()
    val sensorCoverage by vm.repo.sensorCoverage.collectAsStateWithLifecycle()
    val aiMessages by vm.repo.aiMessages.collectAsStateWithLifecycle()
    val routers by vm.repo.routers.collectAsStateWithLifecycle()
    val activeProfileId by vm.repo.activeProfileId.collectAsStateWithLifecycle()
    val localNet by vm.repo.localNetwork.collectAsStateWithLifecycle()
    val execLogs by vm.repo.routerExecLogs.collectAsStateWithLifecycle()
    val bioLock by vm.repo.biometricLockEnabled.collectAsStateWithLifecycle()
    val aiBusy by vm.aiBusy.collectAsStateWithLifecycle()
    val routerActionBusy by vm.routerActionBusy.collectAsStateWithLifecycle()
    val fullSweepBusy by vm.fullSweepBusy.collectAsStateWithLifecycle()
    val fullSweepStatus by vm.fullSweepStatus.collectAsStateWithLifecycle()
    val liveToolEvents by vm.liveAiToolEvents.collectAsStateWithLifecycle()
    val advSettings by vm.repo.aiAdvancedSettings.collectAsStateWithLifecycle()
    val statusNote by vm.aiStatusNote.collectAsStateWithLifecycle()
    val pendingHighRiskCommands by vm.repo.pendingHighRiskCommands.collectAsStateWithLifecycle()
    val aiCommandAuditLogs by vm.repo.aiCommandAuditLogs.collectAsStateWithLifecycle()
    val appCommandBusy by vm.appCommandBusy.collectAsStateWithLifecycle()
    val streamingAiText by vm.streamingAiText.collectAsStateWithLifecycle()
    val playbooks by vm.playbooks.collectAsStateWithLifecycle()
    val playbookRuns by vm.playbookRuns.collectAsStateWithLifecycle()
    val vpnRunning by vm.repo.vpnRunning.collectAsStateWithLifecycle()
    val vpnMode by vm.repo.vpnMode.collectAsStateWithLifecycle()

    val profileRouters = remember(routers, activeProfileId) {
        routers
            .filter { activeProfileId.isBlank() || it.networkProfileId.isBlank() || it.networkProfileId == activeProfileId }
            .sortedByDescending { it.networkProfileId == activeProfileId && activeProfileId.isNotBlank() }
    }
    var selectedMode by remember { mutableStateOf(AiAnalysisMode.DEEP_ROOT_CAUSE_FIX) }
    var customQuestion by remember(activeProfileId) { mutableStateOf("") }
    var selectedRouterId by rememberSaveable(activeProfileId) {
        mutableStateOf(vm.repo.findMatchingRouterForCurrentNetwork()?.id ?: profileRouters.firstOrNull()?.id)
    }
    val profileRouterIds = remember(profileRouters) { profileRouters.map { it.id } }
    LaunchedEffect(activeProfileId, profileRouterIds, localNet.gatewayIp) {
        val currentStillExists = selectedRouterId?.let { id -> profileRouters.any { it.id == id } } == true
        if (!currentStillExists) {
            selectedRouterId = vm.repo.findMatchingRouterForCurrentNetwork()?.id ?: profileRouters.firstOrNull()?.id
        }
    }
    var confirmClearChat by remember { mutableStateOf(false) }
    var showModelQuickPicker by remember { mutableStateOf(false) }
    var pendingHighRiskRouterAction by remember(activeProfileId) { mutableStateOf<AiRouterAction?>(null) }
    val reversedMessages = remember(aiMessages) { aiMessages.reversed() }
    val uniqueModels = remember(aiConfig.availableModels) { aiConfig.availableModels.distinct() }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 108.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // 1. AI Command OS Master Console Header + 10-Sensor Coverage Card
        item(key = "ai_master_console", contentType = "ai_master_console") {
            HyperCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            "AI Command OS • Master Console",
                            color = p.textPrimary,
                            fontWeight = FontWeight.Bold,
                            fontSize = 15.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = when {
                                aiReady -> "$displayEndpoint • ${displayModel.ifBlank { "Chưa chọn model" }}"
                                aiAutoObserver.enabled -> "Tự trị Offline (không cần API Key) • Cloud: $displayEndpoint"
                                else -> "Tự trị Offline sẵn sàng • Cloud: $displayEndpoint"
                            },
                            color = p.textSecondary,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Spacer(Modifier.width(8.dp))
                    HyperBadge(
                        text = when {
                            aiAutoObserver.enabled && !aiReady -> "Tự trị Offline"
                            aiAutoObserver.enabled -> "AUTO ON"
                            !aiReady -> "Offline sẵn sàng"
                            else -> "Sẵn sàng"
                        },
                        color = when {
                            aiAutoObserver.enabled -> HyperColors.HyperEmerald
                            !aiReady -> HyperColors.HyperBlue
                            else -> HyperColors.HyperIndigo
                        }
                    )
                }

                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    AssistChip(
                        onClick = {
                            if (aiConfig.availableModels.isNotEmpty()) showModelQuickPicker = true
                            else if (!aiReady) onGoSettings()
                            else vm.runAiModelDiagnosticsAndFallback()
                        },
                        leadingIcon = { Icon(Icons.Rounded.Psychology, null, Modifier.size(15.dp)) },
                        label = {
                            Text(
                                text = "Model: ${displayModel.ifBlank { "Chưa chọn" }}",
                                fontSize = 11.sp,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    )
                    HyperTonalButton(
                        text = "Auto-Probe Model",
                        icon = Icons.Rounded.NetworkCheck,
                        accentColor = HyperColors.HyperEmerald,
                        compact = true,
                        enabled = !aiBusy && !appCommandBusy && !fullSweepBusy,
                        onClick = { vm.runAiModelDiagnosticsAndFallback() }
                    )
                    HyperBadge(
                        text = advSettings.authorityLevel.labelVi,
                        color = HyperColors.HyperIndigo
                    )
                }

                Spacer(Modifier.height(10.dp))
                SensorCoverageRow(items = sensorCoverage)

                Spacer(Modifier.height(10.dp))
                HorizontalDivider(color = p.border)
                Spacer(Modifier.height(8.dp))

                // Autonomous Observer Toggle (works 100% keyless in Offline Autonomous Mode)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            "Tự động quan sát nền & bắn thông báo",
                            color = p.textPrimary,
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 13.5.sp
                        )
                        Text(
                            if (aiAutoObserver.enabled && !aiReady) {
                                "Tự phát hiện mối nguy & vá lỗi an toàn 24/7 ngay cả khi chưa nhập API Key."
                            } else {
                                "Chỉ gọi AI khi trạng thái an ninh thay đổi (tiết kiệm token); sự cố Khẩn cấp phá chốt sau 90 giây."
                            },
                            color = p.textSecondary,
                            fontSize = 11.sp,
                            lineHeight = 15.sp
                        )
                    }
                    Spacer(Modifier.width(8.dp))
                    Switch(
                        checked = aiAutoObserver.enabled,
                        onCheckedChange = { vm.toggleAiAutoObserver(it) }
                    )
                }

                if (aiAutoObserver.enabled && !aiReady) {
                    Spacer(Modifier.height(6.dp))
                    Surface(
                        shape = RoundedCornerShape(50),
                        color = p.emeraldContainer,
                        border = BorderStroke(1.dp, p.emeraldInk.copy(alpha = 0.35f)),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Icon(
                                Icons.Rounded.VerifiedUser,
                                contentDescription = null,
                                tint = p.emeraldInk,
                                modifier = Modifier.size(15.dp)
                            )
                            Text(
                                text = "Đang chạy chế độ Tự trị Offline (không cần API Key)",
                                color = p.emeraldInk,
                                fontWeight = FontWeight.SemiBold,
                                fontSize = 11.5.sp
                            )
                        }
                    }
                }

                Spacer(Modifier.height(8.dp))

                // Cooldown Selector + High-risk Push Toggle
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Chu kỳ quan sát:", color = p.textSecondary, fontSize = 12.sp, fontWeight = FontWeight.Medium)
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf(5, 10, 30).forEach { mins ->
                            FilterChip(
                                selected = aiAutoObserver.cooldownMinutes == mins,
                                onClick = { vm.setAiAutoCooldown(mins) },
                                label = { Text("${mins}p", fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold) },
                                shape = RoundedCornerShape(50)
                            )
                        }
                    }
                }

                Spacer(Modifier.height(10.dp))

                if (!aiReady) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        HyperPrimaryButton(
                            text = "Chạy Tự trị Offline",
                            icon = Icons.Rounded.AutoAwesome,
                            accentColor = HyperColors.HyperEmerald,
                            compact = true,
                            maxLines = 2,
                            modifier = Modifier.weight(1f),
                            onClick = { vm.runAutonomousCycleNow() }
                        )
                        HyperOutlineButton(
                            text = "Nhập API Key",
                            icon = Icons.Rounded.Key,
                            accentColor = HyperColors.HyperIndigo,
                            compact = true,
                            onClick = onGoSettings
                        )
                    }
                } else {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        HyperPrimaryButton(
                            text = if (fullSweepBusy) "Đang chạy AI Apex (ReAct Tool-Calling)..." else "AI Apex Toàn diện (Mesh • Smart TV • 10 Cảm biến)",
                            icon = Icons.Rounded.AutoAwesome,
                            accentColor = HyperColors.HyperIndigo,
                            enabled = !fullSweepBusy && !aiBusy,
                            modifier = Modifier.fillMaxWidth(),
                            onClick = {
                                vm.runAiAutopilotRequest("Điều tra phần chìm toàn bộ 10 tầng (Lỗ hổng thực chiến 12 giao thức, UPnP NAT/Modem ONT/Kernel, Wi-Fi Mesh/Roaming, Smart TV/Box/Camera/IoT, Bufferbloat, MTU, IPv6, Double NAT/CGNAT, DNS Hijack, Gateway/Router/LAN), chủ động gọi công cụ xác minh trực tiếp nếu cần, tự xử lý lỗi an toàn và kiểm chứng lại kết quả thực tế")
                            }
                        )
                        HyperTonalButton(
                            text = if (fullSweepBusy) "Đang quét 360°..." else "Quét 360° & AI SOC Verdict nhanh",
                            icon = Icons.Rounded.Radar,
                            accentColor = HyperColors.HyperBlue,
                            compact = true,
                            enabled = !fullSweepBusy && !aiBusy,
                            modifier = Modifier.fillMaxWidth(),
                            onClick = { vm.runFull360SweepAndAiObserve(triggerAi = true) }
                        )
                    }

                    // 1-Tap Flexible AI Apex Playbooks
                    Spacer(Modifier.height(10.dp))
                    Text(
                        "Kịch bản AI Apex 1 chạm (${advSettings.persona.labelVi} • Tool-Calling: ${if (advSettings.enableLiveToolCalling) "BẬT" else "TẮT"}):",
                        color = p.textSecondary,
                        fontSize = 11.5.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState())
                            .padding(top = 4.dp),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        listOf(
                            Triple("Tối ưu & Probe Model AI", Icons.Rounded.Psychology, "Gọi AI_MODEL_INSPECT, AI_MODEL_SCAN và AI_MODEL_AUTO_FALLBACK để kiểm tra sức khỏe API AI, dò độ trễ các model khả dụng, chọn model nhanh ổn định nhất và báo cáo kết quả."),
                            Triple("Kiểm soát App & VPN", Icons.Rounded.Tune, "Gọi APP_GET_STATE kiểm tra toàn bộ trạng thái ứng dụng (VPN DPI, Watchdog 24/7, Collector, AI Observer, SLA Monitor, Profile & VPS), bật các lớp bảo vệ cần thiết và tối ưu thông số an toàn."),
                            Triple("Mở & Dò Web Modem", Icons.Rounded.Language, "Gọi MODEM_WEB_INSPECT và APP_OPEN_MODEM_BROWSER để kiểm tra giao diện quản trị Web Modem/Router hiện tại, rà soát cấu hình Wi-Fi/DNS/bảo mật và đề xuất chỉnh sửa an toàn."),
                            Triple("Kiểm Toán Phòng Thủ 10 Tầng", Icons.Rounded.Shield, "Gọi DEFENSIVE_POSTURE_AUDIT, UPNP_NAT_DUMP, SNMP_ARP_HARVEST, UPSTREAM_MODEM_PROBE và KERNEL_SYS_PROBE kiểm toán tư thế phòng thủ toàn hệ thống trên thiết bị thuộc sở hữu (cổng dịch vụ mở, cấu hình bảo mật, UPnP NAT, Modem GPON/ONT, Kernel/Root) và đưa phương án khóa cứng an toàn."),
                            Triple("Kiểm toán Mesh", Icons.Rounded.WifiTethering, "Gọi INSPECT_MESH và AUDIT_GATEWAY kiểm toán toàn bộ hệ thống Wi-Fi Mesh, bắt Sticky Client, trùng kênh Backhaul, 802.11r/k/v và lập kế hoạch kênh tối ưu."),
                            Triple("Săn Smart TV & IoT", Icons.Rounded.Tv, "Kiểm tra không bỏ sót mọi Smart TV, TV Box, Camera, Loa thông minh trong LAN; gọi HOST_SERVICE_DIAGNOSTIC và INSPECT_DEVICE_HTTP kiểm tra cấu hình dịch vụ, cổng ADB 5555, RTSP/ONVIF và đề xuất khóa cứng an toàn."),
                            Triple("Chống Lag QoS", Icons.Rounded.Speed, "Chẩn đoán sâu Bufferbloat, Path-MTU, DNS và đề xuất cấu hình QoS/SQM/Simple Queue + DNS tối ưu nhất cho game & họp video."),
                            Triple("Đặt tên sạch LAN", Icons.Rounded.DriveFileRenameOutline, "Dựa trên bằng chứng OUI, mDNS, SmartTV-API, UPnP và HTTP Banner, gọi RENAME_DEVICE đặt tên tiếng Việt gọn gàng, chuẩn xác cho mọi thiết bị chưa có tên đẹp."),
                            Triple("Khóa Zero-Trust", Icons.Rounded.Shield, "Rà soát toàn bộ máy lạ, dịch vụ Telnet/FTP/SNMP public/SMB/RDP và sinh lệnh chặn [ROUTER_CMD:...] + [RULE:...] chặt chẽ nhất.")
                        ).forEach { (label, icon, prompt) ->
                            AssistChip(
                                enabled = !fullSweepBusy && !aiBusy,
                                onClick = { vm.runAiAutopilotRequest(prompt) },
                                leadingIcon = { Icon(icon, null, modifier = Modifier.size(15.dp)) },
                                label = { Text(label, fontSize = 11.5.sp, fontWeight = FontWeight.Medium) }
                            )
                        }
                    }
                }

                if (fullSweepBusy) {
                    Spacer(Modifier.height(8.dp))
                    Text(fullSweepStatus, color = HyperColors.HyperIndigo, fontSize = 11.5.sp, fontWeight = FontWeight.Medium)
                    Spacer(Modifier.height(4.dp))
                    LinearProgressIndicator(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(5.dp)
                            .clip(RoundedCornerShape(50))
                    )
                }

                // Live AI ReAct Tool-Calling Timeline
                if (liveToolEvents.isNotEmpty()) {
                    Spacer(Modifier.height(10.dp))
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(14.dp))
                            .background(p.surfaceSubtle)
                            .border(1.dp, HyperColors.HyperIndigo.copy(alpha = 0.25f), RoundedCornerShape(14.dp))
                            .padding(10.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Text(
                            "AI Live Tool-Calling (${liveToolEvents.size} công cụ đã gọi • ${AiCommandOsEngine.AI_COMMAND_TOOLS.size} tools)",
                            color = HyperColors.HyperIndigo,
                            fontWeight = FontWeight.Bold,
                            fontSize = 11.5.sp
                        )
                        liveToolEvents.takeLast(8).forEach { ev ->
                            val badgeCol = if (ev.success) HyperColors.HyperEmerald else HyperColors.HyperAmber
                            Text(
                                text = "#${ev.step} [${ev.toolName}${if (ev.target.isNotBlank()) " ${ev.target}" else ""}] (${ev.durationMs}ms): ${ev.summary}",
                                color = if (ev.success) p.textPrimary else badgeCol,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 10.5.sp,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }

                // Latest Executive Verdict Summary
                val verdict = aiVerdict
                if (verdict != null && verdict.headline.isNotBlank()) {
                    val vc = severityColor(verdict.severity)
                    Spacer(Modifier.height(10.dp))
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(14.dp))
                            .background(vc.copy(alpha = if (p.isDark) 0.16f else 0.08f))
                            .border(1.dp, vc.copy(alpha = 0.28f), RoundedCornerShape(14.dp))
                            .padding(11.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            HyperBadge("Kết luận gần nhất: ${verdict.severity.labelVi}", vc)
                            Text(formatTimestamp(verdict.generatedAtMs), color = p.textMuted, fontFamily = FontFamily.Monospace, fontSize = 10.sp)
                        }
                        Spacer(Modifier.height(5.dp))
                        Text(verdict.headline, color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                        Text("→ ${verdict.immediateAction}", color = HyperColors.HyperBlue, fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(top = 2.dp))
                    }
                }
            }
        }

        // 1A. Unified AI Autonomy Status, Live Repair Proposals Queue & 1-Tap Undo Actions
        item(key = "it_pro_autonomy_triage") {
            ItProAutonomyStatusCard(
                vm = vm,
                onToggleVpnRequest = onToggleVpnRequest,
                onOpenModemBrowser = onOpenModemBrowser,
                onRequestBiometricGate = onRequestBiometricGate,
                maxAutoActions = 5,
                showObserverSwitch = false
            )
        }

        // 1B. High-Risk Confirmation Gate Section (Destructive / Credential operations)
        if (pendingHighRiskCommands.isNotEmpty()) {
            item(key = "high_risk_gate", contentType = "high_risk_gate") {
                HighRiskGateSectionCard(
                    commands = pendingHighRiskCommands,
                    busy = appCommandBusy,
                    isCommandValid = { vm.isValidCurrentExecutionIdentity(it) },
                    onApprove = { cmd ->
                        val run = { vm.approveHighRiskCommand(cmd) }
                        if (bioLock) {
                            onRequestBiometricGate("Xác thực duyệt thao tác HIGH_IMPACT: ${cmd.target.labelVi}", run)
                        } else {
                            run()
                        }
                    },
                    onReject = { cmd -> vm.rejectHighRiskCommand(cmd) }
                )
            }
        }

        // 2. Deep Analysis Mode selector + Custom IT Question + Standardized Buttons
        item(key = "deep_analysis_controls", contentType = "deep_analysis_controls") {
            HyperCard {
                Text("Chẩn đoán chuyên sâu theo yêu cầu IT", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
                Spacer(Modifier.height(6.dp))
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    AiAnalysisMode.entries.forEach { mode ->
                        FilterChip(
                            selected = selectedMode == mode,
                            onClick = { selectedMode = mode },
                            label = { Text(mode.labelVi, fontSize = 11.5.sp) },
                            shape = RoundedCornerShape(50)
                        )
                    }
                }
                Text(selectedMode.subtitleVi, color = p.textSecondary, fontSize = 11.5.sp, modifier = Modifier.padding(top = 4.dp))

                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = customQuestion,
                    onValueChange = { customQuestion = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("Câu hỏi riêng cho AI SOC (tùy chọn)") },
                    placeholder = { Text("VD: Kiểm tra cổng mở Camera & sinh rule MikroTik tách VLAN") },
                    maxLines = 3,
                    shape = RoundedCornerShape(16.dp)
                )
                Spacer(Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    HyperPrimaryButton(
                        text = if (aiBusy) "AI đang phân tích..." else "Phân tích Snapshot ngay",
                        icon = Icons.Rounded.AutoAwesome,
                        enabled = !aiBusy && !fullSweepBusy && aiReady,
                        modifier = Modifier.weight(1f),
                        onClick = {
                            vm.runAiNetworkAnalysis(selectedMode, customQuestion)
                            customQuestion = ""
                        }
                    )
                    if (aiMessages.isNotEmpty()) {
                        HyperOutlineButton(
                            text = "Xóa",
                            icon = Icons.Rounded.DeleteSweep,
                            accentColor = HyperColors.HyperCrimson,
                            onClick = { confirmClearChat = true }
                        )
                    }
                }
                if (aiBusy && !fullSweepBusy) {
                    Spacer(Modifier.height(8.dp))
                    LinearProgressIndicator(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(5.dp)
                            .clip(RoundedCornerShape(50))
                    )
                }
                if (statusNote.isNotBlank()) {
                    Spacer(Modifier.height(6.dp))
                    Text(statusNote, color = p.textMuted, fontSize = 11.5.sp)
                }
            }
        }

        // Live SSE Streaming Bubble
        if (streamingAiText.isNotBlank() && (aiBusy || fullSweepBusy)) {
            item(key = "streaming_ai_preview", contentType = "streaming_ai_preview") {
                Surface(
                    shape = RoundedCornerShape(20.dp),
                    color = p.blueContainer.copy(alpha = 0.72f),
                    border = BorderStroke(1.dp, p.blueInk.copy(alpha = 0.45f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            HyperBadge("SSE STREAMING", HyperColors.HyperBlue)
                            HyperAnimatedScanIcon(scanning = true, icon = Icons.Rounded.AutoAwesome, size = 16.dp)
                        }
                        Text(
                            text = streamingAiText,
                            style = HyperType.codeMono,
                            color = p.textPrimary,
                            fontSize = 11.5.sp,
                            lineHeight = 17.sp
                        )
                    }
                }
            }
        }

        // 3. AI Responses & History
        if (aiMessages.isEmpty()) {
            item(key = "ai_messages_empty", contentType = "ai_messages_empty") {
                HyperCard(padding = 16.dp) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Icon(Icons.Rounded.PrivacyTip, null, tint = HyperColors.HyperBlue, modifier = Modifier.size(24.dp))
                        Column {
                            Text("Bảo mật Zero-Secret • Chưa có báo cáo AI", color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 13.5.sp)
                            Text(
                                "Toàn bộ mật khẩu Router/SSH/Camera và API Key được lọc sạch trước khi gửi. Bấm 'AI Apex Toàn diện' hoặc 'Quét 360° & AI SOC Verdict nhanh' ở trên để bắt đầu.",
                                color = p.textSecondary,
                                fontSize = 12.sp,
                                modifier = Modifier.padding(top = 3.dp)
                            )
                        }
                    }
                }
            }
        } else {
            items(reversedMessages, key = { it.id }, contentType = { "ai_message" }) { msg ->
                val isUser = msg.role == "user"
                HyperCard(
                    padding = 14.dp,
                    cornerRadius = 20.dp
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.weight(1f)
                        ) {
                            HyperBadge(
                                text = if (isUser) "IT Admin" else "AI SOC",
                                color = if (isUser) HyperColors.HyperIndigo else HyperColors.HyperBlue
                            )
                            if (msg.modeLabel.isNotBlank()) {
                                Text(msg.modeLabel, color = p.textMuted, fontSize = 10.5.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            }
                        }
                        Spacer(Modifier.width(6.dp))
                        Text(formatTimestamp(msg.timestampMs), color = p.textMuted, fontFamily = FontFamily.Monospace, fontSize = 10.5.sp)
                    }
                    if (msg.modelUsed.isNotBlank()) {
                        Text(
                            "Model: ${msg.modelUsed}",
                            color = HyperColors.HyperCyan,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.5.sp,
                            modifier = Modifier.padding(top = 3.dp)
                        )
                    }
                    Spacer(Modifier.height(6.dp))
                    if (isUser) {
                        Text(
                            text = msg.content,
                            color = p.textPrimary,
                            fontSize = 13.sp,
                            lineHeight = 19.sp
                        )
                    } else {
                        HyperRichMarkdownView(markdown = msg.content)
                    }
                    val executableAppCommands = remember(msg.suggestedAppCommands) {
                        msg.suggestedAppCommands.filter { it.riskLevel != CommandRiskLevel.BLOCKED }
                    }
                    if (executableAppCommands.isNotEmpty()) {
                        Spacer(Modifier.height(10.dp))
                        Text(
                            "Lệnh Điều khiển App & Model AI đề xuất (${executableAppCommands.size}):",
                            color = HyperColors.HyperBlue,
                            fontWeight = FontWeight.Bold,
                            fontSize = 12.sp
                        )
                        Spacer(Modifier.height(6.dp))
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            executableAppCommands.forEach { cmd ->
                                AiAppCommandCard(
                                    command = cmd,
                                    busy = appCommandBusy,
                                    isIdentityValid = vm.isValidCurrentExecutionIdentity(cmd),
                                    onExecute = {
                                        // Never trigger biometric when merely enqueuing into HighRiskGateSectionCard
                                        vm.executeAiAppCommand(cmd)
                                    }
                                )
                            }
                        }
                    }

                    if (msg.suggestedRouterActions.isNotEmpty()) {
                        Spacer(Modifier.height(10.dp))
                        Text(
                            "AI Cấu hình Router & Vá lỗi Tự động (${msg.suggestedRouterActions.size} lệnh • Duyệt 1 chạm):",
                            color = HyperColors.HyperIndigo,
                            fontWeight = FontWeight.Bold,
                            fontSize = 12.sp
                        )
                        if (profileRouters.isNotEmpty()) {
                            Spacer(Modifier.height(4.dp))
                            Row(
                                modifier = Modifier.horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text("Router đích:", color = p.textMuted, fontSize = 11.sp)
                                profileRouters.forEach { r ->
                                    FilterChip(
                                        selected = selectedRouterId == r.id,
                                        onClick = { selectedRouterId = r.id },
                                        label = { Text("${r.name} (${r.connectorType.labelVi.substringBefore(" ")})", fontSize = 10.5.sp) }
                                    )
                                }
                            }
                        } else {
                            Text(
                                "Chưa lưu Router cho Profile mạng hiện tại (Thiết bị -> Router & Site). Vẫn chạy được lệnh DPI cục bộ.",
                                color = HyperColors.HyperAmber,
                                fontSize = 11.sp,
                                modifier = Modifier.padding(top = 3.dp)
                            )
                        }
                        Spacer(Modifier.height(6.dp))
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            msg.suggestedRouterActions.forEach { act ->
                                AiRouterActionCard(
                                    action = act,
                                    busy = routerActionBusy,
                                    hasRouter = profileRouters.isNotEmpty() || act.target == RouterCommandTarget.LOCAL_DPI_RULE,
                                    isIdentityValid = vm.isValidCurrentExecutionIdentity(act),
                                    onExecute = {
                                        if (act.riskLevel == CommandRiskLevel.HIGH_IMPACT) {
                                            pendingHighRiskRouterAction = act
                                        } else {
                                            val run = { vm.executeAiRouterAction(act, selectedRouterId) }
                                            if (bioLock && act.target != RouterCommandTarget.LOCAL_DPI_RULE) {
                                                onRequestBiometricGate("Xác thực thực thi lệnh lên Router: ${act.description}", run)
                                            } else {
                                                run()
                                            }
                                        }
                                    }
                                )
                            }
                        }
                    }

                    if (msg.suggestedRules.isNotEmpty()) {
                        Spacer(Modifier.height(10.dp))
                        Text(
                            "Luật tường lửa DPI cục bộ AI đề xuất (1 chạm duyệt áp dụng):",
                            color = HyperColors.HyperCrimson,
                            fontWeight = FontWeight.Bold,
                            fontSize = 11.5.sp
                        )
                        Spacer(Modifier.height(6.dp))
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            msg.suggestedRules.forEach { rule ->
                                HyperTonalButton(
                                    text = "Chặn ${rule.value} • ${rule.reason}",
                                    icon = Icons.Rounded.GppGood,
                                    accentColor = HyperColors.HyperCrimson,
                                    compact = true,
                                    maxLines = 2,
                                    modifier = Modifier.fillMaxWidth(),
                                    onClick = {
                                        val added = vm.repo.addFirewallRule(rule.type, rule.value, "[AI SOC] ${rule.reason}")
                                        val fb = ConsumerTextFormatter.evaluateFirewallRuleFeedback(
                                            ruleType = rule.type,
                                            ruleValue = rule.value,
                                            added = added,
                                            vpnRunning = vpnRunning,
                                            vpnMode = vpnMode
                                        )
                                        vm.postToast(fb.message)
                                    }
                                )
                            }
                        }
                    }
                }
            }
        }

        // 4. Recent Router Execution Audit Log (when AI actions were applied)
        if (execLogs.isNotEmpty()) {
            item(key = "router_exec_logs", contentType = "router_exec_logs") {
                HyperCard(padding = 14.dp) {
                    Text("Nhật ký AI Cấu hình Router gần nhất (${execLogs.size})", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                    Spacer(Modifier.height(8.dp))
                    execLogs.take(5).forEach { log ->
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 4.dp)
                                .clip(RoundedCornerShape(12.dp))
                                .background(p.surfaceSubtle)
                                .padding(10.dp)
                        ) {
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                HyperBadge(
                                    text = if (log.success) "THÀNH CÔNG • ${log.routerName}" else "THẤT BẠI • ${log.routerName}",
                                    color = if (log.success) HyperColors.HyperEmerald else HyperColors.HyperCrimson
                                )
                                Text(formatTimestamp(log.timestampMs), color = p.textMuted, fontFamily = FontFamily.Monospace, fontSize = 10.sp)
                            }
                            Spacer(Modifier.height(4.dp))
                            Text(log.commandSummary, color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 12.sp)
                            Text(log.output, color = p.textSecondary, fontFamily = FontFamily.Monospace, fontSize = 10.5.sp, maxLines = 3, overflow = TextOverflow.Ellipsis)
                            if (log.rollbackHint.isNotBlank()) {
                                Text("Rollback: ${log.rollbackHint}", color = HyperColors.HyperBlue, fontFamily = FontFamily.Monospace, fontSize = 10.sp, maxLines = 2, overflow = TextOverflow.Ellipsis, modifier = Modifier.padding(top = 2.dp))
                            }
                        }
                    }
                }
            }
        }

        // 5. Automation Playbooks + 1-Tap Undo
        if (playbooks.isNotEmpty() || playbookRuns.isNotEmpty()) {
            item(key = "automation_playbooks", contentType = "automation_playbooks") {
                HyperCard(padding = 14.dp) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text("Playbook Tự động hóa SOC (${playbooks.size})", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                            Text("Phản ứng tự động theo điều kiện kèm hoàn tác 1 chạm", color = p.textSecondary, fontSize = 11.5.sp)
                        }
                        HyperBadge("${playbooks.count { it.enabled }}/${playbooks.size} BẬT", p.blueInk)
                    }
                    if (playbooks.isNotEmpty()) {
                        Spacer(Modifier.height(8.dp))
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            playbooks.forEach { pb ->
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(RoundedCornerShape(12.dp))
                                        .background(p.surfaceSubtle)
                                        .padding(horizontal = 10.dp, vertical = 8.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Column(Modifier.weight(1f)) {
                                        Text(pb.name, color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 12.5.sp)
                                        Text(pb.description, color = p.textSecondary, fontSize = 11.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
                                    }
                                    Spacer(Modifier.width(8.dp))
                                    Switch(
                                        checked = pb.enabled,
                                        onCheckedChange = { vm.togglePlaybook(pb.id, it) }
                                    )
                                }
                            }
                        }
                    }
                    if (playbookRuns.isNotEmpty()) {
                        Spacer(Modifier.height(10.dp))
                        Text("Lịch sử thực thi Playbook gần nhất:", color = p.textSecondary, fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold)
                        Spacer(Modifier.height(6.dp))
                        playbookRuns.take(5).forEach { run ->
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = p.surfaceSubtle,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 3.dp)
                            ) {
                                Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                        Text(run.triggerSummary, color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 12.sp, modifier = Modifier.weight(1f))
                                        Text(formatTimestamp(run.timestampMs), style = HyperType.codeMono, fontSize = 10.sp, color = p.textMuted)
                                    }
                                    Text(run.actionTaken, color = p.textSecondary, fontSize = 11.sp)
                                    if (run.undone) {
                                        HyperBadge("ĐÃ HOÀN TÁC", p.textMuted)
                                    } else {
                                        HyperTonalButton(
                                            text = "Hoàn tác Playbook",
                                            icon = Icons.AutoMirrored.Rounded.Undo,
                                            accentColor = HyperColors.HyperAmber,
                                            compact = true,
                                            onClick = { vm.undoPlaybookRun(run.id) }
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 6. AI Command Audit Log & 1-Tap Undo
        if (aiCommandAuditLogs.isNotEmpty()) {
            item(key = "ai_command_audit_logs", contentType = "ai_command_audit_logs") {
                AiCommandAuditLogCard(
                    entries = aiCommandAuditLogs.take(10),
                    totalCount = aiCommandAuditLogs.size,
                    onUndo = { entryId -> vm.undoAiCommandAuditEntry(entryId) }
                )
            }
        }
    }

    if (showModelQuickPicker) {
        AlertDialog(
            onDismissRequest = { showModelQuickPicker = false },
            title = { Text("Chọn nhanh Model AI") },
            text = {
                LazyColumn(modifier = Modifier.heightIn(max = 320.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    items(uniqueModels, key = { it }, contentType = { "ai_model_option" }) { m ->
                        val selected = m == aiConfig.selectedModel
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = if (selected) HyperColors.HyperBlue.copy(alpha = 0.14f) else p.surfaceSubtle,
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .clickable {
                                    vm.selectAiModelQuick(m)
                                    showModelQuickPicker = false
                                }
                        ) {
                            Text(
                                text = m,
                                color = if (selected) HyperColors.HyperBlue else p.textPrimary,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal,
                                fontSize = 12.sp,
                                modifier = Modifier.padding(12.dp)
                            )
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showModelQuickPicker = false }) { Text("Đóng") }
            }
        )
    }

    pendingHighRiskRouterAction?.let { act ->
        val selectedRouter = remember(profileRouters, selectedRouterId) {
            profileRouters.firstOrNull { it.id == selectedRouterId } ?: vm.repo.findMatchingRouterForCurrentNetwork()
        }
        val targetLabel = selectedRouter?.let { "${it.name} (${it.urlOrHost})" }
            ?: localNet.gatewayIp.ifBlank { act.target.labelVi }
        AiRouterActionHighImpactDialog(
            action = act,
            targetRouterLabel = targetLabel,
            onConfirm = {
                pendingHighRiskRouterAction = null
                val run = { vm.executeAiRouterAction(act, selectedRouterId) }
                if (bioLock && act.target != RouterCommandTarget.LOCAL_DPI_RULE) {
                    onRequestBiometricGate("Xác thực thực thi lệnh lên Router: ${act.description}", run)
                } else {
                    run()
                }
            },
            onDismiss = {
                pendingHighRiskRouterAction = null
                vm.postToast("Đã hủy lệnh Router tác động cao: ${act.description}")
            }
        )
    }

    if (confirmClearChat) {
        AlertDialog(
            onDismissRequest = { confirmClearChat = false },
            title = { Text("Xóa lịch sử phân tích AI SOC?") },
            text = { Text("Toàn bộ ${aiMessages.size} tin nhắn phân tích AI trong Profile mạng hiện tại sẽ bị xóa.") },
            confirmButton = {
                HyperPrimaryButton(
                    text = "Xóa lịch sử",
                    accentColor = HyperColors.HyperCrimson,
                    compact = true,
                    onClick = {
                        vm.repo.clearAiMessages()
                        confirmClearChat = false
                        vm.postToast("Đã xóa lịch sử trò chuyện AI SOC")
                    }
                )
            },
            dismissButton = {
                TextButton(onClick = { confirmClearChat = false }) { Text("Hủy") }
            }
        )
    }
}

@Composable
private fun HighRiskGateSectionCard(
    commands: List<AiAppCommand>,
    busy: Boolean,
    isCommandValid: (AiAppCommand) -> Boolean = { true },
    onApprove: (AiAppCommand) -> Unit,
    onReject: (AiAppCommand) -> Unit
) {
    val p = LocalHyperPalette.current
    Surface(
        shape = RoundedCornerShape(22.dp),
        color = Color(0xFFFF6B00).copy(alpha = if (p.isDark) 0.14f else 0.08f),
        border = BorderStroke(1.5.dp, Color(0xFFFF6B00).copy(alpha = 0.55f)),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Icon(Icons.Rounded.Security, null, tint = Color(0xFFFF6B00), modifier = Modifier.size(20.dp))
                    Text(
                        "Cổng Xác nhận Rủi ro cao (${commands.size})",
                        color = p.textPrimary,
                        fontWeight = FontWeight.ExtraBold,
                        fontSize = 14.sp
                    )
                }
                HyperBadge("HIGH_IMPACT", Color(0xFFFF6B00))
            }

            commands.forEach { cmd ->
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .background(p.surface)
                        .border(1.dp, Color(0xFFFF6B00).copy(alpha = 0.35f), RoundedCornerShape(14.dp))
                        .padding(11.dp),
                    verticalArrangement = Arrangement.spacedBy(5.dp)
                ) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        HyperBadge(cmd.target.subsystem.labelVi, HyperColors.HyperIndigo)
                        HyperBadge("HIGH_IMPACT", Color(0xFFFF6B00))
                    }
                    Text(cmd.target.labelVi, color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                    Text(cmd.description, color = p.textSecondary, fontSize = 12.sp)
                    if (cmd.payload.isNotBlank()) {
                        Surface(shape = RoundedCornerShape(8.dp), color = Color(0xFF0C111B), modifier = Modifier.fillMaxWidth()) {
                            Text(
                                text = "${cmd.action} -> ${cmd.payload}",
                                color = Color(0xFFFCA5A5),
                                fontFamily = FontFamily.Monospace,
                                fontSize = 10.5.sp,
                                modifier = Modifier.padding(8.dp)
                            )
                        }
                    }
                    if (cmd.safetyReason.isNotBlank()) {
                        Text("⚠ ${cmd.safetyReason}", color = HyperColors.HyperCrimson, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                    }
                    if (cmd.rollbackHint.isNotBlank()) {
                        Text("Rollback: ${cmd.rollbackHint}", color = HyperColors.HyperBlue, fontFamily = FontFamily.Monospace, fontSize = 10.sp)
                    }
                    val cmdValid = isCommandValid(cmd)
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        HyperPrimaryButton(
                            text = if (cmdValid) "Duyệt & Thực thi" else "Phiên cũ — quét lại để chạy",
                            icon = Icons.Rounded.CheckCircle,
                            accentColor = Color(0xFFFF6B00),
                            compact = true,
                            maxLines = 2,
                            enabled = !busy && cmdValid,
                            modifier = Modifier.weight(1f),
                            onClick = { onApprove(cmd) }
                        )
                        HyperOutlineButton(
                            text = "Từ chối",
                            accentColor = HyperColors.HyperCrimson,
                            compact = true,
                            enabled = !busy,
                            onClick = { onReject(cmd) }
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun AiAppCommandCard(
    command: AiAppCommand,
    busy: Boolean,
    isIdentityValid: Boolean = true,
    onExecute: () -> Unit
) {
    val p = LocalHyperPalette.current
    val riskTint = when (command.riskLevel) {
        CommandRiskLevel.SAFE -> HyperColors.HyperEmerald
        CommandRiskLevel.MODERATE -> HyperColors.HyperAmber
        CommandRiskLevel.HIGH_IMPACT -> Color(0xFFFF6B00)
        CommandRiskLevel.BLOCKED -> HyperColors.HyperCrimson
    }
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(p.surfaceSubtle)
            .border(1.dp, riskTint.copy(alpha = 0.35f), RoundedCornerShape(14.dp))
            .padding(11.dp)
    ) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            HyperBadge(command.target.subsystem.labelVi, HyperColors.HyperBlue)
            HyperBadge(command.riskLevel.labelVi, riskTint)
        }
        Spacer(Modifier.height(6.dp))
        Text(
            AiCommandOsEngine.toPlainVietnameseAppCommandLabel(command),
            color = p.textPrimary,
            fontWeight = FontWeight.Bold,
            fontSize = 12.5.sp
        )
        if (command.description.isNotBlank()) {
            Text(command.description, color = p.textSecondary, fontSize = 11.5.sp, modifier = Modifier.padding(top = 2.dp))
        }
        if (command.safetyReason.isNotBlank()) {
            Text(command.safetyReason, color = riskTint, fontSize = 10.5.sp, modifier = Modifier.padding(top = 3.dp))
        }
        if (command.rollbackHint.isNotBlank()) {
            Text(
                "Hoàn tác: ${command.rollbackHint}",
                color = p.textMuted,
                fontFamily = FontFamily.Monospace,
                fontSize = 10.sp,
                modifier = Modifier.padding(top = 2.dp)
            )
        }
        Spacer(Modifier.height(8.dp))
        HyperPrimaryButton(
            text = when {
                !isIdentityValid -> "Phiên cũ — quét lại để chạy"
                command.requiresExplicitConfirm -> "Đưa vào Cổng Xác nhận"
                else -> "Thực thi ngay"
            },
            icon = Icons.Rounded.PlayArrow,
            accentColor = if (command.requiresExplicitConfirm) Color(0xFFFF6B00) else HyperColors.HyperBlue,
            compact = true,
            maxLines = 2,
            enabled = !busy && isIdentityValid && command.riskLevel != CommandRiskLevel.BLOCKED,
            modifier = Modifier.fillMaxWidth(),
            onClick = onExecute
        )
    }
}

@Composable
private fun AiCommandAuditLogCard(
    entries: List<AiCommandAuditEntry>,
    totalCount: Int,
    onUndo: (String) -> Unit
) {
    val p = LocalHyperPalette.current
    HyperCard(padding = 14.dp) {
        Text(
            "Nhật ký AI Command OS & Hoàn tác ($totalCount)",
            color = p.textPrimary,
            fontWeight = FontWeight.Bold,
            fontSize = 14.sp
        )
        Spacer(Modifier.height(8.dp))
        entries.forEach { entry ->
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 4.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(p.surfaceSubtle)
                    .padding(10.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(
                        modifier = Modifier.weight(1f).horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(5.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        HyperBadge(entry.subsystem.labelVi, HyperColors.HyperIndigo)
                        HyperBadge(
                            text = if (entry.autoExecuted) "TỰ ĐỘNG" else "THỦ CÔNG",
                            color = if (entry.autoExecuted) HyperColors.HyperCyan else HyperColors.HyperBlue
                        )
                        HyperBadge(
                            text = if (entry.success) "OK" else "LỖI",
                            color = if (entry.success) HyperColors.HyperEmerald else HyperColors.HyperCrimson
                        )
                    }
                    Spacer(Modifier.width(6.dp))
                    Text(formatTimestamp(entry.timestampMs), color = p.textMuted, fontFamily = FontFamily.Monospace, fontSize = 10.sp)
                }
                Text(
                    "${entry.commandName}${if (entry.targetLabel.isNotBlank()) " • ${entry.targetLabel}" else ""}",
                    color = p.textPrimary,
                    fontWeight = FontWeight.SemiBold,
                    fontSize = 11.5.sp
                )
                Text(entry.summary, color = p.textSecondary, fontSize = 11.5.sp)
                if (entry.rollbackHint.isNotBlank()) {
                    Text(
                        "Rollback: ${entry.rollbackHint}",
                        color = HyperColors.HyperBlue,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 10.sp
                    )
                }
                if (entry.undone) {
                    HyperBadge("ĐÃ HOÀN TÁC", p.textMuted)
                } else if (entry.undoToken.isNotBlank()) {
                    HyperTonalButton(
                        text = "Hoàn tác",
                        icon = Icons.AutoMirrored.Rounded.Undo,
                        accentColor = HyperColors.HyperAmber,
                        compact = true,
                        onClick = { onUndo(entry.id) }
                    )
                }
            }
        }
    }
}

@Composable
private fun AiRouterActionCard(
    action: AiRouterAction,
    busy: Boolean,
    hasRouter: Boolean,
    isIdentityValid: Boolean = true,
    onExecute: () -> Unit
) {
    val p = LocalHyperPalette.current
    val riskTint = when (action.riskLevel) {
        CommandRiskLevel.SAFE -> HyperColors.HyperEmerald
        CommandRiskLevel.MODERATE -> HyperColors.HyperAmber
        CommandRiskLevel.HIGH_IMPACT -> Color(0xFFFF6B00)
        CommandRiskLevel.BLOCKED -> HyperColors.HyperCrimson
    }
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(p.surfaceSubtle)
            .border(1.dp, riskTint.copy(alpha = 0.35f), RoundedCornerShape(14.dp))
            .padding(11.dp)
    ) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            HyperBadge(action.target.labelVi, HyperColors.HyperIndigo)
            HyperBadge(action.riskLevel.labelVi, riskTint)
        }
        Spacer(Modifier.height(6.dp))
        Text(action.description, color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 12.5.sp)
        Spacer(Modifier.height(4.dp))
        Surface(shape = RoundedCornerShape(10.dp), color = Color(0xFF0C111B), modifier = Modifier.fillMaxWidth()) {
            Text(
                text = "${action.action} -> ${action.payload}",
                color = Color(0xFF7DD3FC),
                fontFamily = FontFamily.Monospace,
                fontSize = 10.5.sp,
                modifier = Modifier.padding(8.dp)
            )
        }
        if (action.safetyReason.isNotBlank()) {
            Text(action.safetyReason, color = riskTint, fontSize = 10.5.sp, modifier = Modifier.padding(top = 4.dp))
        }
        if (action.rollbackHint.isNotBlank()) {
            Text(
                text = "Hoàn tác (Rollback): ${action.rollbackHint}",
                color = p.textMuted,
                fontFamily = FontFamily.Monospace,
                fontSize = 10.sp,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(top = 2.dp)
            )
        }
        Spacer(Modifier.height(8.dp))
        HyperPrimaryButton(
            text = when {
                action.riskLevel == CommandRiskLevel.BLOCKED -> "Bị chặn bởi lớp bảo vệ an toàn"
                !isIdentityValid -> "Phiên cũ — quét lại để chạy"
                busy -> "Đang thực thi lên Router..."
                action.target == RouterCommandTarget.LOCAL_DPI_RULE -> "Áp dụng lên DPI Firewall"
                else -> "Duyệt & Thực thi lên Router"
            },
            icon = if (action.riskLevel == CommandRiskLevel.BLOCKED) Icons.Rounded.Block else Icons.Rounded.PlayArrow,
            accentColor = when {
                action.riskLevel == CommandRiskLevel.BLOCKED -> HyperColors.HyperCrimson
                action.riskLevel == CommandRiskLevel.HIGH_IMPACT -> Color(0xFFFF6B00)
                else -> HyperColors.HyperIndigo
            },
            compact = true,
            maxLines = 2,
            enabled = !busy && hasRouter && isIdentityValid && action.riskLevel != CommandRiskLevel.BLOCKED,
            modifier = Modifier.fillMaxWidth(),
            onClick = onExecute
        )
    }
}

@Composable
fun AiSettingsAndVaultTab(
    vm: MainViewModel,
    onRequestBiometricGate: (reason: String, onAuthenticated: () -> Unit) -> Unit,
    onInstallApk: (File) -> Unit
) {
    val p = LocalHyperPalette.current
    val ctx = LocalContext.current
    val aiConfig by vm.repo.aiConfig.collectAsStateWithLifecycle()
    val aiHubConfig by vm.aiHubConfig.collectAsStateWithLifecycle()
    val activeProfileId by vm.repo.activeProfileId.collectAsStateWithLifecycle()
    val aiBusy by vm.aiBusy.collectAsStateWithLifecycle()
    val statusNote by vm.aiStatusNote.collectAsStateWithLifecycle()
    val flagSecure by vm.repo.flagSecureEnabled.collectAsStateWithLifecycle()
    val bioLock by vm.repo.biometricLockEnabled.collectAsStateWithLifecycle()
    val vaultStatusSummary by vm.vaultStatusSummary.collectAsStateWithLifecycle()
    val vaultHealthWarning by vm.vaultHealthWarning.collectAsStateWithLifecycle()
    val vpsConfig by vm.repo.vpsConfig.collectAsStateWithLifecycle()
    val vpsBusy by vm.vpsBusy.collectAsStateWithLifecycle()
    val vpsNote by vm.vpsStatusNote.collectAsStateWithLifecycle()
    val fleetIocs by vm.fleetIocs.collectAsStateWithLifecycle()
    val autoBlockFleetIocs by vm.autoBlockFleetIocs.collectAsStateWithLifecycle()
    val otaUpdate by vm.otaUpdateInfo.collectAsStateWithLifecycle()
    val otaStatus by vm.otaStatus.collectAsStateWithLifecycle()
    val otaBusy by vm.otaBusy.collectAsStateWithLifecycle()
    val otaChecking by vm.otaChecking.collectAsStateWithLifecycle()
    val otaDownloading by vm.otaDownloading.collectAsStateWithLifecycle()
    val otaProgress by vm.otaDownloadProgress.collectAsStateWithLifecycle()
    val advSettings by vm.repo.aiAdvancedSettings.collectAsStateWithLifecycle()
    val vpnMode by vm.repo.vpnMode.collectAsStateWithLifecycle()
    val dlpThreshold by vm.repo.dlpThresholdMb.collectAsStateWithLifecycle()
    val watchdogRunning by vm.repo.watchdogRunning.collectAsStateWithLifecycle()
    var confirmWipeVault by remember { mutableStateOf(false) }
    var confirmDestructiveBioRecovery by remember { mutableStateOf(false) }

    var providerDraft by remember {
        mutableStateOf(
            AiProviderDraft(
                baseUrl = aiConfig.baseUrl.ifBlank { AiProviderConfig.DEFAULT_AI_BASE_URL },
                apiKey = aiConfig.apiKey,
                selectedModel = aiConfig.selectedModel
            )
        )
    }
    var providerDirty by remember { mutableStateOf(false) }
    var lastProviderProfileId by remember { mutableStateOf(activeProfileId) }
    LaunchedEffect(aiConfig, activeProfileId) {
        val (next, dirty) = AiDraftGuard.reconcileProviderDraft(
            currentDraft = providerDraft,
            dirty = providerDirty,
            incomingConfig = aiConfig,
            incomingProfileId = activeProfileId,
            lastProfileId = lastProviderProfileId
        )
        providerDraft = next
        providerDirty = dirty
        lastProviderProfileId = activeProfileId
    }

    var hubDraft by remember { mutableStateOf(aiHubConfig) }
    var hubDirty by remember { mutableStateOf(false) }
    var lastHubProfileId by remember { mutableStateOf(activeProfileId) }
    LaunchedEffect(aiHubConfig, activeProfileId) {
        val (next, dirty) = AiDraftGuard.reconcileHubDraft(
            currentDraft = hubDraft,
            dirty = hubDirty,
            incomingConfig = aiHubConfig,
            incomingProfileId = activeProfileId,
            lastProfileId = lastHubProfileId
        )
        hubDraft = next
        hubDirty = dirty
        lastHubProfileId = activeProfileId
    }
    var selectedHubSlotId by rememberSaveable(activeProfileId) {
        mutableStateOf(
            AiDraftGuard.resolveSelectedSlotId("", hubDraft)
        )
    }
    val hubSlotIds = remember(hubDraft.slots) { hubDraft.slots.map { it.id } }
    LaunchedEffect(hubSlotIds, hubDraft.activeSlotId) {
        selectedHubSlotId = AiDraftGuard.resolveSelectedSlotId(selectedHubSlotId, hubDraft)
    }

    var revealKey by remember { mutableStateOf(false) }
    var customPromptText by remember(advSettings.customSystemPrompt) { mutableStateOf(advSettings.customSystemPrompt) }
    var tempSlider by remember(advSettings.temperature) { mutableFloatStateOf(advSettings.temperature) }
    var maxTokSlider by remember(advSettings.maxTokens) { mutableFloatStateOf(advSettings.maxTokens.toFloat()) }
    var turnsSlider by remember(advSettings.historyTurns) { mutableFloatStateOf(advSettings.historyTurns.toFloat()) }
    var dlpSlider by remember(dlpThreshold) { mutableFloatStateOf(dlpThreshold.toFloat()) }

    var vpsUrl by remember { mutableStateOf(vpsConfig.baseUrl.ifBlank { VpsSyncConfig.DEFAULT_VPS_URL }) }
    var vpsToken by remember { mutableStateOf(vpsConfig.apiToken) }
    var vpsAgent by remember { mutableStateOf(vpsConfig.agentName) }
    var vpsAutoSync by remember { mutableStateOf(vpsConfig.autoSyncOnWatchdog) }
    var vpsDirty by remember { mutableStateOf(false) }
    var lastVpsProfileId by remember { mutableStateOf(activeProfileId) }
    LaunchedEffect(vpsConfig, activeProfileId) {
        if (activeProfileId != lastVpsProfileId || !vpsDirty) {
            vpsUrl = vpsConfig.baseUrl.ifBlank { VpsSyncConfig.DEFAULT_VPS_URL }
            vpsToken = vpsConfig.apiToken
            vpsAgent = vpsConfig.agentName
            vpsAutoSync = vpsConfig.autoSyncOnWatchdog
            vpsDirty = false
            lastVpsProfileId = activeProfileId
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 108.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // 1. OpenAI-Compatible Provider Config (Pre-filled https://9r.nobihome.vn/v1)
        item(key = "ai_provider_config", contentType = "ai_provider_config") {
            HyperCard {
                Text("Cấu hình API AI (OpenAI-Compatible)", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                Text(
                    "URL điền sẵn https://9r.nobihome.vn/v1 — tự quét /models. Key mã hóa AES-256-GCM trong Android Keystore, không ghi log.",
                    color = p.textSecondary,
                    fontSize = 11.5.sp,
                    modifier = Modifier.padding(top = 3.dp)
                )
                Spacer(Modifier.height(10.dp))

                OutlinedTextField(
                    value = providerDraft.baseUrl,
                    onValueChange = {
                        providerDraft = providerDraft.copy(baseUrl = it)
                        providerDirty = true
                    },
                    label = { Text("API Base URL (HTTPS)") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace, fontSize = 12.5.sp),
                    shape = RoundedCornerShape(14.dp)
                )
                Spacer(Modifier.height(8.dp))

                OutlinedTextField(
                    value = providerDraft.apiKey,
                    onValueChange = {
                        providerDraft = providerDraft.copy(apiKey = it)
                        providerDirty = true
                    },
                    label = { Text("Bearer API Key") },
                    placeholder = { Text("sk-...") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    visualTransformation = if (revealKey) VisualTransformation.None else PasswordVisualTransformation(),
                    trailingIcon = {
                        IconButton(
                            modifier = Modifier.size(48.dp),
                            onClick = {
                                if (!revealKey && bioLock) {
                                    onRequestBiometricGate("Xác thực để hiển thị API Key") { revealKey = true }
                                } else {
                                    revealKey = !revealKey
                                }
                            }
                        ) {
                            Icon(if (revealKey) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility, "Hiện/ẩn key")
                        }
                    },
                    shape = RoundedCornerShape(14.dp)
                )
                Spacer(Modifier.height(8.dp))

                OutlinedTextField(
                    value = providerDraft.selectedModel,
                    onValueChange = {
                        providerDraft = providerDraft.copy(selectedModel = it)
                        providerDirty = true
                    },
                    label = { Text("Model AI đang chọn") },
                    placeholder = { Text("Bấm 'Quét Model' bên dưới để lấy từ API") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace, fontSize = 12.sp),
                    shape = RoundedCornerShape(14.dp)
                )

                // Discovered models from GET /models
                val distinctSettingsModels = remember(aiConfig.availableModels) { aiConfig.availableModels.distinct() }
                if (distinctSettingsModels.isNotEmpty()) {
                    Spacer(Modifier.height(8.dp))
                    Text(
                        "Chọn nhanh từ ${distinctSettingsModels.size} Model đã quét:",
                        color = p.textSecondary,
                        fontSize = 11.5.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    Spacer(Modifier.height(4.dp))
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        distinctSettingsModels.forEach { m ->
                            FilterChip(
                                selected = providerDraft.selectedModel == m,
                                onClick = {
                                    val updated = providerDraft.copy(selectedModel = m)
                                    val saved = vm.saveAiProviderSettings(updated.baseUrl, updated.apiKey, m)
                                    if (saved) {
                                        val (clean, dirty) = AiDraftGuard.markSavedProviderDraft(updated)
                                        providerDraft = clean
                                        providerDirty = dirty
                                    } else {
                                        providerDraft = updated
                                        providerDirty = true
                                    }
                                },
                                label = { Text(m, fontFamily = FontFamily.Monospace, fontSize = 11.sp) }
                            )
                        }
                    }
                }

                Spacer(Modifier.height(12.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    HyperTonalButton(
                        text = "Quét Model",
                        icon = Icons.Rounded.Refresh,
                        enabled = !aiBusy,
                        modifier = Modifier.weight(1f),
                        onClick = { vm.scanAiModelsFromApi(providerDraft.baseUrl, providerDraft.apiKey) }
                    )
                    HyperTonalButton(
                        text = "Test AI API",
                        icon = Icons.Rounded.NetworkCheck,
                        accentColor = HyperColors.HyperEmerald,
                        enabled = !aiBusy,
                        modifier = Modifier.weight(1f),
                        onClick = { vm.testAiProvider(providerDraft.baseUrl, providerDraft.apiKey, providerDraft.selectedModel) }
                    )
                }
                Spacer(Modifier.height(8.dp))
                HyperPrimaryButton(
                    text = "Lưu cấu hình AI vào Keystore",
                    icon = Icons.Rounded.Save,
                    enabled = !aiBusy,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = {
                        val saved = vm.saveAiProviderSettings(providerDraft.baseUrl, providerDraft.apiKey, providerDraft.selectedModel)
                        if (saved) {
                            val (clean, dirty) = AiDraftGuard.markSavedProviderDraft(providerDraft)
                            providerDraft = clean
                            providerDirty = dirty
                        }
                    }
                )

                Spacer(Modifier.height(8.dp))
                Text(
                    "Trạng thái test: ${aiConfig.lastTestStatus}",
                    color = HyperColors.HyperBlue,
                    fontSize = 11.5.sp,
                    fontWeight = FontWeight.Medium
                )
                if (statusNote.isNotBlank()) {
                    Text(statusNote, color = p.textSecondary, fontSize = 11.5.sp, modifier = Modifier.padding(top = 3.dp))
                }
            }
        }

        // 1A-2. Multi-Provider AI Hub (Gemini / Claude / OpenAI-Compat / OpenRouter Failover)
        item(key = "ai_hub_config", contentType = "ai_hub_config") {
            val activeSlot = remember(hubDraft.slots, selectedHubSlotId) {
                hubDraft.slots.firstOrNull { it.id == selectedHubSlotId } ?: hubDraft.slots.firstOrNull()
            }
            HyperCard {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Multi-Provider AI Hub (${hubDraft.slots.size} slot)", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                        Text(
                            "Cấu hình Gemini Native, Anthropic Claude Native, OpenRouter hoặc gateway riêng với failover tự động.",
                            color = p.textSecondary,
                            fontSize = 11.5.sp
                        )
                    }
                    if (hubDirty) HyperBadge("Chưa lưu", HyperColors.HyperAmber)
                }
                Spacer(Modifier.height(8.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text("Tự động chuyển sang nhà cung cấp dự phòng (Auto Failover)", color = p.textPrimary, fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                    Switch(
                        checked = hubDraft.autoFailoverEnabled,
                        onCheckedChange = {
                            hubDraft = hubDraft.copy(autoFailoverEnabled = it)
                            hubDirty = true
                        }
                    )
                }
                Spacer(Modifier.height(8.dp))
                Text("Thêm nhanh mẫu Nhà cung cấp AI:", color = p.textSecondary, fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold)
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(top = 4.dp),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    listOf(
                        Triple("NobiHome", AiDialect.OPENAI_COMPAT, AiProviderSlot(id = "", displayName = "NobiHome Gateway", dialect = AiDialect.OPENAI_COMPAT, baseUrl = AiProviderConfig.DEFAULT_AI_BASE_URL, model = "gemini-2.5-flash")),
                        Triple("Google Gemini", AiDialect.GEMINI_NATIVE, AiProviderSlot(id = "", displayName = "Google Gemini", dialect = AiDialect.GEMINI_NATIVE, baseUrl = "https://generativelanguage.googleapis.com", model = "gemini-2.5-flash")),
                        Triple("Anthropic Claude", AiDialect.ANTHROPIC_NATIVE, AiProviderSlot(id = "", displayName = "Anthropic Claude", dialect = AiDialect.ANTHROPIC_NATIVE, baseUrl = "https://api.anthropic.com/v1", model = "claude-sonnet-4-5")),
                        Triple("OpenRouter", AiDialect.OPENAI_COMPAT, AiProviderSlot(id = "", displayName = "OpenRouter", dialect = AiDialect.OPENAI_COMPAT, baseUrl = "https://openrouter.ai/api/v1", model = "openai/gpt-4o-mini")),
                        Triple("Custom", AiDialect.OPENAI_COMPAT, AiProviderSlot(id = "", displayName = "Custom LLM", dialect = AiDialect.OPENAI_COMPAT, baseUrl = "https://", model = ""))
                    ).forEach { (chipLabel, _, template) ->
                        AssistChip(
                            onClick = {
                                val newId = "slot-${UUID.randomUUID().toString().take(8)}"
                                val created = template.copy(id = newId, priority = hubDraft.slots.size)
                                hubDraft = hubDraft.copy(
                                    slots = hubDraft.slots + created,
                                    activeSlotId = hubDraft.activeSlotId.ifBlank { newId }
                                )
                                selectedHubSlotId = newId
                                hubDirty = true
                            },
                            leadingIcon = { Icon(Icons.Rounded.Add, null, Modifier.size(14.dp)) },
                            label = { Text(chipLabel, fontSize = 11.sp) }
                        )
                    }
                }
                if (hubDraft.slots.isNotEmpty()) {
                    Spacer(Modifier.height(8.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        hubDraft.slots.forEach { slot ->
                            val isPrimary = slot.id == hubDraft.activeSlotId
                            FilterChip(
                                selected = selectedHubSlotId == slot.id,
                                onClick = { selectedHubSlotId = slot.id },
                                label = {
                                    Text(
                                        "${slot.displayName.ifBlank { slot.dialect.name }}${if (isPrimary) " ★" else ""}",
                                        fontSize = 11.sp,
                                        fontWeight = if (isPrimary) FontWeight.Bold else FontWeight.Medium
                                    )
                                }
                            )
                        }
                    }
                }
                activeSlot?.let { slot ->
                    fun updateSlot(transform: (AiProviderSlot) -> AiProviderSlot) {
                        hubDraft = hubDraft.copy(
                            slots = hubDraft.slots.map { if (it.id == slot.id) transform(it) else it }
                        )
                        hubDirty = true
                    }
                    Spacer(Modifier.height(8.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        AiDialect.entries.forEach { dialect ->
                            FilterChip(
                                selected = slot.dialect == dialect,
                                onClick = { updateSlot { it.copy(dialect = dialect) } },
                                label = { Text(dialect.name, fontSize = 10.5.sp) }
                            )
                        }
                    }
                    Spacer(Modifier.height(6.dp))
                    OutlinedTextField(
                        value = slot.displayName,
                        onValueChange = { v -> updateSlot { it.copy(displayName = v) } },
                        label = { Text("Tên Slot hiển thị") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(14.dp)
                    )
                    Spacer(Modifier.height(6.dp))
                    OutlinedTextField(
                        value = slot.baseUrl,
                        onValueChange = { v -> updateSlot { it.copy(baseUrl = v) } },
                        label = { Text("Endpoint URL (${slot.dialect.name})") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace, fontSize = 12.sp),
                        shape = RoundedCornerShape(14.dp)
                    )
                    Spacer(Modifier.height(6.dp))
                    OutlinedTextField(
                        value = slot.apiKey,
                        onValueChange = { v -> updateSlot { it.copy(apiKey = v) } },
                        label = { Text("API Key Slot này") },
                        visualTransformation = if (revealKey) VisualTransformation.None else PasswordVisualTransformation(),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(14.dp)
                    )
                    Spacer(Modifier.height(6.dp))
                    OutlinedTextField(
                        value = slot.model,
                        onValueChange = { v -> updateSlot { it.copy(model = v) } },
                        label = { Text("Model Slot này") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace, fontSize = 12.sp),
                        shape = RoundedCornerShape(14.dp)
                    )
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text("Bật Slot này tham gia Failover", color = p.textSecondary, fontSize = 12.sp)
                        Switch(checked = slot.enabled, onCheckedChange = { en -> updateSlot { it.copy(enabled = en) } })
                    }
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        HyperTonalButton(
                            text = if (hubDraft.activeSlotId == slot.id) "Đang là Slot Chính" else "Đặt làm Slot Chính",
                            compact = true,
                            enabled = hubDraft.activeSlotId != slot.id,
                            modifier = Modifier.weight(1f),
                            onClick = {
                                hubDraft = hubDraft.copy(activeSlotId = slot.id)
                                hubDirty = true
                            }
                        )
                        if (hubDraft.slots.size > 1) {
                            HyperOutlineButton(
                                text = "Xóa Slot",
                                compact = true,
                                accentColor = HyperColors.HyperCrimson,
                                onClick = {
                                    val remaining = hubDraft.slots.filterNot { it.id == slot.id }
                                    val nextActive = if (hubDraft.activeSlotId == slot.id) remaining.firstOrNull()?.id.orEmpty() else hubDraft.activeSlotId
                                    hubDraft = hubDraft.copy(slots = remaining, activeSlotId = nextActive)
                                    selectedHubSlotId = nextActive
                                    hubDirty = true
                                }
                            )
                        }
                    }
                }
                Spacer(Modifier.height(10.dp))
                HyperPrimaryButton(
                    text = "Lưu Multi-Provider AI Hub",
                    icon = Icons.Rounded.Save,
                    accentColor = HyperColors.HyperIndigo,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = {
                        if (vm.saveAiHubConfig(hubDraft)) {
                            val (clean, dirty) = AiDraftGuard.markSavedHubDraft(hubDraft)
                            hubDraft = clean
                            hubDirty = dirty
                            vm.postToast("Đã lưu Multi-Provider AI Hub vào Keystore")
                        }
                    }
                )
            }
        }

        // 1B. Full AI Authority, Brain Tuning, Browser & System Customization Center
        item(key = "ai_authority_tuning", contentType = "ai_authority_tuning") {
            HyperCard {
                Text("Toàn quyền AI & Tùy chỉnh Chuyên sâu Toàn bộ", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                Text(
                    "Thiết lập quyền tự động cấu hình Router/Trình duyệt, độ sâu suy luận, thông số Model AI và luật doanh nghiệp riêng.",
                    color = p.textSecondary,
                    fontSize = 11.5.sp,
                    modifier = Modifier.padding(top = 3.dp)
                )

                Spacer(Modifier.height(10.dp))
                Text("Vai trò / Phong cách AI (Persona):", color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                Spacer(Modifier.height(4.dp))
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    AiPersona.entries.forEach { persona ->
                        FilterChip(
                            selected = advSettings.persona == persona,
                            onClick = { vm.updateAiAdvancedSettings(advSettings.copy(persona = persona)) },
                            label = { Text(persona.labelVi, fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold) }
                        )
                    }
                }
                Text(advSettings.persona.subtitleVi, color = HyperColors.HyperBlue, fontSize = 11.5.sp, modifier = Modifier.padding(top = 3.dp))

                Spacer(Modifier.height(10.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("AI Tự chủ gọi công cụ đo sống (ReAct Tool-Calling)", color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                        Text("Cho phép AI tự quét cổng, dò Smart TV/Mesh/Gateway, Ping/DNS/Traceroute trực tiếp trước khi kết luận.", color = p.textSecondary, fontSize = 11.sp)
                    }
                    Switch(
                        checked = advSettings.enableLiveToolCalling,
                        onCheckedChange = { vm.updateAiAdvancedSettings(advSettings.copy(enableLiveToolCalling = it)) }
                    )
                }
                if (advSettings.enableLiveToolCalling) {
                    var roundsSlider by remember(advSettings.maxToolRounds) { mutableFloatStateOf(advSettings.maxToolRounds.toFloat()) }
                    val snappedRounds = roundsSlider.roundToInt().coerceIn(1, 8)
                    Text(
                        "Số vòng gọi công cụ tối đa (${AiCommandOsEngine.AI_COMMAND_TOOLS.size} công cụ Command OS): $snappedRounds vòng",
                        color = p.textSecondary,
                        fontSize = 11.5.sp,
                        modifier = Modifier.padding(top = 4.dp)
                    )
                    Slider(
                        value = roundsSlider,
                        onValueChange = { roundsSlider = it },
                        onValueChangeFinished = { vm.updateAiAdvancedSettings(advSettings.copy(maxToolRounds = roundsSlider.roundToInt().coerceIn(1, 8))) },
                        valueRange = 1f..8f,
                        steps = 6
                    )
                }
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Cho phép AI tự đặt tên gọn thiết bị mới nhận diện", color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                        Text("Tự gắn nhãn đẹp cho Smart TV, Mesh Node, Camera khi chạy kịch bản AI.", color = p.textSecondary, fontSize = 11.sp)
                    }
                    Switch(
                        checked = advSettings.autoRenameDiscoveredDevices,
                        onCheckedChange = { vm.updateAiAdvancedSettings(advSettings.copy(autoRenameDiscoveredDevices = it)) }
                    )
                }

                Spacer(Modifier.height(10.dp))
                Text("Mức độ Quyền hạn AI:", color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                Spacer(Modifier.height(4.dp))
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    AiAuthorityLevel.entries.forEach { lvl ->
                        FilterChip(
                            selected = advSettings.authorityLevel == lvl,
                            onClick = { vm.updateAiAdvancedSettings(advSettings.copy(authorityLevel = lvl)) },
                            label = { Text(lvl.labelVi, fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold) }
                        )
                    }
                }
                Text(advSettings.authorityLevel.subtitleVi, color = HyperColors.HyperIndigo, fontSize = 11.5.sp, modifier = Modifier.padding(top = 3.dp))

                Spacer(Modifier.height(10.dp))
                Text("Độ sâu Phân tích AI:", color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                Spacer(Modifier.height(4.dp))
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    AiReasoningDepth.entries.forEach { depth ->
                        FilterChip(
                            selected = advSettings.reasoningDepth == depth,
                            onClick = { vm.updateAiAdvancedSettings(advSettings.copy(reasoningDepth = depth)) },
                            label = { Text(depth.labelVi, fontSize = 11.5.sp) }
                        )
                    }
                }

                Spacer(Modifier.height(10.dp))
                Text(
                    "Độ sáng tạo (Temperature): ${String.format(Locale.US, "%.2f", tempSlider)} (0.10–0.20 chuẩn xác nhất cho mạng)",
                    color = p.textPrimary,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Medium
                )
                Slider(
                    value = tempSlider,
                    onValueChange = { tempSlider = it },
                    onValueChangeFinished = { vm.updateAiAdvancedSettings(advSettings.copy(temperature = tempSlider)) },
                    valueRange = 0.0f..1.0f
                )

                val snappedMaxTok = ((maxTokSlider / 512f).roundToInt() * 512).coerceIn(1024, 16384)
                Text(
                    "Độ dài câu trả lời tối đa (Max Tokens): $snappedMaxTok",
                    color = p.textPrimary,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Medium
                )
                Slider(
                    value = maxTokSlider,
                    onValueChange = { maxTokSlider = it },
                    onValueChangeFinished = { vm.updateAiAdvancedSettings(advSettings.copy(maxTokens = ((maxTokSlider / 512f).roundToInt() * 512).coerceIn(1024, 16384))) },
                    valueRange = 1024f..16384f
                )

                val snappedTurns = turnsSlider.roundToInt().coerceIn(0, 16)
                Text(
                    "Trí nhớ ngữ cảnh hội thoại: $snappedTurns lượt",
                    color = p.textPrimary,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Medium
                )
                Slider(
                    value = turnsSlider,
                    onValueChange = { turnsSlider = it },
                    onValueChangeFinished = { vm.updateAiAdvancedSettings(advSettings.copy(historyTurns = turnsSlider.roundToInt().coerceIn(0, 16))) },
                    valueRange = 0f..16f
                )

                Spacer(Modifier.height(6.dp))
                OutlinedTextField(
                    value = customPromptText,
                    onValueChange = { customPromptText = it },
                    label = { Text("Quy tắc / Prompt riêng cho AI của bạn (tùy chọn)") },
                    placeholder = { Text("VD: Công ty dùng MikroTik + VLAN 10 văn phòng, VLAN 20 Camera. Luôn ưu tiên chặn Camera ra Internet.") },
                    modifier = Modifier.fillMaxWidth(),
                    maxLines = 4,
                    shape = RoundedCornerShape(14.dp)
                )
                Spacer(Modifier.height(8.dp))
                HyperTonalButton(
                    text = "Lưu Quy tắc & Thông số AI",
                    icon = Icons.Rounded.Save,
                    accentColor = HyperColors.HyperIndigo,
                    compact = true,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = {
                        vm.updateAiAdvancedSettings(
                            advSettings.copy(
                                temperature = tempSlider,
                                maxTokens = snappedMaxTok,
                                historyTurns = snappedTurns,
                                customSystemPrompt = customPromptText.trim()
                            )
                        )
                        vm.postToast("Đã lưu toàn bộ tùy chỉnh AI nâng cao!")
                    }
                )

                HorizontalDivider(modifier = Modifier.padding(vertical = 10.dp), color = p.border)

                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Trình duyệt giả lập Máy tính (Desktop Mode)", color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                        Text("Hiển thị đầy đủ trang quản trị TP-Link, VNPT, MikroTik, Hikvision.", color = p.textSecondary, fontSize = 11.sp)
                    }
                    Switch(
                        checked = advSettings.browserDesktopMode,
                        onCheckedChange = { vm.updateAiAdvancedSettings(advSettings.copy(browserDesktopMode = it)) }
                    )
                }
                Spacer(Modifier.height(6.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Tự động chuyển Model AI dự phòng khi model hiện tại lỗi", color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                        Text("Khi model đang chọn lỗi (404/429/5xx), tự dò sang model khỏe trong danh sách đã quét.", color = p.textSecondary, fontSize = 11.sp)
                    }
                    Switch(
                        checked = advSettings.autoFallbackEnabled,
                        onCheckedChange = { vm.updateAiAdvancedSettings(advSettings.copy(autoFallbackEnabled = it)) }
                    )
                }
                Spacer(Modifier.height(6.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Tự sao lưu cấu hình Router trước khi AI sửa", color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                        Text("Lưu bản backup trước khi chạy lệnh SSH/Autopilot để khôi phục nhanh.", color = p.textSecondary, fontSize = 11.sp)
                    }
                    Switch(
                        checked = advSettings.autoBackupBeforeRouterWrite,
                        onCheckedChange = { vm.updateAiAdvancedSettings(advSettings.copy(autoBackupBeforeRouterWrite = it)) }
                    )
                }

                HorizontalDivider(modifier = Modifier.padding(vertical = 10.dp), color = p.border)
                Text("Tùy chỉnh Tường lửa & Watchdog nhanh:", color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                Spacer(Modifier.height(6.dp))
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    VpnInspectionMode.entries.forEach { m ->
                        FilterChip(
                            selected = vpnMode == m,
                            onClick = { vm.setVpnModeAndNotify(m) },
                            label = { Text(m.labelVi, fontSize = 11.5.sp) }
                        )
                    }
                }
                Text("Ngưỡng cảnh báo rò rỉ dữ liệu WAN (DLP): ${dlpSlider.roundToInt()} MB", color = p.textSecondary, fontSize = 11.5.sp, modifier = Modifier.padding(top = 6.dp))
                Slider(
                    value = dlpSlider,
                    onValueChange = { dlpSlider = it },
                    onValueChangeFinished = { vm.repo.setDlpThresholdMb(dlpSlider.roundToInt()) },
                    valueRange = 5f..500f
                )
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        "Bật Watchdog giám sát chạy nền 24/7",
                        color = p.textPrimary,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 13.sp,
                        modifier = Modifier.weight(1f)
                    )
                    Spacer(Modifier.width(8.dp))
                    Switch(checked = watchdogRunning, onCheckedChange = { vm.toggleWatchdogService() })
                }
            }
        }

        // 2. VPS Cloud Sync & Online OTA (soc.tuannguyenminh.com)
        item(key = "vps_cloud_sync", contentType = "vps_cloud_sync") {
            HyperCard {
                Text("VPS Trung tâm & Cập nhật Online (OTA)", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                Text(
                    "Đồng bộ snapshot đã lọc mật khẩu lên soc.tuannguyenminh.com & kéo danh sách chặn (Policy). Token lưu mã hóa trong vps-sync.enc.",
                    color = p.textSecondary,
                    fontSize = 11.5.sp,
                    modifier = Modifier.padding(top = 3.dp)
                )
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = vpsUrl,
                    onValueChange = { vpsUrl = it; vpsDirty = true },
                    label = { Text("VPS HTTPS URL") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace, fontSize = 12.sp),
                    shape = RoundedCornerShape(14.dp)
                )
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = vpsToken,
                        onValueChange = { vpsToken = it; vpsDirty = true },
                        label = { Text("VPS Bearer Token") },
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.weight(0.62f),
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp)
                    )
                    OutlinedTextField(
                        value = vpsAgent,
                        onValueChange = { vpsAgent = it; vpsDirty = true },
                        label = { Text("Tên máy IT") },
                        modifier = Modifier.weight(0.38f),
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp)
                    )
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 6.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Tự đồng bộ định kỳ khi bật Watchdog", color = p.textSecondary, fontSize = 12.sp, modifier = Modifier.weight(1f))
                    Spacer(Modifier.width(8.dp))
                    Switch(checked = vpsAutoSync, onCheckedChange = { next ->
                        if (vm.saveVpsSettings(vpsUrl, vpsToken, vpsAgent, next)) {
                            vpsAutoSync = next
                            vpsDirty = false
                        }
                    })
                }
                Spacer(Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    HyperTonalButton(
                        text = "Test VPS",
                        icon = Icons.Rounded.Dns,
                        enabled = !vpsBusy,
                        modifier = Modifier.weight(1f),
                        onClick = { vm.testVpsHealth(vpsUrl, vpsToken, vpsAgent, vpsAutoSync) }
                    )
                    HyperTonalButton(
                        text = "Kéo Policy",
                        icon = Icons.Rounded.Download,
                        accentColor = HyperColors.HyperCyan,
                        enabled = !vpsBusy,
                        modifier = Modifier.weight(1f),
                        onClick = {
                            if (vm.saveVpsSettings(vpsUrl, vpsToken, vpsAgent, vpsAutoSync)) {
                                vpsDirty = false
                                vm.pullFirewallPolicyFromVps()
                            }
                        }
                    )
                }
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    HyperPrimaryButton(
                        text = "Đẩy Snapshot VPS",
                        icon = Icons.Rounded.CloudUpload,
                        enabled = !vpsBusy,
                        modifier = Modifier.weight(1f),
                        onClick = {
                            if (vm.saveVpsSettings(vpsUrl, vpsToken, vpsAgent, vpsAutoSync)) {
                                vpsDirty = false
                                vm.syncTelemetryToVpsNow()
                            }
                        }
                    )
                    HyperTonalButton(
                        text = "Kéo Fleet Bundle",
                        icon = Icons.Rounded.Hub,
                        accentColor = HyperColors.HyperIndigo,
                        enabled = !vpsBusy,
                        modifier = Modifier.weight(1f),
                        onClick = {
                            if (vm.saveVpsSettings(vpsUrl, vpsToken, vpsAgent, vpsAutoSync)) {
                                vpsDirty = false
                                vm.pullSyncBundleFromVps()
                            }
                        }
                    )
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 8.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        "Tự chặn Fleet IOC đồng thuận cao (opt-in)",
                        color = p.textSecondary,
                        fontSize = 12.sp,
                        modifier = Modifier.weight(1f)
                    )
                    Switch(
                        checked = autoBlockFleetIocs,
                        onCheckedChange = { vm.setAutoBlockFleetIocs(it) }
                    )
                }
                if (fleetIocs.isNotEmpty()) {
                    Spacer(Modifier.height(8.dp))
                    Text("Khuyến nghị IOC toàn đội (${fleetIocs.size}):", color = HyperColors.HyperAmber, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                    Spacer(Modifier.height(4.dp))
                    fleetIocs.take(5).forEach { ioc ->
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = p.surfaceSubtle,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 3.dp)
                        ) {
                            Row(
                                modifier = Modifier.padding(10.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(Modifier.weight(1f)) {
                                    Text("${ioc.type.labelVi}: ${ioc.value}", style = HyperType.codeMono, color = p.textPrimary, fontWeight = FontWeight.Bold)
                                    Text("${ioc.siteCount} chi nhánh ghi nhận • ${ioc.severity.labelVi}", color = p.textSecondary, fontSize = 11.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
                                }
                                Spacer(Modifier.width(8.dp))
                                if (ioc.blockedLocally) {
                                    HyperBadge("ĐÃ CHẶN", HyperColors.HyperEmerald)
                                } else {
                                    HyperTonalButton(
                                        text = "Chặn",
                                        compact = true,
                                        accentColor = HyperColors.HyperCrimson,
                                        onClick = { vm.approveFleetIocBlock(ioc.id) }
                                    )
                                }
                            }
                        }
                    }
                }
                if (vpsNote.isNotBlank() || vpsConfig.lastSyncStatus.isNotBlank()) {
                    Spacer(Modifier.height(6.dp))
                    Text(vpsNote.ifBlank { vpsConfig.lastSyncStatus }, color = HyperColors.HyperCyan, fontSize = 11.5.sp)
                }

                HorizontalDivider(modifier = Modifier.padding(vertical = 12.dp), color = p.border)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("Cập nhật Online (v${BuildConfig.VERSION_NAME})", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
                        Text(otaStatus, color = p.textSecondary, fontSize = 11.5.sp)
                    }
                    Spacer(Modifier.width(10.dp))
                    val pendingOta = otaUpdate
                    if (pendingOta != null) {
                        HyperPrimaryButton(
                            text = when {
                                otaDownloading && otaProgress >= 0f -> "${(otaProgress * 100).toInt()}%"
                                otaDownloading -> "Đang tải..."
                                else -> "Cài v${pendingOta.versionName}"
                            },
                            icon = Icons.Rounded.SystemUpdateAlt,
                            compact = true,
                            enabled = !otaBusy,
                            onClick = { vm.downloadAndInstallOta(onInstallApk) }
                        )
                    } else {
                        HyperTonalButton(
                            text = if (otaChecking) "Đang kiểm..." else "Kiểm tra OTA",
                            icon = Icons.Rounded.Update,
                            compact = true,
                            enabled = !otaBusy,
                            onClick = { vm.checkOtaUpdate(silent = false) }
                        )
                    }
                }
                if (otaDownloading) {
                    Spacer(Modifier.height(8.dp))
                    if (otaProgress < 0f) {
                        LinearProgressIndicator(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(5.dp)
                                .clip(RoundedCornerShape(50))
                        )
                    } else {
                        LinearProgressIndicator(
                            progress = { otaProgress.coerceIn(0f, 1f) },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(5.dp)
                                .clip(RoundedCornerShape(50))
                        )
                    }
                }
            }
        }

        // 3. App Hardening & Hardware Keystore Vault Card
        item(key = "keystore_vault_security", contentType = "keystore_vault_security") {
            HyperCard {
                Text("Kho Mã hóa & Bảo mật Ứng dụng", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                Spacer(Modifier.height(6.dp))
                Text(
                    text = vaultStatusSummary.ifBlank { "Đang kiểm tra trạng thái Android Keystore Vault..." },
                    color = if (vaultHealthWarning.isNotBlank()) HyperColors.HyperAmber else HyperColors.HyperEmerald,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp
                )
                if (vaultHealthWarning.isNotBlank()) {
                    Spacer(Modifier.height(10.dp))
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = HyperColors.HyperCrimson.copy(alpha = if (p.isDark) 0.16f else 0.08f),
                        border = BorderStroke(1.dp, HyperColors.HyperCrimson.copy(alpha = 0.45f)),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Icon(
                                    Icons.Rounded.WarningAmber,
                                    contentDescription = null,
                                    tint = HyperColors.HyperCrimson,
                                    modifier = Modifier.size(20.dp)
                                )
                                Text(
                                    "Keystore Vault đang ở trạng thái suy giảm",
                                    color = HyperColors.HyperCrimson,
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 13.sp
                                )
                            }
                            Text(
                                text = "Không thể giải mã an toàn một hoặc nhiều khóa lưu trữ ($vaultHealthWarning). Có thể khóa Android Keystore đã bị đặt lại sau khi đổi bảo mật thiết bị. Bạn có thể khởi tạo lại sạch Vault và nhập lại khóa.",
                                color = p.textSecondary,
                                fontSize = 11.5.sp,
                                lineHeight = 16.sp
                            )
                            HyperTonalButton(
                                text = "Đặt lại & Khởi tạo lại Vault",
                                icon = Icons.Rounded.RestartAlt,
                                accentColor = HyperColors.HyperCrimson,
                                compact = true,
                                modifier = Modifier.fillMaxWidth(),
                                onClick = { confirmWipeVault = true }
                            )
                        }
                    }
                }
                Spacer(Modifier.height(10.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("FLAG_SECURE (Chặn chụp / quay màn hình)", color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 13.5.sp)
                        Text("Chống lộ sơ đồ mạng, mật khẩu Router & API key qua ảnh chụp màn hình.", color = p.textSecondary, fontSize = 11.5.sp)
                    }
                    Spacer(Modifier.width(8.dp))
                    Switch(checked = flagSecure, onCheckedChange = { vm.repo.setFlagSecure(it) })
                }

                HorizontalDivider(modifier = Modifier.padding(vertical = 10.dp), color = p.border)

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("Khóa Vân tay / PIN khi mở Credential", color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 13.5.sp)
                        Text("Yêu cầu BiometricPrompt hoặc mã PIN máy trước khi hiện/xóa API Key & mật khẩu Router.", color = p.textSecondary, fontSize = 11.5.sp)
                    }
                    Spacer(Modifier.width(8.dp))
                    Switch(checked = bioLock, onCheckedChange = { wantEnable ->
                        val canAuthNow = canAuthenticateBiometricOrCredential(ctx)
                        when (BiometricGatePolicy.evaluateToggleTransition(bioLock, wantEnable, canAuthNow)) {
                            BiometricGatePolicy.LockToggleAction.ALLOW_ENABLE -> {
                                vm.repo.setBiometricLockEnabled(true)
                                vm.postToast("Đã bật Khóa Vân tay / PIN bảo vệ Kho Mã hóa")
                            }
                            BiometricGatePolicy.LockToggleAction.BLOCK_ENABLE_NO_AUTH -> {
                                vm.postToast("Thiết bị chưa thiết lập Khóa màn hình (PIN / Mật khẩu / Vân tay) trong Cài đặt Android — hãy cài trước khi bật.")
                            }
                            BiometricGatePolicy.LockToggleAction.ALLOW_DISABLE_DIRECT -> {
                                vm.repo.setBiometricLockEnabled(false)
                            }
                            BiometricGatePolicy.LockToggleAction.REQUIRE_BIOMETRIC_TO_DISABLE -> {
                                onRequestBiometricGate("Xác thực để tắt Khóa Vân tay / PIN bảo vệ Kho Mã hóa") {
                                    vm.repo.setBiometricLockEnabled(false)
                                }
                            }
                            BiometricGatePolicy.LockToggleAction.ALLOW_DESTRUCTIVE_RECOVERY -> {
                                confirmDestructiveBioRecovery = true
                            }
                        }
                    })
                }

                Spacer(Modifier.height(12.dp))
                HyperOutlineButton(
                    text = "Xóa toàn bộ Credential (AI Key & Router Vault)",
                    icon = Icons.Rounded.DeleteForever,
                    accentColor = HyperColors.HyperCrimson,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = { confirmWipeVault = true }
                )
            }
        }
    }

    if (confirmDestructiveBioRecovery) {
        AlertDialog(
            onDismissRequest = { confirmDestructiveBioRecovery = false },
            title = { Text("Xóa Vault & Mở khóa", fontWeight = FontWeight.Bold) },
            text = {
                Text(
                    "Khóa màn hình / sinh trắc học trên thiết bị đã bị gỡ bỏ trong khi Khóa bảo vệ Vault đang bật. " +
                        "Để đảm bảo bí mật không bị lộ mà vẫn không khóa vĩnh viễn ứng dụng, xác nhận thao tác này sẽ xóa toàn bộ AI API Key, VPS Token và mật khẩu Router trong Vault rồi tắt Khóa bảo mật."
                )
            },
            confirmButton = {
                HyperPrimaryButton(
                    text = "Xóa Vault & Mở khóa",
                    accentColor = HyperColors.HyperCrimson,
                    compact = true,
                    onClick = {
                        confirmDestructiveBioRecovery = false
                        vm.wipeAllEncryptedCredentials()
                        vm.repo.setBiometricLockEnabled(false)
                        providerDraft = AiProviderDraft()
                        providerDirty = false
                        hubDraft = vm.aiHubConfig.value
                        hubDirty = false
                        vpsToken = ""
                        vpsDirty = false
                        vm.postToast("Đã xóa sạch Credential trong Vault và tắt Khóa bảo mật")
                    }
                )
            },
            dismissButton = {
                TextButton(onClick = { confirmDestructiveBioRecovery = false }) { Text("Hủy") }
            }
        )
    }

    if (confirmWipeVault) {
        AlertDialog(
            onDismissRequest = { confirmWipeVault = false },
            title = { Text("Xóa vĩnh viễn Kho Mã hóa?") },
            text = {
                Text("Thao tác này sẽ xóa toàn bộ AI API Key, VPS Token, tài khoản Router và mật khẩu SSH/Camera đang lưu trong Android Keystore. Không thể hoàn tác.")
            },
            confirmButton = {
                HyperPrimaryButton(
                    text = "Xóa vĩnh viễn",
                    accentColor = HyperColors.HyperCrimson,
                    compact = true,
                    onClick = {
                        confirmWipeVault = false
                        val doWipe = {
                            vm.wipeAllEncryptedCredentials()
                            providerDraft = AiProviderDraft()
                            providerDirty = false
                            hubDraft = vm.aiHubConfig.value
                            hubDirty = false
                            vpsToken = ""
                            vpsDirty = false
                        }
                        if (bioLock && canAuthenticateBiometricOrCredential(ctx)) {
                            onRequestBiometricGate("Xác thực để xóa toàn bộ Credential mã hóa", doWipe)
                        } else {
                            doWipe()
                            if (bioLock) vm.repo.setBiometricLockEnabled(false)
                        }
                    }
                )
            },
            dismissButton = {
                TextButton(onClick = { confirmWipeVault = false }) { Text("Hủy") }
            }
        )
    }
}
