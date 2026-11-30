package com.lanwan.sentinel.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.lanwan.sentinel.BuildConfig
import com.lanwan.sentinel.model.AiAnalysisMode
import com.lanwan.sentinel.model.AiProviderConfig
import com.lanwan.sentinel.model.VpsSyncConfig
import com.lanwan.sentinel.ui.MainViewModel
import java.io.File
import com.lanwan.sentinel.ui.components.*
import com.lanwan.sentinel.ui.theme.HyperColors
import com.lanwan.sentinel.ui.theme.LocalHyperPalette

@Composable
fun AiAdvisorScreen(
    vm: MainViewModel,
    onRequestBiometricGate: (reason: String, onAuthenticated: () -> Unit) -> Unit,
    onInstallApk: (File) -> Unit
) {
    var subTab by remember { mutableIntStateOf(0) }

    Column(modifier = Modifier.fillMaxSize()) {
        Box(modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) {
            HyperSegmentedTabs(
                tabs = listOf("AI Phân tích Mạng", "API Key • VPS • OTA"),
                selectedIndex = subTab,
                onSelect = { subTab = it }
            )
        }

        when (subTab) {
            0 -> AiAnalysisChatTab(vm = vm, onGoSettings = { subTab = 1 })
            1 -> AiSettingsAndVaultTab(vm = vm, onRequestBiometricGate = onRequestBiometricGate, onInstallApk = onInstallApk)
        }
    }
}

@Composable
private fun AiAnalysisChatTab(
    vm: MainViewModel,
    onGoSettings: () -> Unit
) {
    val p = LocalHyperPalette.current
    val aiConfig by vm.repo.aiConfig.collectAsState()
    val aiMessages by vm.repo.aiMessages.collectAsState()
    val aiBusy by vm.aiBusy.collectAsState()
    val statusNote by vm.aiStatusNote.collectAsState()
    val devices by vm.repo.devices.collectAsState()
    val wifiScan by vm.repo.wifiScan.collectAsState()
    val alerts by vm.repo.alerts.collectAsState()
    val mtRest by vm.mikrotikRestState.collectAsState()

    var selectedMode by remember { mutableStateOf(AiAnalysisMode.SOC_DIAGNOSIS) }
    var customQuestion by remember { mutableStateOf("") }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // Provider & Snapshot Readiness Card
        item {
            HyperCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Chuyên gia AI SOC (OpenAI-Compatible)", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                        Text(
                            text = if (aiConfig.isConfigured) {
                                "${aiConfig.baseUrl} • Model: ${aiConfig.selectedModel.ifBlank { "Chưa chọn" }}"
                            } else {
                                "URL sẵn sàng: ${aiConfig.baseUrl} — hãy nhập API Key để kích hoạt"
                            },
                            color = p.textSecondary,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp
                        )
                    }
                    HyperBadge(
                        text = if (aiConfig.isConfigured) "Sẵn sàng" else "Chưa có Key",
                        color = if (aiConfig.isConfigured) HyperColors.HyperEmerald else HyperColors.HyperAmber
                    )
                }

                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    HyperBadge("${devices.size} Thiết bị", HyperColors.HyperBlue)
                    HyperBadge("${wifiScan.accessPoints.size} Wi-Fi AP", HyperColors.HyperCyan)
                    HyperBadge("${alerts.size} Cảnh báo IDS", if (alerts.isNotEmpty()) HyperColors.HyperCrimson else HyperColors.HyperEmerald)
                    val restSnap = mtRest
                    if (restSnap != null && restSnap.error == null) {
                        HyperBadge("Có Log RouterOS", HyperColors.HyperIndigo)
                    }
                }

                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(HyperColors.HyperBlue.copy(alpha = 0.08f))
                        .padding(10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(Icons.Rounded.PrivacyTip, null, tint = HyperColors.HyperBlue, modifier = Modifier.size(18.dp))
                    Text(
                        text = "Bảo mật: Snapshot giữ cục bộ trên máy. Toàn bộ mật khẩu Router/SSH/Camera & API key được lọc bỏ trước khi gửi — chỉ gửi khi bạn bấm Phân tích.",
                        color = p.textSecondary,
                        fontSize = 11.sp,
                        lineHeight = 15.sp
                    )
                }

                if (!aiConfig.isConfigured) {
                    Spacer(Modifier.height(8.dp))
                    FilledTonalButton(
                        onClick = onGoSettings,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(14.dp)
                    ) {
                        Icon(Icons.Rounded.Key, null, Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Nhập API Key & Quét Model từ 9r.nobihome.vn/v1")
                    }
                }
            }
        }

        // Mode selector + Custom IT Question + Trigger button
        item {
            HyperCard {
                Text("Chọn chế độ phân tích chuyên sâu:", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 14.sp)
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
                    label = { Text("Câu hỏi thêm cho AI (tùy chọn)") },
                    placeholder = { Text("VD: Kiểm tra giúp mình các cổng nguy hiểm trên Camera & đề xuất rule MikroTik tách VLAN") },
                    maxLines = 3,
                    shape = RoundedCornerShape(14.dp)
                )
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = {
                            vm.runAiNetworkAnalysis(selectedMode, customQuestion)
                            customQuestion = ""
                        },
                        enabled = !aiBusy && aiConfig.isConfigured,
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(16.dp)
                    ) {
                        Icon(Icons.Rounded.AutoAwesome, null, Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(if (aiBusy) "AI đang phân tích..." else "Phân tích Snapshot ngay")
                    }
                    if (aiMessages.isNotEmpty()) {
                        FilledTonalIconButton(onClick = { vm.repo.clearAiMessages() }) {
                            Icon(Icons.Rounded.DeleteSweep, "Xóa hội thoại")
                        }
                    }
                }
                if (aiBusy) {
                    Spacer(Modifier.height(8.dp))
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(50)))
                }
                if (statusNote.isNotBlank()) {
                    Spacer(Modifier.height(6.dp))
                    Text(statusNote, color = p.textMuted, fontSize = 11.5.sp)
                }
            }
        }

        // AI Responses & History
        if (aiMessages.isEmpty()) {
            item {
                HyperCard(padding = 18.dp) {
                    Text("Chưa có báo cáo AI nào", color = p.textPrimary, fontWeight = FontWeight.SemiBold)
                    Text(
                        "Hãy quét LAN / Wi-Fi / đọc RouterOS trước để Snapshot có đủ dữ liệu thực tế, sau đó bấm 'Phân tích Snapshot ngay' để AI chỉ rõ nguyên nhân, bất thường và bước kiểm tra an toàn.",
                        color = p.textSecondary,
                        fontSize = 12.sp,
                        modifier = Modifier.padding(top = 4.dp)
                    )
                }
            }
        } else {
            items(aiMessages.reversed(), key = { it.id }) { msg ->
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
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                            HyperBadge(
                                text = if (isUser) "IT Admin" else "AI SOC",
                                color = if (isUser) HyperColors.HyperIndigo else HyperColors.HyperBlue
                            )
                            if (msg.modeLabel.isNotBlank()) {
                                Text(msg.modeLabel, color = p.textMuted, fontSize = 10.5.sp)
                            }
                        }
                        Text(formatTimestamp(msg.timestampMs), color = p.textMuted, fontFamily = FontFamily.Monospace, fontSize = 10.5.sp)
                    }
                    if (msg.modelUsed.isNotBlank()) {
                        Text("Model: ${msg.modelUsed}", color = HyperColors.HyperCyan, fontFamily = FontFamily.Monospace, fontSize = 10.5.sp, modifier = Modifier.padding(top = 3.dp))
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
                    if (msg.suggestedRules.isNotEmpty()) {
                        Spacer(Modifier.height(10.dp))
                        Text("Đề xuất luật tường lửa từ AI (Bấm để duyệt áp dụng ngay):", color = HyperColors.HyperCrimson, fontWeight = FontWeight.Bold, fontSize = 11.5.sp)
                        Spacer(Modifier.height(5.dp))
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            msg.suggestedRules.forEach { rule ->
                                FilledTonalButton(
                                    onClick = {
                                        vm.repo.addFirewallRule(rule.type, rule.value, "[AI SOC] ${rule.reason}")
                                        vm.postToast("Đã áp dụng luật ${rule.type.labelVi}: ${rule.value}")
                                    },
                                    modifier = Modifier.fillMaxWidth(),
                                    shape = RoundedCornerShape(12.dp)
                                ) {
                                    Icon(Icons.Rounded.GppGood, null, Modifier.size(16.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text("Chặn ${rule.value} (${rule.reason.take(36)})", fontSize = 11.5.sp)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun AiSettingsAndVaultTab(
    vm: MainViewModel,
    onRequestBiometricGate: (reason: String, onAuthenticated: () -> Unit) -> Unit,
    onInstallApk: (File) -> Unit
) {
    val p = LocalHyperPalette.current
    val aiConfig by vm.repo.aiConfig.collectAsState()
    val aiBusy by vm.aiBusy.collectAsState()
    val statusNote by vm.aiStatusNote.collectAsState()
    val flagSecure by vm.repo.flagSecureEnabled.collectAsState()
    val bioLock by vm.repo.biometricLockEnabled.collectAsState()
    val vpsConfig by vm.repo.vpsConfig.collectAsState()
    val vpsBusy by vm.vpsBusy.collectAsState()
    val vpsNote by vm.vpsStatusNote.collectAsState()
    val otaUpdate by vm.otaUpdateInfo.collectAsState()
    val otaStatus by vm.otaStatus.collectAsState()
    val otaBusy by vm.otaBusy.collectAsState()
    val otaProgress by vm.otaDownloadProgress.collectAsState()

    var baseUrl by remember(aiConfig.baseUrl) { mutableStateOf(aiConfig.baseUrl.ifBlank { AiProviderConfig.DEFAULT_AI_BASE_URL }) }
    var apiKey by remember(aiConfig.apiKey) { mutableStateOf(aiConfig.apiKey) }
    var selectedModel by remember(aiConfig.selectedModel) { mutableStateOf(aiConfig.selectedModel) }
    var revealKey by remember { mutableStateOf(false) }

    var vpsUrl by remember(vpsConfig.baseUrl) { mutableStateOf(vpsConfig.baseUrl.ifBlank { VpsSyncConfig.DEFAULT_VPS_URL }) }
    var vpsToken by remember(vpsConfig.apiToken) { mutableStateOf(vpsConfig.apiToken) }
    var vpsAgent by remember(vpsConfig.agentName) { mutableStateOf(vpsConfig.agentName) }
    var vpsAutoSync by remember(vpsConfig.autoSyncOnWatchdog) { mutableStateOf(vpsConfig.autoSyncOnWatchdog) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // 1. OpenAI-Compatible Provider Config (Pre-filled https://9r.nobihome.vn/v1)
        item {
            HyperCard {
                Text("Cấu hình API AI (OpenAI-Compatible HTTPS)", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                Text(
                    "URL điền sẵn https://9r.nobihome.vn/v1 — hỗ trợ quét danh sách model trực tiếp từ /models. Key mã hóa cục bộ AES-256-GCM, không nhúng trong APK, không ghi log.",
                    color = p.textSecondary,
                    fontSize = 11.5.sp,
                    modifier = Modifier.padding(top = 3.dp)
                )
                Spacer(Modifier.height(10.dp))

                OutlinedTextField(
                    value = baseUrl,
                    onValueChange = { baseUrl = it },
                    label = { Text("API Base URL (Bắt buộc HTTPS)") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace, fontSize = 12.5.sp),
                    shape = RoundedCornerShape(14.dp)
                )
                Spacer(Modifier.height(8.dp))

                OutlinedTextField(
                    value = apiKey,
                    onValueChange = { apiKey = it },
                    label = { Text("Bearer API Key") },
                    placeholder = { Text("sk-...") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    visualTransformation = if (revealKey) VisualTransformation.None else PasswordVisualTransformation(),
                    trailingIcon = {
                        IconButton(onClick = {
                            if (!revealKey && bioLock) {
                                onRequestBiometricGate("Xác thực để hiển thị API Key") { revealKey = true }
                            } else {
                                revealKey = !revealKey
                            }
                        }) {
                            Icon(if (revealKey) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility, "Hiện/ẩn key")
                        }
                    },
                    shape = RoundedCornerShape(14.dp)
                )
                Spacer(Modifier.height(8.dp))

                // Scan Models button + Model input
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    OutlinedTextField(
                        value = selectedModel,
                        onValueChange = { selectedModel = it },
                        label = { Text("Model AI đang chọn") },
                        placeholder = { Text("Bấm 'Quét Model' ->") },
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                        textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace, fontSize = 12.sp),
                        shape = RoundedCornerShape(14.dp)
                    )
                    FilledTonalButton(
                        onClick = { vm.scanAiModelsFromApi(baseUrl, apiKey) },
                        enabled = !aiBusy,
                        shape = RoundedCornerShape(14.dp)
                    ) {
                        Icon(Icons.Rounded.Refresh, null, Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Quét Model", fontSize = 12.sp)
                    }
                }

                // Discovered models from GET /models
                if (aiConfig.availableModels.isNotEmpty()) {
                    Spacer(Modifier.height(8.dp))
                    Text("Danh sách Model quét từ API (${aiConfig.availableModels.size}):", color = p.textSecondary, fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold)
                    Spacer(Modifier.height(4.dp))
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        aiConfig.availableModels.forEach { m ->
                            FilterChip(
                                selected = selectedModel == m,
                                onClick = {
                                    selectedModel = m
                                    vm.saveAiProviderSettings(baseUrl, apiKey, m)
                                },
                                label = { Text(m, fontFamily = FontFamily.Monospace, fontSize = 11.sp) }
                            )
                        }
                    }
                }

                Spacer(Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = { vm.saveAiProviderSettings(baseUrl, apiKey, selectedModel) },
                        enabled = !aiBusy,
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(14.dp)
                    ) {
                        Icon(Icons.Rounded.Save, null, Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Lưu Keystore", fontSize = 12.5.sp)
                    }
                    FilledTonalButton(
                        onClick = { vm.testAiProvider(baseUrl, apiKey, selectedModel) },
                        enabled = !aiBusy,
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(14.dp)
                    ) {
                        Icon(Icons.Rounded.NetworkCheck, null, Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Test AI API", fontSize = 12.5.sp)
                    }
                }

                Spacer(Modifier.height(6.dp))
                Text("Trạng thái test gần nhất: ${aiConfig.lastTestStatus}", color = HyperColors.HyperBlue, fontSize = 11.5.sp, fontWeight = FontWeight.Medium)
                if (statusNote.isNotBlank()) {
                    Text(statusNote, color = p.textSecondary, fontSize = 11.5.sp, modifier = Modifier.padding(top = 3.dp))
                }
            }
        }

        // 2. VPS Cloud Sync (soc.tuannguyenminh.com)
        item {
            HyperCard {
                Text("Đồng bộ VPS Trung tâm (soc.tuannguyenminh.com)", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                Text(
                    "Đẩy snapshot đã ẩn mật khẩu lên VPS của anh để lưu lịch sử đa chi nhánh & kéo danh sách chặn (Policy) về máy. Token mã hóa AES-256-GCM trong vps-sync.enc.",
                    color = p.textSecondary,
                    fontSize = 11.5.sp,
                    modifier = Modifier.padding(top = 3.dp)
                )
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = vpsUrl,
                    onValueChange = { vpsUrl = it },
                    label = { Text("VPS HTTPS URL") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace, fontSize = 12.sp),
                    shape = RoundedCornerShape(14.dp)
                )
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = vpsToken,
                        onValueChange = { vpsToken = it },
                        label = { Text("VPS Bearer Token") },
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp)
                    )
                    OutlinedTextField(
                        value = vpsAgent,
                        onValueChange = { vpsAgent = it },
                        label = { Text("Tên máy IT") },
                        modifier = Modifier.width(126.dp),
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp)
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth().padding(top = 6.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Tự đồng bộ định kỳ khi bật Watchdog", color = p.textSecondary, fontSize = 12.sp)
                    Switch(checked = vpsAutoSync, onCheckedChange = {
                        vpsAutoSync = it
                        vm.saveVpsSettings(vpsUrl, vpsToken, vpsAgent, it)
                    })
                }
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    FilledTonalButton(
                        onClick = { vm.testVpsHealth(vpsUrl, vpsToken, vpsAgent, vpsAutoSync) },
                        enabled = !vpsBusy,
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(12.dp)
                    ) { Text("Test VPS", fontSize = 11.5.sp) }
                    Button(
                        onClick = {
                            if (vm.saveVpsSettings(vpsUrl, vpsToken, vpsAgent, vpsAutoSync)) vm.syncTelemetryToVpsNow()
                        },
                        enabled = !vpsBusy,
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(12.dp)
                    ) { Text("Đẩy Snapshot", fontSize = 11.5.sp) }
                    FilledTonalButton(
                        onClick = {
                            if (vm.saveVpsSettings(vpsUrl, vpsToken, vpsAgent, vpsAutoSync)) vm.pullFirewallPolicyFromVps()
                        },
                        enabled = !vpsBusy,
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(12.dp)
                    ) { Text("Kéo Policy", fontSize = 11.5.sp) }
                }
                if (vpsNote.isNotBlank() || vpsConfig.lastSyncStatus.isNotBlank()) {
                    Spacer(Modifier.height(6.dp))
                    Text(vpsNote.ifBlank { vpsConfig.lastSyncStatus }, color = HyperColors.HyperCyan, fontSize = 11.5.sp)
                }

                HorizontalDivider(modifier = Modifier.padding(vertical = 10.dp), color = p.border)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("Cập nhật Online (OTA • v${BuildConfig.VERSION_NAME})", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
                        Text(otaStatus, color = p.textSecondary, fontSize = 11.5.sp)
                    }
                    Spacer(Modifier.width(8.dp))
                    val pendingOta = otaUpdate
                    if (pendingOta != null) {
                        Button(
                            onClick = { vm.downloadAndInstallOta(onInstallApk) },
                            enabled = !otaBusy,
                            shape = RoundedCornerShape(12.dp)
                        ) {
                            Text(if (otaBusy) "${(otaProgress * 100).toInt()}%" else "Cài v${pendingOta.versionName}", fontSize = 11.5.sp)
                        }
                    } else {
                        FilledTonalButton(
                            onClick = { vm.checkOtaUpdate(silent = false) },
                            enabled = !otaBusy,
                            shape = RoundedCornerShape(12.dp)
                        ) {
                            Text(if (otaBusy) "..." else "Kiểm tra OTA", fontSize = 11.5.sp)
                        }
                    }
                }
                if (otaBusy && otaProgress > 0f) {
                    Spacer(Modifier.height(6.dp))
                    LinearProgressIndicator(progress = { otaProgress }, modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(50)))
                }
            }
        }

        // 3. App Hardening & Hardware Keystore Vault Card
        item {
            HyperCard {
                Text("Kho Mã hóa & Bảo mật Ứng dụng", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                Spacer(Modifier.height(6.dp))
                Text(vm.repo.vault.vaultStatusSummary(), color = HyperColors.HyperEmerald, fontFamily = FontFamily.Monospace, fontSize = 11.sp)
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
                    Switch(checked = bioLock, onCheckedChange = { vm.repo.setBiometricLock(it) })
                }

                Spacer(Modifier.height(12.dp))
                OutlinedButton(
                    onClick = {
                        val doWipe = {
                            vm.wipeAllEncryptedCredentials()
                            apiKey = ""
                            selectedModel = ""
                        }
                        if (bioLock) {
                            onRequestBiometricGate("Xác thực để xóa toàn bộ Credential mã hóa", doWipe)
                        } else {
                            doWipe()
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = HyperColors.HyperCrimson),
                    shape = RoundedCornerShape(14.dp)
                ) {
                    Icon(Icons.Rounded.DeleteForever, null, Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Xóa toàn bộ Credential (AI Key & Router Vault)")
                }
            }
        }
    }
}
