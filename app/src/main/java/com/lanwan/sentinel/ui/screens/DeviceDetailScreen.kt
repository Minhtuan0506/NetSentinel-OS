package com.lanwan.sentinel.ui.screens

import android.annotation.SuppressLint
import android.graphics.BitmapFactory
import android.net.http.SslError
import android.webkit.SslErrorHandler
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import com.lanwan.sentinel.engine.dpi.PacketCodec
import com.lanwan.sentinel.engine.lan.PortVulnerabilityScanner
import com.lanwan.sentinel.engine.mgmt.SnmpClient
import com.lanwan.sentinel.engine.mgmt.SshClientManager
import com.lanwan.sentinel.model.DeviceCategory
import com.lanwan.sentinel.model.NetworkDevice
import com.lanwan.sentinel.model.RuleType
import com.lanwan.sentinel.ui.MainViewModel
import com.lanwan.sentinel.ui.components.*
import com.lanwan.sentinel.ui.theme.HyperColors
import com.lanwan.sentinel.ui.theme.LocalHyperPalette
import java.net.URL

@Composable
fun DeviceDetailScreen(
    deviceIp: String,
    vm: MainViewModel,
    onBack: () -> Unit,
    onDiagnoseWithAi: (NetworkDevice) -> Unit,
    onOpenInAiBrowser: (String) -> Unit = {}
) {
    val p = LocalHyperPalette.current
    val devices by vm.repo.devices.collectAsState()
    val credentialsMap by vm.repo.credentials.collectAsState()
    val activeProfileId by vm.repo.activeProfileId.collectAsState()
    val device = devices.firstOrNull { it.ip == deviceIp }
    val creds = remember(deviceIp, credentialsMap, activeProfileId) { vm.repo.getDeviceCredentials(deviceIp) }

    var activeTab by remember { mutableIntStateOf(0) }
    val tabs = listOf("Cổng/Audit", "Web Admin", "MikroTik", "SSH", "Backup/Diff", "SNMP", "Camera")

    if (device == null) {
        Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Text("Không tìm thấy thiết bị $deviceIp", color = p.textPrimary)
                Spacer(Modifier.height(10.dp))
                HyperPrimaryButton(text = "Quay lại", onClick = onBack)
            }
        }
        return
    }

    var customName by remember(device.ip) { mutableStateOf(device.customLabel) }
    var showEditName by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(p.background)
            .statusBarsPadding()
            .navigationBarsPadding()
            .imePadding()
    ) {
        // HyperOS 4 Top Bar
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                IconButton(onClick = onBack) {
                    Icon(Icons.AutoMirrored.Rounded.ArrowBack, "Quay lại", tint = p.textPrimary)
                }
                Column {
                    Text(device.displayName, color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 17.sp, maxLines = 1)
                    Text("${device.ip} • ${device.mac.ifBlank { "MAC N/A" }} • ${device.vendor}", color = p.textSecondary, fontFamily = FontFamily.Monospace, fontSize = 11.sp, maxLines = 1)
                }
            }
            IconButton(onClick = {
                customName = device.customLabel
                showEditName = true
            }) {
                Icon(Icons.Rounded.Edit, "Đổi tên", tint = HyperColors.HyperBlue)
            }
        }

        // Quick Actions Strip: Trust, WoL, Block IP
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 4.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            FilterChip(
                selected = device.isTrusted,
                onClick = { vm.repo.setDeviceTrusted(device.ip, !device.isTrusted) },
                label = { Text(if (device.isTrusted) "Đã cấp phép (Tin cậy)" else "Đánh dấu Tin cậy", fontSize = 12.sp) },
                leadingIcon = { Icon(if (device.isTrusted) Icons.Rounded.Verified else Icons.Rounded.GppMaybe, null, Modifier.size(16.dp)) }
            )
            if (device.mac.isNotBlank()) {
                AssistChip(
                    onClick = { vm.sendWakeOnLan(device.mac) },
                    label = { Text("Wake-on-LAN", fontSize = 12.sp) },
                    leadingIcon = { Icon(Icons.Rounded.PowerSettingsNew, null, Modifier.size(16.dp)) }
                )
            }
            AssistChip(
                onClick = {
                    val pPort = device.webAdminPort ?: 80
                    val scheme = if (pPort == 443 || pPort == 8443 || pPort == 8006 || pPort == 5001) "https" else "http"
                    val suffix = if (pPort == 80 || pPort == 443) "" else ":$pPort"
                    onOpenInAiBrowser("$scheme://${device.ip}$suffix")
                },
                label = { Text("Trình duyệt AI", fontSize = 12.sp, color = HyperColors.HyperBlue) },
                leadingIcon = { Icon(Icons.Rounded.Language, null, tint = HyperColors.HyperBlue, modifier = Modifier.size(16.dp)) }
            )
            AssistChip(
                onClick = {
                    vm.repo.addFirewallRule(RuleType.BLOCK_IP, device.ip, "Chặn thiết bị ${device.displayName}")
                    vm.postToast("Đã thêm luật chặn IP ${device.ip} vào tường lửa DPI")
                },
                label = { Text("Chặn IP (Firewall)", fontSize = 12.sp, color = HyperColors.HyperCrimson) },
                leadingIcon = { Icon(Icons.Rounded.Block, null, tint = HyperColors.HyperCrimson, modifier = Modifier.size(16.dp)) }
            )
        }

        // Scrollable HyperOS 4 Sub-Tab Pills
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 6.dp),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            tabs.forEachIndexed { idx, label ->
                val selected = idx == activeTab
                Surface(
                    onClick = { activeTab = idx },
                    shape = RoundedCornerShape(50),
                    color = if (selected) HyperColors.HyperBlue else p.surface,
                    border = if (selected) null else androidx.compose.foundation.BorderStroke(1.dp, p.border)
                ) {
                    Text(
                        text = label,
                        color = if (selected) Color.White else p.textPrimary,
                        fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                        fontSize = 12.5.sp,
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp)
                    )
                }
            }
        }

        // Tab Body
        Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
            when (activeTab) {
                0 -> DeviceAuditPortsTab(device.ip, vm, onDiagnoseWithAi)
                1 -> DeviceWebAdminTab(device.ip, device.webAdminPort ?: 80, onToast = { vm.postToast(it) })
                2 -> DeviceMikroTikTab(device.ip, creds, vm)
                3 -> DeviceSshTab(device.ip, creds, vm)
                4 -> DeviceBackupDiffTab(device.ip, device.displayName, vm)
                5 -> DeviceSnmpTab(device.ip, creds, vm)
                6 -> DeviceOnvifCameraTab(device.ip, creds, vm)
            }
        }
    }

    if (showEditName) {
        var selectedCat by remember(device.ip, showEditName) { mutableStateOf(device.category) }
        AlertDialog(
            onDismissRequest = { showEditName = false },
            title = { Text("Gán nhãn & Phân loại Thiết bị") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = customName,
                        onValueChange = { customName = it },
                        label = { Text("Tên quản trị hiển thị") },
                        singleLine = true
                    )
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        DeviceCategory.entries.forEach { cat ->
                            FilterChip(
                                selected = selectedCat == cat,
                                onClick = { selectedCat = cat },
                                label = { Text(cat.labelVi, fontSize = 11.sp) }
                            )
                        }
                    }
                }
            },
            confirmButton = {
                HyperPrimaryButton(
                    text = "Lưu",
                    compact = true,
                    onClick = {
                        vm.repo.setDeviceLabel(device.ip, customName, selectedCat)
                        showEditName = false
                    }
                )
            },
            dismissButton = {
                TextButton(onClick = { showEditName = false }) { Text("Hủy") }
            }
        )
    }
}

@Composable
private fun DeviceAuditPortsTab(
    ip: String,
    vm: MainViewModel,
    onDiagnoseWithAi: (NetworkDevice) -> Unit
) {
    val p = LocalHyperPalette.current
    val devices by vm.repo.devices.collectAsState()
    val device = devices.firstOrNull { it.ip == ip } ?: return
    val scanning by vm.isScanningPorts.collectAsState()
    val progress by vm.portScanProgress.collectAsState()
    val aiBusy by vm.aiBusy.collectAsState()
    val hostAuditBusy by vm.hostAuditBusy.collectAsState()
    val hostAuditMap by vm.hostAuditFindings.collectAsState()
    val hostExploits = hostAuditMap[ip].orEmpty()
    var profile by remember { mutableStateOf(PortVulnerabilityScanner.ScanProfile.ENTERPRISE_TOP) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // Deep Observed Identity & 1-Tap AI Root-Cause Fix Card
        item {
            HyperCard {
                Text("Hồ sơ Nhận diện Sâu & Chẩn đoán AI", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
                Spacer(Modifier.height(6.dp))
                Text("Tên: ${device.displayName} • Hãng: ${device.vendor}", color = p.textPrimary, fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold)
                if (device.modelName.isNotBlank() || device.osHint.isNotBlank()) {
                    Text(
                        "Model: ${device.modelName.ifBlank { "—" }} • OS/FW: ${device.osHint.ifBlank { "—" }}",
                        color = HyperColors.HyperBlue,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.5.sp,
                        modifier = Modifier.padding(top = 2.dp)
                    )
                }
                if (device.fingerprintSource.isNotBlank()) {
                    Text("Nguồn nhận diện: ${device.fingerprintSource}", color = p.textSecondary, fontSize = 11.sp, modifier = Modifier.padding(top = 2.dp))
                }
                Spacer(Modifier.height(10.dp))
                HyperPrimaryButton(
                    text = if (aiBusy) "AI đang phân tích..." else "AI Chẩn đoán sâu & Hướng dẫn Fix thiết bị này",
                    icon = Icons.Rounded.AutoAwesome,
                    accentColor = HyperColors.HyperIndigo,
                    enabled = !aiBusy,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = { onDiagnoseWithAi(device) }
                )
                Spacer(Modifier.height(8.dp))
                HyperTonalButton(
                    text = if (hostAuditBusy) "Đang kiểm chứng 12 giao thức..." else "Kiểm toán Lỗ hổng Thực chiến (ADB/SMB/RTSP/TLS)",
                    icon = Icons.Rounded.GppBad,
                    accentColor = HyperColors.HyperCrimson,
                    compact = true,
                    enabled = !hostAuditBusy,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = { vm.auditSingleHostDeep(ip) }
                )
            }
        }

        if (hostExploits.isNotEmpty()) {
            item {
                HyperCard(padding = 14.dp) {
                    Text("Lỗ hổng Đã Xác Minh Qua Gói Tin Thực (${hostExploits.size})", color = HyperColors.HyperCrimson, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                    Spacer(Modifier.height(6.dp))
                    hostExploits.forEach { f ->
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 4.dp)
                                .clip(RoundedCornerShape(10.dp))
                                .background(p.surfaceSubtle)
                                .padding(10.dp)
                        ) {
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                                HyperBadge("${f.severity.name} ${f.cvssScore}", riskColor(f.severity))
                                Text(":${f.port}/${f.protocol}", color = p.textSecondary, fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                            }
                            Spacer(Modifier.height(4.dp))
                            Text(f.title, color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 12.5.sp)
                            if (f.wireProof.isNotBlank()) {
                                Text("Bằng chứng: ${f.wireProof}", color = p.textSecondary, fontFamily = FontFamily.Monospace, fontSize = 10.5.sp, modifier = Modifier.padding(top = 2.dp))
                            }
                            if (f.remediation.isNotBlank()) {
                                Text("Khắc phục: ${f.remediation}", color = HyperColors.HyperBlue, fontSize = 11.5.sp, modifier = Modifier.padding(top = 2.dp))
                            }
                        }
                    }
                }
            }
        }

        if (device.detectedFaults.isNotEmpty()) {
            item {
                HyperCard(padding = 14.dp) {
                    Text("Lỗi thực tế phát hiện trực tiếp (${device.detectedFaults.size})", color = HyperColors.HyperCrimson, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                    Spacer(Modifier.height(6.dp))
                    device.detectedFaults.forEach { f ->
                        Text("• $f", color = p.textPrimary, fontSize = 12.sp, modifier = Modifier.padding(vertical = 2.dp))
                    }
                }
            }
        }

        item {
            HyperCard {
                Text("Quét Cổng sâu & Đánh giá Lỗ hổng (Banner Grabbing)", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    PortVulnerabilityScanner.ScanProfile.entries.forEach { prof ->
                        FilterChip(
                            selected = profile == prof,
                            onClick = { profile = prof },
                            label = { Text(prof.labelVi, fontSize = 11.5.sp) }
                        )
                    }
                }
                Spacer(Modifier.height(10.dp))
                HyperPrimaryButton(
                    text = if (scanning) "Đang quét cổng ${(progress * 100).toInt()}%..." else "Chạy Audit Cổng & Banner",
                    icon = Icons.Rounded.Security,
                    enabled = !scanning,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = { vm.deepScanDevicePorts(ip, profile) }
                )
                if (scanning) {
                    Spacer(Modifier.height(8.dp))
                    LinearProgressIndicator(progress = { progress }, modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(50)))
                }
            }
        }

        if (device.discoveredServices.isNotEmpty()) {
            item {
                HyperCard(padding = 14.dp) {
                    Text("Dịch vụ phát hiện (SSDP / ONVIF / NetBIOS)", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
                    Spacer(Modifier.height(6.dp))
                    device.discoveredServices.forEach { svc ->
                        Text("• $svc", color = p.textSecondary, fontFamily = FontFamily.Monospace, fontSize = 11.5.sp)
                    }
                }
            }
        }

        if (device.riskReasons.isNotEmpty()) {
            item {
                HyperCard(padding = 14.dp) {
                    Text("Phân tích Rủi ro Bảo mật", color = riskColor(device.riskLevel), fontWeight = FontWeight.Bold, fontSize = 14.sp)
                    Spacer(Modifier.height(6.dp))
                    device.riskReasons.forEach { r ->
                        Text("⚠ $r", color = p.textPrimary, fontSize = 12.sp, modifier = Modifier.padding(vertical = 2.dp))
                    }
                }
            }
        }

        items(device.openPorts, key = { it.port }) { pf ->
            HyperCard(padding = 13.dp, cornerRadius = 18.dp) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("TCP/${pf.port}  •  ${pf.service}", color = p.textPrimary, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
                    HyperBadge(pf.risk.labelVi, riskColor(pf.risk))
                }
                if (pf.banner.isNotBlank()) {
                    Spacer(Modifier.height(4.dp))
                    Text("Banner: ${pf.banner}", color = HyperColors.HyperBlue, fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                }
                if (pf.note.isNotBlank()) {
                    Spacer(Modifier.height(3.dp))
                    Text(pf.note, color = p.textSecondary, fontSize = 11.5.sp)
                }
            }
        }
    }
}

@SuppressLint("SetJavaScriptEnabled")
@Composable
private fun DeviceWebAdminTab(
    ip: String,
    defaultPort: Int,
    onToast: (String) -> Unit
) {
    val p = LocalHyperPalette.current
    val initialScheme = if (defaultPort == 443 || defaultPort == 8443 || defaultPort == 8006 || defaultPort == 5001) "https" else "http"
    var urlInput by remember(ip) {
        val portSuffix = if (defaultPort == 80 || defaultPort == 443) "" else ":$defaultPort"
        mutableStateOf("$initialScheme://$ip$portSuffix")
    }
    var loadedUrl by remember(ip) { mutableStateOf(urlInput) }
    var allowSelfSignedLan by remember { mutableStateOf(true) }
    var webViewRef by remember { mutableStateOf<WebView?>(null) }

    val latestAllowSelfSigned by rememberUpdatedState(allowSelfSignedLan)
    val latestLoadedUrl by rememberUpdatedState(loadedUrl)

    DisposableEffect(Unit) {
        onDispose {
            webViewRef?.apply {
                loadUrl("about:blank")
                stopLoading()
                (parent as? android.view.ViewGroup)?.removeView(this)
                destroy()
            }
            webViewRef = null
        }
    }

    Column(modifier = Modifier.fillMaxSize().padding(horizontal = 12.dp, vertical = 6.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            OutlinedTextField(
                value = urlInput,
                onValueChange = { urlInput = it },
                modifier = Modifier.weight(1f),
                singleLine = true,
                textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace, fontSize = 12.sp),
                shape = RoundedCornerShape(14.dp)
            )
            HyperPrimaryButton(
                text = "Mở",
                modifier = Modifier.height(52.dp),
                onClick = {
                    val clean = urlInput.trim()
                    if (clean.isBlank()) return@HyperPrimaryButton
                    val fixed = if (clean.startsWith("http://", true) || clean.startsWith("https://", true)) clean else "http://$clean"
                    urlInput = fixed
                    loadedUrl = fixed
                    webViewRef?.loadUrl(fixed)
                }
            )
        }
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(vertical = 4.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            AssistChip(onClick = { urlInput = "http://$ip"; loadedUrl = urlInput; webViewRef?.loadUrl(urlInput) }, label = { Text(":80", fontSize = 11.sp) })
            AssistChip(onClick = { urlInput = "https://$ip"; loadedUrl = urlInput; webViewRef?.loadUrl(urlInput) }, label = { Text(":443", fontSize = 11.sp) })
            AssistChip(onClick = { urlInput = "http://$ip:8080"; loadedUrl = urlInput; webViewRef?.loadUrl(urlInput) }, label = { Text(":8080", fontSize = 11.sp) })
            AssistChip(onClick = { webViewRef?.reload() }, label = { Text("Tải lại", fontSize = 11.sp) })
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("HTTPS nội bộ", fontSize = 11.sp, color = p.textSecondary)
                Spacer(Modifier.width(4.dp))
                Switch(checked = allowSelfSignedLan, onCheckedChange = {
                    allowSelfSignedLan = it
                    if (it) webViewRef?.reload()
                })
            }
        }

        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .clip(RoundedCornerShape(18.dp))
                .background(Color.White)
        ) {
            AndroidView(
                modifier = Modifier.fillMaxSize(),
                factory = { ctx ->
                    WebView(ctx).apply {
                        settings.javaScriptEnabled = true
                        settings.domStorageEnabled = true
                        settings.builtInZoomControls = true
                        settings.displayZoomControls = false
                        settings.useWideViewPort = true
                        settings.loadWithOverviewMode = true
                        webViewClient = object : WebViewClient() {
                            @SuppressLint("WebViewClientOnReceivedSslError")
                            override fun onReceivedSslError(view: WebView?, handler: SslErrorHandler?, error: SslError?) {
                                val host = runCatching { URL(error?.url ?: latestLoadedUrl).host }.getOrDefault("")
                                val isLan = PacketCodec.isPrivateOrLanIp(host)
                                if (latestAllowSelfSigned && isLan) {
                                    handler?.proceed()
                                } else {
                                    handler?.cancel()
                                    val msg = if (isLan) {
                                        "Đã tắt cho phép chứng chỉ tự ký LAN ($host) — bật 'HTTPS nội bộ' để mở"
                                    } else {
                                        "Chặn chứng chỉ SSL không hợp lệ ngoài LAN ($host)"
                                    }
                                    onToast(msg)
                                }
                            }
                        }
                        webViewRef = this
                        loadUrl(loadedUrl)
                    }
                }
            )
        }
    }
}

@Composable
private fun DeviceMikroTikTab(ip: String, creds: com.lanwan.sentinel.model.DeviceCredentials, vm: MainViewModel) {
    val p = LocalHyperPalette.current
    val mt by vm.mikrotikState.collectAsState()
    val busy by vm.mikrotikBusy.collectAsState()

    var portText by remember(ip) { mutableStateOf(creds.mikrotikApiPort.toString()) }
    var user by remember(ip) { mutableStateOf(creds.mikrotikUser) }
    var pass by remember(ip) { mutableStateOf(creds.mikrotikPassword) }
    var useTls by remember(ip) { mutableStateOf(creds.mikrotikUseTls) }
    var blockTargetIp by remember { mutableStateOf("") }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            HyperCard {
                Text("MikroTik RouterOS API (Quản trị & Chặn IP trực tiếp)", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = user, onValueChange = { user = it }, label = { Text("User") }, modifier = Modifier.weight(1f), singleLine = true)
                    OutlinedTextField(value = portText, onValueChange = { portText = it }, label = { Text("Port") }, modifier = Modifier.width(96.dp), singleLine = true)
                }
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = pass,
                    onValueChange = { pass = it },
                    label = { Text("Mật khẩu RouterOS") },
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true
                )
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                    Checkbox(checked = useTls, onCheckedChange = {
                        useTls = it
                        portText = if (it) "8729" else "8728"
                    })
                    Text("Dùng API-SSL (TLS 8729)", color = p.textSecondary, fontSize = 12.sp)
                }
                Spacer(Modifier.height(6.dp))
                HyperPrimaryButton(
                    text = if (busy) "Đang đọc RouterOS..." else "Kết nối & Đọc RouterOS",
                    icon = Icons.Rounded.Router,
                    enabled = !busy,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = { vm.queryMikroTik(ip, portText.toIntOrNull() ?: 8728, user, pass, useTls) }
                )
            }
        }

        // Instant Router Firewall Blocker
        item {
            HyperCard {
                Text("Chặn IP ngay trên Tường lửa MikroTik (Address-List)", color = HyperColors.HyperCrimson, fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = blockTargetIp,
                        onValueChange = { blockTargetIp = it },
                        placeholder = { Text("Nhập IP cần cô lập/chặn...") },
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp)
                    )
                    HyperPrimaryButton(
                        text = "Chặn",
                        icon = Icons.Rounded.Block,
                        accentColor = HyperColors.HyperCrimson,
                        enabled = !busy,
                        modifier = Modifier.height(52.dp),
                        onClick = {
                            if (blockTargetIp.isNotBlank()) {
                                vm.blockIpOnMikroTik(ip, portText.toIntOrNull() ?: 8728, user, pass, useTls, blockTargetIp.trim())
                            }
                        }
                    )
                }
            }
        }

        mt?.let { info ->
            if (info.error != null) {
                item {
                    HyperCard {
                        Text("Lỗi MikroTik API", color = HyperColors.HyperCrimson, fontWeight = FontWeight.Bold)
                        Text(info.error, color = p.textSecondary, fontSize = 12.sp)
                    }
                }
            } else {
                item {
                    HyperCard {
                        Text("${info.identity.ifBlank { ip }} • ${info.boardName}", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                        Text("RouterOS ${info.version} • Uptime ${info.uptime}", color = p.textSecondary, fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                        Spacer(Modifier.height(6.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            HyperBadge("CPU ${info.cpuLoadPercent}%", if (info.cpuLoadPercent > 80) HyperColors.HyperCrimson else HyperColors.HyperBlue)
                            HyperBadge("RAM trống ${formatBytes(info.freeMemoryBytes)}/${formatBytes(info.totalMemoryBytes)}", HyperColors.HyperEmerald)
                        }
                    }
                }
                item {
                    HyperCard {
                        Text("Interfaces (${info.interfaces.size}) • DHCP Leases (${info.dhcpLeases.size}) • Connections (${info.activeConnections.size})", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
                        Spacer(Modifier.height(6.dp))
                        info.interfaces.take(12).forEach { row ->
                            val name = row["name"].orEmpty()
                            val running = row["running"] == "true"
                            val rx = row["rx-byte"]?.toLongOrNull() ?: 0L
                            val tx = row["tx-byte"]?.toLongOrNull() ?: 0L
                            Text(
                                text = "${if (running) "●" else "○"} $name (${row["type"].orEmpty()})  RX:${formatBytes(rx)}  TX:${formatBytes(tx)}",
                                color = if (running) p.textPrimary else p.textMuted,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.5.sp
                            )
                        }
                    }
                }
                if (info.dhcpLeases.isNotEmpty()) {
                    item {
                        HyperCard {
                            Text("DHCP Leases trên Router", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
                            Spacer(Modifier.height(6.dp))
                            info.dhcpLeases.take(25).forEach { row ->
                                Text(
                                    text = "${row["address"].orEmpty()} • ${row["mac-address"].orEmpty()} • ${row["host-name"].orEmpty()}",
                                    color = p.textSecondary,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 11.sp
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun DeviceSshTab(ip: String, creds: com.lanwan.sentinel.model.DeviceCredentials, vm: MainViewModel) {
    val p = LocalHyperPalette.current
    val output by vm.sshOutput.collectAsState()
    val busy by vm.sshBusy.collectAsState()

    var portText by remember(ip) { mutableStateOf(creds.sshPort.toString()) }
    var user by remember(ip) { mutableStateOf(creds.sshUser) }
    var pass by remember(ip) { mutableStateOf(creds.sshPassword) }
    var cmd by remember { mutableStateOf("uname -a; ip -br addr") }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            HyperCard {
                Text("SSHv2 Console & Cấu hình Từ xa", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = user, onValueChange = { user = it }, label = { Text("Username") }, modifier = Modifier.weight(1f), singleLine = true)
                    OutlinedTextField(value = portText, onValueChange = { portText = it }, label = { Text("Port") }, modifier = Modifier.width(88.dp), singleLine = true)
                }
                Spacer(Modifier.height(6.dp))
                OutlinedTextField(
                    value = pass,
                    onValueChange = { pass = it },
                    label = { Text("Password") },
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true
                )
                Spacer(Modifier.height(8.dp))
                Text("Lệnh mẫu nhanh (Cisco / MikroTik / OpenWrt / Linux):", color = p.textSecondary, fontSize = 11.5.sp)
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()).padding(vertical = 4.dp),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    SshClientManager.presets.forEach { preset ->
                        AssistChip(
                            onClick = { cmd = preset.command },
                            label = { Text("${preset.vendor}: ${preset.label}", fontSize = 11.sp) }
                        )
                    }
                }
                OutlinedTextField(
                    value = cmd,
                    onValueChange = { cmd = it },
                    label = { Text("Lệnh SSH cần chạy") },
                    modifier = Modifier.fillMaxWidth(),
                    textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                )
                Spacer(Modifier.height(10.dp))
                HyperPrimaryButton(
                    text = if (busy) "Đang thực thi SSH..." else "Thực thi lệnh SSH",
                    icon = Icons.Rounded.Terminal,
                    enabled = !busy,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = { vm.runSshCommand(ip, portText.toIntOrNull() ?: 22, user, pass, cmd) }
                )
            }
        }

        item {
            val clipboard = LocalClipboardManager.current
            Surface(
                shape = RoundedCornerShape(20.dp),
                color = Color(0xFF0C111B),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(14.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            "SSH TERMINAL OUTPUT",
                            color = Color(0xFF94A3B8),
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            fontSize = 10.sp
                        )
                        IconButton(
                            onClick = {
                                clipboard.setText(AnnotatedString(output))
                                vm.postToast("Đã copy kết quả SSH vào Clipboard")
                            },
                            modifier = Modifier.size(28.dp)
                        ) {
                            Icon(
                                Icons.Rounded.ContentCopy,
                                contentDescription = "Copy SSH output",
                                tint = Color(0xFF93C5FD),
                                modifier = Modifier.size(16.dp)
                            )
                        }
                    }
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = output,
                        color = Color(0xFF6EE7B7),
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.5.sp,
                        lineHeight = 16.sp
                    )
                }
            }
        }
    }
}

@Composable
private fun DeviceBackupDiffTab(
    ip: String,
    deviceName: String,
    vm: MainViewModel
) {
    val p = LocalHyperPalette.current
    val allBackups by vm.repo.configBackups.collectAsState()
    val deviceBackups = remember(allBackups, ip) { allBackups.filter { it.deviceIp == ip } }
    val diffText by vm.lastConfigDiff.collectAsState()
    val sshBusy by vm.sshBusy.collectAsState()

    var exportCmd by remember { mutableStateOf("/export terse") }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            HyperCard {
                Text("Sao lưu Cấu hình & So sánh Diff (Chống sai sót cấu hình)", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
                Spacer(Modifier.height(6.dp))
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    listOf(
                        "MikroTik" to "/export terse",
                        "OpenWrt" to "uci export",
                        "Cisco IOS" to "show running-config",
                        "Linux FW" to "iptables-save || nft list ruleset"
                    ).forEach { (lbl, cmd) ->
                        FilterChip(selected = exportCmd == cmd, onClick = { exportCmd = cmd }, label = { Text(lbl, fontSize = 11.sp) })
                    }
                }
                OutlinedTextField(
                    value = exportCmd,
                    onValueChange = { exportCmd = it },
                    label = { Text("Lệnh SSH xuất cấu hình (dùng tài khoản ở tab SSH)") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                )
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    HyperPrimaryButton(
                        text = if (sshBusy) "Đang kéo..." else "Sao lưu ngay",
                        icon = Icons.Rounded.Backup,
                        enabled = !sshBusy,
                        modifier = Modifier.weight(1f),
                        onClick = {
                            val liveCreds = vm.repo.getDeviceCredentials(ip)
                            vm.backupDeviceConfigViaSsh(ip, deviceName, liveCreds.sshPort, liveCreds.sshUser, liveCreds.sshPassword, exportCmd)
                        }
                    )
                    if (deviceBackups.size >= 2) {
                        HyperTonalButton(
                            text = "So sánh Diff",
                            icon = Icons.Rounded.Difference,
                            modifier = Modifier.weight(1f),
                            onClick = { vm.compareConfigBackups(deviceBackups[1], deviceBackups[0]) }
                        )
                    }
                }
            }
        }

        if (diffText.isNotBlank()) {
            item {
                Surface(shape = RoundedCornerShape(18.dp), color = Color(0xFF0C111B), modifier = Modifier.fillMaxWidth()) {
                    Text(
                        text = diffText.take(6000),
                        color = Color(0xFF93C5FD),
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        modifier = Modifier.padding(14.dp)
                    )
                }
            }
        }

        items(deviceBackups, key = { it.id }) { bk ->
            HyperCard(padding = 12.dp, cornerRadius = 16.dp) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("${bk.source} • ${bk.content.lines().size} dòng", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 12.5.sp)
                        Text(formatTimestamp(bk.createdAtMs), color = p.textMuted, fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                    }
                    IconButton(onClick = { vm.repo.deleteConfigBackup(bk.id) }) {
                        Icon(Icons.Rounded.DeleteOutline, "Xóa backup", tint = p.textMuted)
                    }
                }
                Text(bk.content.take(240), color = p.textSecondary, fontFamily = FontFamily.Monospace, fontSize = 10.sp, maxLines = 4)
            }
        }
    }
}

@Composable
private fun DeviceSnmpTab(ip: String, creds: com.lanwan.sentinel.model.DeviceCredentials, vm: MainViewModel) {
    val p = LocalHyperPalette.current
    val results by vm.snmpResults.collectAsState()
    val status by vm.snmpStatus.collectAsState()
    val busy by vm.snmpBusy.collectAsState()

    var community by remember(ip) { mutableStateOf(creds.snmpCommunity) }
    var portText by remember(ip) { mutableStateOf(creds.snmpPort.toString()) }
    var oid by remember { mutableStateOf(SnmpClient.MibPreset.SYSTEM.rootOid) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            HyperCard {
                Text("SNMPv2c MIB Walker (Router / Switch / NAS / UPS)", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = community, onValueChange = { community = it }, label = { Text("Community") }, modifier = Modifier.weight(1f), singleLine = true)
                    OutlinedTextField(value = portText, onValueChange = { portText = it }, label = { Text("UDP Port") }, modifier = Modifier.width(96.dp), singleLine = true)
                }
                Spacer(Modifier.height(6.dp))
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    SnmpClient.MibPreset.entries.forEach { preset ->
                        FilterChip(
                            selected = oid == preset.rootOid,
                            onClick = { oid = preset.rootOid },
                            label = { Text(preset.labelVi, fontSize = 11.sp) }
                        )
                    }
                }
                OutlinedTextField(
                    value = oid,
                    onValueChange = { oid = it },
                    label = { Text("Root OID") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                )
                Spacer(Modifier.height(10.dp))
                HyperPrimaryButton(
                    text = if (busy) "Đang truy vấn SNMP..." else "Chạy SNMP Walk",
                    icon = Icons.Rounded.AccountTree,
                    enabled = !busy,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = { vm.runSnmpWalk(ip, portText.toIntOrNull() ?: 161, community, oid) }
                )
                if (status.isNotBlank()) {
                    Spacer(Modifier.height(6.dp))
                    Text(status, color = p.textSecondary, fontSize = 12.sp)
                }
            }
        }

        itemsIndexed(results, key = { idx, vb -> "${idx}_${vb.oid}" }) { _, vb ->
            HyperCard(padding = 12.dp, cornerRadius = 16.dp) {
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        vb.name,
                        color = HyperColors.HyperBlue,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                        fontSize = 12.sp,
                        modifier = Modifier.weight(1f)
                    )
                    Spacer(Modifier.width(8.dp))
                    HyperBadge(vb.type, HyperColors.HyperIndigo)
                }
                Text(vb.value, color = p.textPrimary, fontFamily = FontFamily.Monospace, fontSize = 12.sp, modifier = Modifier.padding(top = 4.dp))
            }
        }
    }
}

@Composable
private fun DeviceOnvifCameraTab(ip: String, creds: com.lanwan.sentinel.model.DeviceCredentials, vm: MainViewModel) {
    val p = LocalHyperPalette.current
    val result by vm.onvifResult.collectAsState()
    val busy by vm.onvifBusy.collectAsState()

    var portText by remember(ip) { mutableStateOf(creds.onvifPort.toString()) }
    var user by remember(ip) { mutableStateOf(creds.onvifUser) }
    var pass by remember(ip) { mutableStateOf(creds.onvifPassword) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            HyperCard {
                Text("Giám sát & Kiểm toán Camera IP / NVR (ONVIF + RTSP)", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = user, onValueChange = { user = it }, label = { Text("Tài khoản Cam") }, modifier = Modifier.weight(1f), singleLine = true)
                    OutlinedTextField(value = portText, onValueChange = { portText = it }, label = { Text("HTTP/ONVIF") }, modifier = Modifier.width(105.dp), singleLine = true)
                }
                Spacer(Modifier.height(6.dp))
                OutlinedTextField(
                    value = pass,
                    onValueChange = { pass = it },
                    label = { Text("Mật khẩu (để trống để test lỗ hổng không mật khẩu)") },
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true
                )
                Spacer(Modifier.height(10.dp))
                HyperPrimaryButton(
                    text = if (busy) "Đang truy vấn ONVIF / RTSP..." else "Kiểm tra Camera ONVIF & Audit RTSP",
                    icon = Icons.Rounded.Videocam,
                    enabled = !busy,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = { vm.probeOnvifCamera(ip, portText.toIntOrNull() ?: 80, user, pass) }
                )
            }
        }

        result?.takeIf { it.ip == ip }?.let { res ->
            if (res.snapshotBytes != null) {
                item {
                    val bmp = remember(res.snapshotBytes) {
                        runCatching { BitmapFactory.decodeByteArray(res.snapshotBytes, 0, res.snapshotBytes.size) }.getOrNull()
                    }
                    if (bmp != null) {
                        HyperCard(padding = 10.dp) {
                            Text("Ảnh Snapshot trực tiếp từ Camera", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                            Spacer(Modifier.height(6.dp))
                            Image(
                                bitmap = bmp.asImageBitmap(),
                                contentDescription = "Camera Snapshot",
                                contentScale = ContentScale.Crop,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(200.dp)
                                    .clip(RoundedCornerShape(16.dp))
                            )
                        }
                    }
                }
            }

            item {
                HyperCard {
                    Text("Thông tin Phần cứng ONVIF & Luồng RTSP", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                    Spacer(Modifier.height(6.dp))
                    if (res.manufacturer.isNotBlank() || res.model.isNotBlank()) {
                        Text("Hãng: ${res.manufacturer} • Model: ${res.model}", color = p.textPrimary, fontSize = 12.5.sp)
                        Text("Firmware: ${res.firmware} • Serial: ${res.serialNumber}", color = p.textSecondary, fontFamily = FontFamily.Monospace, fontSize = 11.5.sp)
                    } else if (res.error != null) {
                        Text(res.error, color = HyperColors.HyperAmber, fontSize = 12.sp)
                    }
                    Spacer(Modifier.height(6.dp))
                    Text("Trạng thái RTSP: ${res.rtspStatus}", color = HyperColors.HyperBlue, fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                    Spacer(Modifier.height(6.dp))
                    res.rtspCandidates.forEach { url ->
                        Text("• $url", color = p.textSecondary, fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                    }
                    if (res.securityFindings.isNotEmpty()) {
                        Spacer(Modifier.height(8.dp))
                        Text("Đánh giá Bảo mật Camera:", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                        res.securityFindings.forEach { f ->
                            val warn = f.contains("NGUY HIỂM") || f.contains("CẢNH BÁO")
                            Text("• $f", color = if (warn) HyperColors.HyperCrimson else HyperColors.HyperEmerald, fontSize = 12.sp)
                        }
                    }
                }
            }
        }
    }
}
