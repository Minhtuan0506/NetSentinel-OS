package com.lanwan.sentinel.ui.screens

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.lanwan.sentinel.SentinelApplication
import com.lanwan.sentinel.model.DeviceCategory
import com.lanwan.sentinel.model.RiskLevel
import com.lanwan.sentinel.model.VpnInspectionMode
import com.lanwan.sentinel.ui.MainViewModel
import com.lanwan.sentinel.ui.components.*
import com.lanwan.sentinel.ui.theme.HyperColors
import com.lanwan.sentinel.ui.theme.LocalHyperPalette

@Composable
fun DashboardScreen(
    vm: MainViewModel,
    onToggleVpnRequest: () -> Unit,
    onShareFile: (String) -> Unit,
    onNavigateTab: (MainNavTab) -> Unit,
    onSelectDevice: (String) -> Unit,
    onInstallApk: (java.io.File) -> Unit
) {
    val p = LocalHyperPalette.current
    val clipboard = LocalClipboardManager.current
    var lastCrashLog by remember { mutableStateOf(SentinelApplication.instance.readLastCrashReport()) }
    val otaUpdate by vm.otaUpdateInfo.collectAsState()
    val otaBusy by vm.otaBusy.collectAsState()
    val otaProgress by vm.otaDownloadProgress.collectAsState()
    val localNet by vm.repo.localNetwork.collectAsState()
    val wan by vm.repo.wanTelemetry.collectAsState()
    val devices by vm.repo.devices.collectAsState()
    val wifiScan by vm.repo.wifiScan.collectAsState()
    val sites by vm.repo.sites.collectAsState()
    val activeSiteId by vm.repo.activeSiteId.collectAsState()
    val aiConfig by vm.repo.aiConfig.collectAsState()
    val alerts by vm.repo.alerts.collectAsState()
    val correlation by vm.repo.correlationReport.collectAsState()
    val watchdogRunning by vm.repo.watchdogRunning.collectAsState()
    val vpsConfig by vm.repo.vpsConfig.collectAsState()
    val vpnRunning by vm.repo.vpnRunning.collectAsState()
    val vpnMode by vm.repo.vpnMode.collectAsState()
    val collectorRunning by vm.repo.collectorRunning.collectAsState()
    val collectorStats by vm.repo.collectorStats.collectAsState()
    val pcapRecording by vm.repo.pcapRecording.collectAsState()
    val lastPcapPath by vm.repo.lastPcapPath.collectAsState()
    val trafficHistory by vm.repo.trafficHistory.collectAsState()
    val totalPackets by vm.repo.totalPacketsInspected.collectAsState()
    val blockedPackets by vm.repo.totalPacketsBlocked.collectAsState()
    val bytesOut by vm.repo.totalBytesOut.collectAsState()
    val bytesIn by vm.repo.totalBytesIn.collectAsState()
    val isScanning by vm.isScanningLan.collectAsState()
    val scanProgress by vm.scanProgress.collectAsState()
    val scanStatus by vm.scanStatus.collectAsState()

    val securityScore = remember(devices, alerts, vpnRunning, wifiScan, correlation) {
        minOf(vm.repo.computeSecurityScore(), correlation.healthScore)
    }
    val activeSite = remember(sites, activeSiteId) { sites.firstOrNull { it.id == activeSiteId } }
    val onlineCount = devices.count { it.isOnline }
    val rogueCount = devices.count { it.isOnline && !it.isTrusted }
    val cameraCount = devices.count { it.category == DeviceCategory.CAMERA_NVR }
    val infraCount = devices.count { it.category in setOf(DeviceCategory.ROUTER, DeviceCategory.MODEM, DeviceCategory.SWITCH_AP) }
    val riskyCount = devices.count { it.riskLevel == RiskLevel.HIGH || it.riskLevel == RiskLevel.CRITICAL }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // -1. CrashGuard Recovery Banner if an uncaught exception occurred in prior session
        lastCrashLog?.let { crashText ->
            item {
                HyperCard(padding = 14.dp) {
                    Text("CrashGuard: Ghi nhận sự cố phiên trước", color = HyperColors.HyperCrimson, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                    Spacer(Modifier.height(4.dp))
                    Text(crashText.take(360), color = p.textSecondary, fontFamily = FontFamily.Monospace, fontSize = 10.sp, maxLines = 6)
                    Spacer(Modifier.height(8.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilledTonalButton(
                            onClick = {
                                clipboard.setText(AnnotatedString(crashText))
                                vm.postToast("Đã copy Crash Log vào Clipboard")
                            },
                            shape = RoundedCornerShape(12.dp)
                        ) { Text("Copy Crash Log", fontSize = 11.5.sp) }
                        TextButton(onClick = {
                            SentinelApplication.instance.clearLastCrashReport()
                            lastCrashLog = null
                        }) { Text("Ẩn báo cáo", fontSize = 11.5.sp) }
                    }
                }
            }
        }

        // 0. OTA Online Update Available Banner
        otaUpdate?.let { upd ->
            item {
                HyperCard(padding = 14.dp) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(Modifier.weight(1f)) {
                            HyperBadge("Cập nhật Online v${upd.versionName}", HyperColors.HyperBlue)
                            Spacer(Modifier.height(4.dp))
                            Text(upd.releaseNotes.ifBlank { "Có phiên bản mới từ soc.tuannguyenminh.com" }, color = p.textSecondary, fontSize = 12.sp)
                        }
                        Spacer(Modifier.width(8.dp))
                        Button(
                            onClick = { vm.downloadAndInstallOta(onInstallApk) },
                            enabled = !otaBusy,
                            shape = RoundedCornerShape(14.dp)
                        ) {
                            Text(if (otaBusy) "${(otaProgress * 100).toInt()}%" else "Cập nhật", fontSize = 12.sp)
                        }
                    }
                    if (otaBusy) {
                        Spacer(Modifier.height(6.dp))
                        LinearProgressIndicator(progress = { otaProgress }, modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(50)))
                    }
                }
            }
        }

        // 1. HyperOS 4 Security Health Score Hero Card
        item {
            val scoreColor = when {
                securityScore >= 85 -> HyperColors.HyperEmerald
                securityScore >= 60 -> HyperColors.HyperAmber
                else -> HyperColors.HyperCrimson
            }
            HyperCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(16.dp)
                ) {
                    Box(
                        modifier = Modifier.size(84.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Canvas(modifier = Modifier.fillMaxSize()) {
                            drawArc(
                                color = p.surfaceSubtle,
                                startAngle = 135f,
                                sweepAngle = 270f,
                                useCenter = false,
                                style = Stroke(width = 16f, cap = StrokeCap.Round)
                            )
                            drawArc(
                                color = scoreColor,
                                startAngle = 135f,
                                sweepAngle = 270f * (securityScore / 100f),
                                useCenter = false,
                                style = Stroke(width = 16f, cap = StrokeCap.Round)
                            )
                        }
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            Text(
                                text = "$securityScore",
                                color = p.textPrimary,
                                fontWeight = FontWeight.ExtraBold,
                                fontSize = 24.sp
                            )
                            Text(
                                text = "SOC",
                                color = scoreColor,
                                fontWeight = FontWeight.Bold,
                                fontSize = 10.sp
                            )
                        }
                    }

                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text(
                                text = when {
                                    securityScore >= 85 -> "Hệ thống LAN/WAN An toàn"
                                    securityScore >= 60 -> "Cần kiểm tra Cảnh báo"
                                    else -> "Phát hiện Rủi ro Cao!"
                                },
                                color = p.textPrimary,
                                fontWeight = FontWeight.Bold,
                                fontSize = 16.sp
                            )
                        }
                        Text(
                            text = if (localNet.isConnected) {
                                "${localNet.transportType} • ${localNet.subnetCidr.ifBlank { localNet.localIp }} • GW ${localNet.gatewayIp}"
                            } else "Chưa phát hiện kết nối LAN",
                            color = p.textSecondary,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.5.sp
                        )
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            modifier = Modifier.padding(top = 4.dp)
                        ) {
                            HyperBadge("$onlineCount Online", HyperColors.HyperEmerald)
                            HyperBadge("${wifiScan.accessPoints.size} AP", HyperColors.HyperCyan)
                            if (activeSite != null) {
                                HyperBadge(activeSite.name, HyperColors.HyperIndigo)
                            } else if (rogueCount > 0) {
                                HyperBadge("$rogueCount Lạ!", HyperColors.HyperCrimson)
                            } else if (riskyCount > 0) {
                                HyperBadge("$riskyCount Lỗ hổng", HyperColors.HyperAmber)
                            }
                        }
                    }
                }
            }
        }

        // 2. HyperOS 4 Control Center 2x2 Big Squircle Tiles
        item {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    HyperControlTile(
                        title = "DPI Firewall",
                        subtitle = if (vpnRunning) vpnMode.labelVi else "Chạm để bật kiểm tra gói tin",
                        icon = Icons.Rounded.VerifiedUser,
                        active = vpnRunning,
                        accentColor = HyperColors.HyperBlue,
                        modifier = Modifier.weight(1f),
                        onClick = onToggleVpnRequest
                    )
                    HyperControlTile(
                        title = "Syslog / NetFlow",
                        subtitle = if (collectorRunning) "UDP 5140 & 2055 LIVE" else "Thu log Router toàn công ty",
                        icon = Icons.Rounded.Hub,
                        active = collectorRunning,
                        accentColor = HyperColors.HyperIndigo,
                        modifier = Modifier.weight(1f),
                        onClick = { vm.toggleCollectorService() }
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    HyperControlTile(
                        title = "Quét Toàn LAN",
                        subtitle = if (isScanning) "${(scanProgress * 100).toInt()}% Đang rà soát..." else "${devices.size} thiết bị đã lưu",
                        icon = Icons.Rounded.Radar,
                        active = isScanning,
                        accentColor = HyperColors.HyperEmerald,
                        modifier = Modifier.weight(1f),
                        onClick = { vm.startLanDiscovery() }
                    )
                    HyperControlTile(
                        title = "Ghi file PCAP",
                        subtitle = if (pcapRecording) "Đang ghi Wireshark .pcap" else "Chụp gói tin phân tích sâu",
                        icon = Icons.Rounded.FiberManualRecord,
                        active = pcapRecording,
                        accentColor = HyperColors.HyperCrimson,
                        modifier = Modifier.weight(1f),
                        onClick = { vm.togglePcapRecording() }
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    HyperControlTile(
                        title = "Watchdog 24/7",
                        subtitle = if (watchdogRunning) "Đang canh ARP/WAN/EvilTwin" else "Bật cảnh báo chạy nền",
                        icon = Icons.Rounded.NotificationsActive,
                        active = watchdogRunning,
                        accentColor = HyperColors.HyperAmber,
                        modifier = Modifier.weight(1f),
                        onClick = { vm.toggleWatchdogService() }
                    )
                    HyperControlTile(
                        title = "VPS Sync",
                        subtitle = if (vpsConfig.isConfigured) "soc.tuannguyenminh.com" else "Cấu hình đồng bộ VPS",
                        icon = Icons.Rounded.CloudSync,
                        active = vpsConfig.isConfigured && vpsConfig.lastSyncMs > 0L,
                        accentColor = HyperColors.HyperCyan,
                        modifier = Modifier.weight(1f),
                        onClick = {
                            if (vpsConfig.isConfigured) vm.syncTelemetryToVpsNow()
                            else onNavigateTab(MainNavTab.AI_SOC)
                        }
                    )
                }
            }
        }

        // Interactive LAN/WAN Topology Map Card
        item {
            HyperTopologyMapCard(
                localNet = localNet,
                wan = wan,
                devices = devices,
                onSelectDevice = onSelectDevice
            )
        }

        // Cross-Layer Threat Correlation Findings
        if (correlation.findings.isNotEmpty()) {
            item {
                HyperCard(padding = 14.dp) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text("Tương quan An ninh Đa tầng (${correlation.findings.size})", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
                        HyperBadge(correlation.threatLevelLabel, if (correlation.healthScore >= 70) HyperColors.HyperEmerald else HyperColors.HyperCrimson)
                    }
                    Spacer(Modifier.height(8.dp))
                    correlation.findings.take(4).forEach { f ->
                        val fc = severityColor(f.severity)
                        Column(modifier = Modifier.padding(vertical = 4.dp)) {
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                                HyperBadge(f.severity.labelVi, fc)
                                Text(f.title, color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 12.5.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            }
                            Text(f.detail, color = p.textSecondary, fontSize = 11.5.sp, modifier = Modifier.padding(top = 2.dp))
                            if (f.recommendedAction.isNotBlank()) {
                                Text("→ ${f.recommendedAction}", color = HyperColors.HyperBlue, fontSize = 11.sp)
                            }
                        }
                    }
                }
            }
        }

        // Live scan progress pill when scanning
        if (isScanning) {
            item {
                HyperCard(padding = 14.dp) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(scanStatus, color = p.textPrimary, fontSize = 12.5.sp, fontWeight = FontWeight.Medium)
                        Text("${(scanProgress * 100).toInt()}%", color = HyperColors.HyperEmerald, fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                    }
                    Spacer(Modifier.height(8.dp))
                    LinearProgressIndicator(
                        progress = { scanProgress.coerceIn(0f, 1f) },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(6.dp)
                            .clip(RoundedCornerShape(50)),
                        color = HyperColors.HyperEmerald,
                        trackColor = p.surfaceSubtle
                    )
                }
            }
        }

        // Quick PCAP Export Banner if file recorded
        val readyPcap = lastPcapPath
        if (readyPcap != null && !pcapRecording) {
            item {
                HyperCard(
                    padding = 12.dp,
                    onClick = { onShareFile(readyPcap) }
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Rounded.FileDownload, null, tint = HyperColors.HyperBlue)
                            Column {
                                Text("Bản ghi PCAP sẵn sàng (Mở bằng Wireshark)", color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                                Text(readyPcap.substringAfterLast("/"), color = p.textSecondary, fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                            }
                        }
                        HyperBadge("Xuất / Share", HyperColors.HyperBlue)
                    }
                }
            }
        }

        // 3. Real-Time DPI Traffic Telemetry Card
        item {
            HyperCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column {
                        Text("Lưu lượng & Kiểm tra Gói tin", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                        Text(
                            text = if (collectorRunning) collectorStats else "Chế độ VPN: ${vpnMode.labelVi}",
                            color = p.textSecondary,
                            fontSize = 11.5.sp
                        )
                    }
                    TextButton(onClick = {
                        val next = if (vpnMode == VpnInspectionMode.FULL_DPI) VpnInspectionMode.DNS_GUARD else VpnInspectionMode.FULL_DPI
                        vm.repo.setVpnMode(next)
                        vm.postToast("Đã chuyển sang chế độ: ${next.labelVi} (tắt/bật lại DPI Shield để áp dụng)")
                    }) {
                        Text(if (vpnMode == VpnInspectionMode.FULL_DPI) "Full DPI" else "DNS Guard", fontSize = 12.sp)
                    }
                }

                Spacer(Modifier.height(10.dp))
                HyperTrafficSparkline(
                    samples = trafficHistory,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(92.dp)
                )
                Spacer(Modifier.height(10.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    MetricMini("Gói kiểm tra", totalPackets.toString(), HyperColors.HyperBlue)
                    MetricMini("Đã chặn", blockedPackets.toString(), HyperColors.HyperCrimson)
                    MetricMini("Đẩy ra (OUT)", formatBytes(bytesOut), HyperColors.HyperIndigo)
                    MetricMini("Nhận về (IN)", formatBytes(bytesIn), HyperColors.HyperEmerald)
                }
            }
        }

        // 4. Enterprise Infrastructure Bento Summary (Devices & WAN)
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                HyperCard(
                    modifier = Modifier.weight(1f),
                    padding = 14.dp,
                    onClick = { onNavigateTab(MainNavTab.DEVICES) }
                ) {
                    Icon(Icons.Rounded.Router, null, tint = HyperColors.HyperBlue, modifier = Modifier.size(22.dp))
                    Spacer(Modifier.height(6.dp))
                    Text("Hạ tầng & Camera", color = p.textSecondary, fontSize = 11.5.sp)
                    Text("$infraCount Router • $cameraCount Cam", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                    Text("${devices.size} tổng tài sản LAN", color = p.textMuted, fontSize = 11.sp)
                }
                HyperCard(
                    modifier = Modifier.weight(1f),
                    padding = 14.dp,
                    onClick = { onNavigateTab(MainNavTab.WAN_TOOLS) }
                ) {
                    Icon(Icons.Rounded.Public, null, tint = HyperColors.HyperCyan, modifier = Modifier.size(22.dp))
                    Spacer(Modifier.height(6.dp))
                    Text("Đường truyền WAN", color = p.textSecondary, fontSize = 11.5.sp)
                    Text(
                        text = wan.publicIp,
                        color = p.textPrimary,
                        fontWeight = FontWeight.Bold,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 13.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = wan.isp,
                        color = p.textMuted,
                        fontSize = 11.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }

        // Quick AI SOC Advisor & Local Privacy Banner
        item {
            HyperCard(
                padding = 14.dp,
                onClick = { onNavigateTab(MainNavTab.AI_SOC) }
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(40.dp)
                                .clip(CircleShape)
                                .background(HyperColors.HyperIndigo.copy(alpha = 0.14f)),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(Icons.Rounded.AutoAwesome, null, tint = HyperColors.HyperIndigo, modifier = Modifier.size(20.dp))
                        }
                        Column {
                            Text("AI SOC Chẩn đoán Toàn mạng", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                            Text(
                                text = if (aiConfig.isConfigured) {
                                    "Model: ${aiConfig.selectedModel.ifBlank { "Quét từ 9r.nobihome.vn/v1" }} • Chỉ gửi snapshot khi yêu cầu"
                                } else {
                                    "Sẵn URL 9r.nobihome.vn/v1 • Snapshot giữ cục bộ trên máy"
                                },
                                color = p.textSecondary,
                                fontSize = 11.5.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                    HyperBadge(if (aiConfig.isConfigured) "Phân tích" else "Cài Key", HyperColors.HyperIndigo)
                }
            }
        }

        // 5. Recent Critical / High Security Alerts
        item {
            HyperSectionTitle(
                title = "Cảnh báo An ninh mới nhất (${alerts.size})",
                actionText = "Xem tất cả",
                onAction = { onNavigateTab(MainNavTab.PACKETS) }
            )
        }

        if (alerts.isEmpty()) {
            item {
                HyperCard(padding = 16.dp) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        Icon(Icons.Rounded.CheckCircle, null, tint = HyperColors.HyperEmerald, modifier = Modifier.size(28.dp))
                        Column {
                            Text("Chưa ghi nhận cảnh báo xâm nhập nào", color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                            Text("Bật DPI Firewall & Quét toàn LAN để thiết lập lớp bảo vệ chủ động.", color = p.textSecondary, fontSize = 12.sp)
                        }
                    }
                }
            }
        } else {
            items(alerts.take(5), key = { it.id }) { alert ->
                val c = severityColor(alert.severity)
                HyperCard(padding = 13.dp, cornerRadius = 20.dp) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Box(Modifier.size(8.dp).clip(CircleShape).background(c))
                            HyperBadge(alert.category.labelVi, c)
                        }
                        Text(formatTimestamp(alert.timestampMs), color = p.textMuted, fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                    }
                    Spacer(Modifier.height(6.dp))
                    Text(alert.title, color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 13.5.sp)
                    Text(alert.detail, color = p.textSecondary, fontSize = 12.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
                }
            }
        }
    }
}

@Composable
private fun MetricMini(label: String, value: String, color: Color) {
    val p = LocalHyperPalette.current
    Column {
        Text(label, color = p.textMuted, fontSize = 10.5.sp)
        Text(
            text = value,
            color = color,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.Bold,
            fontSize = 13.sp
        )
    }
}
