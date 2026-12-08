package com.lanwan.sentinel.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.MainViewModel
import com.lanwan.sentinel.ui.components.*
import com.lanwan.sentinel.ui.theme.HyperColors
import com.lanwan.sentinel.ui.theme.LocalHyperPalette
import kotlin.math.roundToInt

@Composable
fun PacketDpiScreen(
    vm: MainViewModel,
    onToggleVpnRequest: () -> Unit,
    onShareFile: (String) -> Unit,
    onAnalyzeAlertWithAi: (SecurityAlert) -> Unit,
    selectedSubTab: Int = 0,
    onSelectSubTab: (Int) -> Unit = {}
) {
    val activeSubTab = selectedSubTab.coerceIn(0, 2)
    val alerts by vm.repo.alerts.collectAsState()
    val unacked = alerts.count { !it.acknowledged }

    Column(modifier = Modifier.fillMaxSize()) {
        Box(modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) {
            HyperSegmentedTabs(
                tabs = listOf(
                    "Gói tin DPI",
                    "Firewall & DLP",
                    if (unacked > 0) "IDS ($unacked)" else "Cảnh báo IDS"
                ),
                selectedIndex = activeSubTab,
                onSelect = onSelectSubTab
            )
        }

        when (activeSubTab) {
            0 -> LivePacketsTab(vm, onToggleVpnRequest)
            1 -> FirewallDlpTab(vm, onToggleVpnRequest, onShareFile)
            2 -> SecurityAlertsTab(vm, onAnalyzeAlertWithAi)
        }
    }
}

@Composable
private fun LivePacketsTab(
    vm: MainViewModel,
    onToggleVpnRequest: () -> Unit
) {
    val p = LocalHyperPalette.current
    val packets by vm.repo.packets.collectAsState()
    val activeProfileId by vm.repo.activeProfileId.collectAsState()
    val vpnRunning by vm.repo.vpnRunning.collectAsState()
    val collectorRunning by vm.repo.collectorRunning.collectAsState()

    var selectedProto by remember(activeProfileId) { mutableStateOf<String>("ALL") }
    var search by remember(activeProfileId) { mutableStateOf("") }
    var inspectedPacket by remember(activeProfileId) { mutableStateOf<PacketRecord?>(null) }
    var confirmClearPackets by remember(activeProfileId) { mutableStateOf(false) }

    val filtered = remember(packets, selectedProto, search) {
        val q = search.trim().lowercase()
        packets.filter { pkt ->
            val protoOk = when (selectedProto) {
                "ALL" -> true
                "RISK" -> pkt.action != PacketAction.ALLOWED || pkt.risk.weight >= RiskLevel.MEDIUM.weight
                else -> pkt.protocol.name == selectedProto
            }
            val qOk = q.isEmpty() ||
                pkt.srcIp.contains(q) ||
                pkt.dstIp.contains(q) ||
                pkt.hostOrSni.lowercase().contains(q) ||
                pkt.l7Summary.lowercase().contains(q) ||
                pkt.dstPort.toString() == q
            protoOk && qOk
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                OutlinedTextField(
                    value = search,
                    onValueChange = { search = it },
                    modifier = Modifier.weight(1f),
                    placeholder = { Text("Lọc IP, Domain/SNI, Port...", fontSize = 13.sp) },
                    leadingIcon = { Icon(Icons.Rounded.Search, null, Modifier.size(18.dp)) },
                    singleLine = true,
                    shape = RoundedCornerShape(16.dp)
                )
                FilledTonalIconButton(
                    onClick = { confirmClearPackets = true },
                    enabled = packets.isNotEmpty()
                ) {
                    Icon(Icons.Rounded.DeleteSweep, "Xóa log gói tin")
                }
            }
        }

        item {
            Row(
                modifier = Modifier.horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                listOf("ALL", "RISK", "DNS", "TLS", "HTTP", "TCP", "UDP", "SYSLOG", "NETFLOW").forEach { tag ->
                    FilterChip(
                        selected = selectedProto == tag,
                        onClick = { selectedProto = tag },
                        label = { Text(if (tag == "RISK") "Chặn/Rủi ro" else tag, fontSize = 11.5.sp) },
                        shape = RoundedCornerShape(50)
                    )
                }
            }
        }

        if (!vpnRunning && !collectorRunning && packets.isEmpty()) {
            item {
                HyperCard(padding = 20.dp) {
                    Column(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(Icons.Rounded.VerifiedUser, null, tint = HyperColors.HyperBlue, modifier = Modifier.size(36.dp))
                        Text("DPI Packet Inspector đang tắt", color = p.textPrimary, fontWeight = FontWeight.Bold)
                        Text(
                            "Bật DPI Firewall Shield để kiểm tra từng gói tin TCP/UDP/DNS/TLS SNI/HTTP theo thời gian thực hoặc bật Syslog/NetFlow Collector để nhận toàn bộ lưu lượng từ Router công ty.",
                            color = p.textSecondary,
                            fontSize = 12.sp
                        )
                        HyperPrimaryButton(
                            text = "Bật DPI Packet Shield ngay",
                            icon = Icons.Rounded.VerifiedUser,
                            modifier = Modifier.fillMaxWidth(),
                            onClick = onToggleVpnRequest
                        )
                    }
                }
            }
        }

        items(filtered.take(250), key = { it.id }) { pkt ->
            val badgeColor = when {
                pkt.action == PacketAction.BLOCKED -> HyperColors.HyperCrimson
                pkt.risk.weight >= RiskLevel.HIGH.weight -> HyperColors.HyperCrimson
                pkt.risk == RiskLevel.MEDIUM -> HyperColors.HyperAmber
                pkt.protocol == PacketProtocol.DNS -> HyperColors.HyperCyan
                pkt.protocol == PacketProtocol.TLS -> HyperColors.HyperEmerald
                pkt.protocol == PacketProtocol.SYSLOG -> HyperColors.HyperIndigo
                else -> HyperColors.HyperBlue
            }

            HyperCard(
                padding = 12.dp,
                cornerRadius = 18.dp,
                onClick = { inspectedPacket = pkt }
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(
                        modifier = Modifier.weight(1f).horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        HyperBadge(pkt.protocol.name, badgeColor)
                        if (pkt.action == PacketAction.BLOCKED) {
                            HyperBadge("BLOCKED", HyperColors.HyperCrimson)
                        }
                        Text(pkt.sourceEngine, color = p.textMuted, fontFamily = FontFamily.Monospace, fontSize = 10.sp)
                    }
                    Spacer(Modifier.width(6.dp))
                    Text("${pkt.sizeBytes}B • ${formatTimestamp(pkt.timestampMs)}", color = p.textMuted, fontFamily = FontFamily.Monospace, fontSize = 10.5.sp)
                }
                Spacer(Modifier.height(5.dp))
                Text(
                    text = "${pkt.srcIp}:${pkt.srcPort}  ->  ${pkt.dstIp}:${pkt.dstPort}",
                    color = p.textPrimary,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    fontSize = 12.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                if (pkt.hostOrSni.isNotBlank() || pkt.l7Summary.isNotBlank()) {
                    Text(
                        text = pkt.l7Summary.ifBlank { pkt.hostOrSni },
                        color = if (pkt.action == PacketAction.BLOCKED) HyperColors.HyperCrimson else p.textSecondary,
                        fontSize = 11.5.sp,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.padding(top = 2.dp)
                    )
                }
            }
        }
    }

    inspectedPacket?.let { pkt ->
        AlertDialog(
            onDismissRequest = { inspectedPacket = null },
            title = { Text("Phân tích Gói tin #${pkt.id} (${pkt.protocol.name})", fontWeight = FontWeight.Bold, fontSize = 16.sp) },
            text = {
                Column(
                    modifier = Modifier.verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Text("Nguồn: ${pkt.srcIp}:${pkt.srcPort}", fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                    Text("Đích:  ${pkt.dstIp}:${pkt.dstPort}", fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                    Text("Hướng: ${pkt.direction.name} • TTL: ${pkt.ttl} • Kích thước: ${pkt.sizeBytes}B", fontSize = 12.sp)
                    if (pkt.tcpFlags.isNotBlank()) Text("TCP Flags: ${pkt.tcpFlags}", fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                    if (pkt.hostOrSni.isNotBlank()) Text("SNI / Host: ${pkt.hostOrSni}", color = HyperColors.HyperBlue, fontWeight = FontWeight.SemiBold, fontSize = 12.5.sp)
                    if (pkt.l7Summary.isNotBlank()) Text("L7 DPI: ${pkt.l7Summary}", fontSize = 12.sp)
                    if (pkt.threatReason.isNotBlank()) Text("Cảnh báo: ${pkt.threatReason}", color = HyperColors.HyperCrimson, fontWeight = FontWeight.SemiBold, fontSize = 12.sp)
                    if (pkt.hexPreview.isNotBlank()) {
                        Surface(shape = RoundedCornerShape(12.dp), color = Color(0xFF0C111B)) {
                            Text(
                                text = pkt.hexPreview,
                                color = Color(0xFF93C5FD),
                                fontFamily = FontFamily.Monospace,
                                fontSize = 9.5.sp,
                                lineHeight = 13.sp,
                                modifier = Modifier.padding(8.dp)
                            )
                        }
                    }
                    Spacer(Modifier.height(4.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.horizontalScroll(rememberScrollState())) {
                        AssistChip(
                            onClick = {
                                val ok = vm.repo.addFirewallRule(RuleType.BLOCK_IP, pkt.dstIp, "Chặn từ Packet Inspector")
                                vm.postToast(if (ok) "Đã chặn IP đích ${pkt.dstIp}" else "IP ${pkt.dstIp} không hợp lệ hoặc đã tồn tại")
                                inspectedPacket = null
                            },
                            label = { Text("Chặn IP ${pkt.dstIp}", fontSize = 11.sp, color = HyperColors.HyperCrimson) }
                        )
                        if (pkt.hostOrSni.isNotBlank()) {
                            AssistChip(
                                onClick = {
                                    val ok = vm.repo.addFirewallRule(RuleType.BLOCK_DOMAIN, pkt.hostOrSni, "Chặn SNI/Domain từ DPI")
                                    vm.postToast(if (ok) "Đã chặn tên miền ${pkt.hostOrSni}" else "Domain ${pkt.hostOrSni} không hợp lệ hoặc đã tồn tại")
                                    inspectedPacket = null
                                },
                                label = { Text("Chặn Domain", fontSize = 11.sp, color = HyperColors.HyperCrimson) }
                            )
                        }
                        if (pkt.dstPort > 0) {
                            AssistChip(
                                onClick = {
                                    val ok = vm.repo.addFirewallRule(RuleType.BLOCK_PORT, pkt.dstPort.toString(), "Chặn cổng đích ${pkt.dstPort}")
                                    vm.postToast(if (ok) "Đã chặn cổng ${pkt.dstPort}" else "Cổng ${pkt.dstPort} không hợp lệ hoặc đã tồn tại")
                                    inspectedPacket = null
                                },
                                label = { Text("Chặn Port ${pkt.dstPort}", fontSize = 11.sp) }
                            )
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { inspectedPacket = null }) { Text("Đóng") }
            }
        )
    }

    if (confirmClearPackets) {
        AlertDialog(
            onDismissRequest = { confirmClearPackets = false },
            title = { Text("Xóa toàn bộ log gói tin DPI?") },
            text = { Text("Toàn bộ ${packets.size} gói tin đang hiển thị trong bộ đệm trực tiếp sẽ bị xóa.") },
            confirmButton = {
                HyperPrimaryButton(
                    text = "Xóa gói tin",
                    accentColor = HyperColors.HyperCrimson,
                    compact = true,
                    onClick = {
                        vm.repo.clearPackets()
                        confirmClearPackets = false
                        vm.postToast("Đã xóa sạch log gói tin DPI")
                    }
                )
            },
            dismissButton = {
                TextButton(onClick = { confirmClearPackets = false }) { Text("Hủy") }
            }
        )
    }
}

@Composable
private fun FirewallDlpTab(
    vm: MainViewModel,
    onToggleVpnRequest: () -> Unit,
    onShareFile: (String) -> Unit
) {
    val p = LocalHyperPalette.current
    val rules by vm.repo.rules.collectAsState()
    val dlpStats by vm.repo.dlpStats.collectAsState()
    val dlpThreshold by vm.repo.dlpThresholdMb.collectAsState()
    val vpnRunning by vm.repo.vpnRunning.collectAsState()
    val vpnMode by vm.repo.vpnMode.collectAsState()
    val pcapRecording by vm.repo.pcapRecording.collectAsState()
    val lastPcap by vm.repo.lastPcapPath.collectAsState()

    var showAddRule by remember { mutableStateOf(false) }
    var rulePendingDelete by remember { mutableStateOf<FirewallRule?>(null) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // VPN Mode + PCAP + DLP Threshold Card
        item {
            HyperCard {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Chế độ Bảo vệ DPI & PCAP", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                        Text(vpnMode.subtitleVi, color = p.textSecondary, fontSize = 11.5.sp)
                    }
                    Spacer(Modifier.width(8.dp))
                    Switch(checked = vpnRunning, onCheckedChange = { onToggleVpnRequest() })
                }
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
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
                Spacer(Modifier.height(10.dp))
                var dlpSlider by remember(dlpThreshold) { mutableFloatStateOf(dlpThreshold.toFloat()) }
                Text("Ngưỡng cảnh báo tuồn dữ liệu ra WAN (DLP): ${dlpSlider.roundToInt()} MB / đích", color = p.textPrimary, fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold)
                Slider(
                    value = dlpSlider,
                    onValueChange = { dlpSlider = it },
                    onValueChangeFinished = { vm.repo.setDlpThresholdMb(dlpSlider.roundToInt()) },
                    valueRange = 5f..500f
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    HyperOutlineButton(
                        text = if (pcapRecording) "Dừng ghi .PCAP" else "Ghi gói .PCAP",
                        icon = Icons.Rounded.FiberManualRecord,
                        accentColor = if (pcapRecording) HyperColors.HyperCrimson else null,
                        modifier = Modifier.weight(1f),
                        onClick = { vm.togglePcapRecording() }
                    )
                    if (lastPcap != null) {
                        HyperPrimaryButton(
                            text = if (pcapRecording) "Đang ghi..." else "Xuất Wireshark",
                            icon = Icons.Rounded.FileDownload,
                            enabled = !pcapRecording,
                            modifier = Modifier.weight(1f),
                            onClick = { lastPcap?.let(onShareFile) }
                        )
                    }
                }
            }
        }

        // Firewall Rules Header
        item {
            HyperSectionTitle(
                title = "Luật Tường lửa Chủ động (${rules.size})",
                actionText = "+ Thêm luật",
                onAction = { showAddRule = true }
            )
        }

        items(rules, key = { it.id }) { rule ->
            HyperCard(padding = 12.dp, cornerRadius = 18.dp) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                            HyperBadge(rule.type.labelVi, HyperColors.HyperBlue)
                            if (rule.hitCount > 0) {
                                HyperBadge("${rule.hitCount} lần chặn", HyperColors.HyperCrimson)
                            }
                        }
                        Spacer(Modifier.height(4.dp))
                        Text(rule.value, color = p.textPrimary, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
                        if (rule.description.isNotBlank()) {
                            Text(rule.description, color = p.textSecondary, fontSize = 11.5.sp)
                        }
                    }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Switch(checked = rule.enabled, onCheckedChange = { vm.repo.toggleFirewallRule(rule.id) })
                        IconButton(onClick = { rulePendingDelete = rule }) {
                            Icon(Icons.Rounded.DeleteOutline, "Xóa luật", tint = p.textMuted, modifier = Modifier.size(19.dp))
                        }
                    }
                }
            }
        }

        // DLP Top Outbound WAN Destinations
        item {
            HyperSectionTitle(title = "Giám sát Dữ liệu đi ra WAN (DLP Exfiltration)")
        }

        if (dlpStats.isEmpty()) {
            item {
                HyperCard(padding = 14.dp) {
                    Text("Chưa có lưu lượng WAN nào được ghi nhận. Bật DPI Firewall để theo dõi dung lượng tải lên từng IP/Domain bên ngoài.", color = p.textSecondary, fontSize = 12.sp)
                }
            }
        } else {
            items(dlpStats.take(20), key = { it.ip }) { st ->
                HyperCard(padding = 12.dp, cornerRadius = 18.dp) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(st.destination, color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 13.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Text("IP: ${st.ip} • ${st.packetCount} gói", color = p.textMuted, fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                        }
                        Column(horizontalAlignment = Alignment.End) {
                            Text("OUT ${formatBytes(st.bytesOut)}", color = if (st.flaggedExfil) HyperColors.HyperCrimson else HyperColors.HyperBlue, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                            Text("IN ${formatBytes(st.bytesIn)}", color = HyperColors.HyperEmerald, fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                        }
                    }
                }
            }
        }
    }

    if (showAddRule) {
        var type by remember { mutableStateOf(RuleType.BLOCK_DOMAIN) }
        var value by remember { mutableStateOf("") }
        var desc by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showAddRule = false },
            title = { Text("Thêm Luật Tường lửa / Chặn DLP") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.horizontalScroll(rememberScrollState())) {
                        RuleType.entries.forEach { t ->
                            FilterChip(selected = type == t, onClick = { type = t }, label = { Text(t.labelVi, fontSize = 11.sp) })
                        }
                    }
                    OutlinedTextField(
                        value = value,
                        onValueChange = { value = it },
                        label = {
                            Text(
                                when (type) {
                                    RuleType.BLOCK_DOMAIN -> "Domain / Wildcard (VD: *.tiktok.com)"
                                    RuleType.BLOCK_IP -> "IP hoặc CIDR (VD: 185.220.0.0/16)"
                                    RuleType.BLOCK_PORT -> "Cổng hoặc dải (VD: 23 hoặc 6660-6669)"
                                    RuleType.ALLOW_DOMAIN -> "Domain / Wildcard được phép (VD: *.company.com)"
                                    RuleType.ALLOW_IP -> "IP hoặc CIDR được phép (VD: 192.168.1.50)"
                                }
                            )
                        },
                        singleLine = true
                    )
                    OutlinedTextField(
                        value = desc,
                        onValueChange = { desc = it },
                        label = { Text("Ghi chú quản trị") },
                        singleLine = true
                    )
                }
            },
            confirmButton = {
                HyperPrimaryButton(
                    text = "Lưu luật",
                    compact = true,
                    enabled = value.isNotBlank(),
                    onClick = {
                        if (value.isNotBlank()) {
                            val ok = vm.repo.addFirewallRule(type, value, desc)
                            if (ok) {
                                showAddRule = false
                                vm.postToast("Đã thêm luật tường lửa: ${value.trim()}")
                            } else {
                                vm.postToast("Luật không hợp lệ hoặc đã tồn tại (kiểm tra định dạng IP/CIDR/Port/Domain)")
                            }
                        }
                    }
                )
            },
            dismissButton = { TextButton(onClick = { showAddRule = false }) { Text("Hủy") } }
        )
    }

    rulePendingDelete?.let { target ->
        AlertDialog(
            onDismissRequest = { rulePendingDelete = null },
            title = { Text("Xóa luật tường lửa?") },
            text = {
                Text("Bạn có chắc muốn xóa luật ${target.type.labelVi} '${target.value}' khỏi danh sách chặn không?")
            },
            confirmButton = {
                HyperPrimaryButton(
                    text = "Xóa luật",
                    accentColor = HyperColors.HyperCrimson,
                    compact = true,
                    onClick = {
                        vm.repo.deleteFirewallRule(target.id)
                        vm.postToast("Đã xóa luật tường lửa: ${target.value}")
                        rulePendingDelete = null
                    }
                )
            },
            dismissButton = {
                TextButton(onClick = { rulePendingDelete = null }) { Text("Hủy") }
            }
        )
    }
}

@Composable
private fun SecurityAlertsTab(
    vm: MainViewModel,
    onAnalyzeAlertWithAi: (SecurityAlert) -> Unit
) {
    val p = LocalHyperPalette.current
    val alerts by vm.repo.alerts.collectAsState()
    val aiBusy by vm.aiBusy.collectAsState()
    var confirmClearAlerts by remember { mutableStateOf(false) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 108.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        item {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                HyperTonalButton(
                    text = "Đánh dấu đã xem",
                    icon = Icons.Rounded.DoneAll,
                    compact = true,
                    enabled = alerts.isNotEmpty(),
                    modifier = Modifier.weight(1f),
                    onClick = { vm.repo.acknowledgeAllAlerts() }
                )
                HyperOutlineButton(
                    text = "Xóa lịch sử",
                    icon = Icons.Rounded.DeleteSweep,
                    accentColor = HyperColors.HyperCrimson,
                    compact = true,
                    enabled = alerts.isNotEmpty(),
                    modifier = Modifier.weight(1f),
                    onClick = { confirmClearAlerts = true }
                )
            }
        }

        if (alerts.isEmpty()) {
            item {
                HyperCard(padding = 22.dp) {
                    Text("Hệ thống sạch — chưa có cảnh báo IDS / DLP / ARP nào.", color = p.textSecondary, fontSize = 13.sp)
                }
            }
        } else {
            items(alerts, key = { it.id }) { a ->
                val c = severityColor(a.severity)
                HyperCard(padding = 13.dp, cornerRadius = 18.dp) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Row(
                            modifier = Modifier.weight(1f).horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Box(Modifier.size(8.dp).clip(CircleShape).background(c))
                            HyperBadge(a.severity.labelVi, c)
                            HyperBadge(a.category.labelVi, HyperColors.HyperIndigo)
                        }
                        Spacer(Modifier.width(6.dp))
                        Text(formatTimestamp(a.timestampMs), color = p.textMuted, fontFamily = FontFamily.Monospace, fontSize = 10.5.sp)
                    }
                    Spacer(Modifier.height(6.dp))
                    Text(a.title, color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
                    Text(a.detail, color = p.textSecondary, fontSize = 12.sp, modifier = Modifier.padding(top = 2.dp))
                    if (a.sourceIp.isNotBlank() || a.targetIp.isNotBlank()) {
                        Text(
                            text = "Src: ${a.sourceIp.ifBlank { "—" }}  •  Dst: ${a.targetIp.ifBlank { "—" }}",
                            color = p.textMuted,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            modifier = Modifier.padding(top = 4.dp)
                        )
                    }
                    Spacer(Modifier.height(8.dp))
                    HyperTonalButton(
                        text = if (aiBusy) "AI đang phân tích..." else "AI phân tích cảnh báo này",
                        icon = Icons.Rounded.AutoAwesome,
                        accentColor = HyperColors.HyperIndigo,
                        compact = true,
                        enabled = !aiBusy,
                        modifier = Modifier.fillMaxWidth(),
                        onClick = { onAnalyzeAlertWithAi(a) }
                    )
                }
            }
        }
    }

    if (confirmClearAlerts) {
        AlertDialog(
            onDismissRequest = { confirmClearAlerts = false },
            title = { Text("Xóa toàn bộ lịch sử cảnh báo?") },
            text = { Text("Toàn bộ ${alerts.size} cảnh báo IDS / DLP / ARP trong Profile hiện tại sẽ bị xóa khỏi danh sách.") },
            confirmButton = {
                HyperPrimaryButton(
                    text = "Xóa hết",
                    accentColor = HyperColors.HyperCrimson,
                    compact = true,
                    onClick = {
                        vm.repo.clearAlerts()
                        confirmClearAlerts = false
                        vm.postToast("Đã xóa sạch lịch sử cảnh báo")
                    }
                )
            },
            dismissButton = {
                TextButton(onClick = { confirmClearAlerts = false }) { Text("Hủy") }
            }
        )
    }
}
