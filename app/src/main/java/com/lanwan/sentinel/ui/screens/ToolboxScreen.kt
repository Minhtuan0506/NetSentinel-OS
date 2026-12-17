package com.lanwan.sentinel.ui.screens

import android.content.ClipData
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Send
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.ClipEntry
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.lanwan.sentinel.data.OuiDatabase
import com.lanwan.sentinel.engine.wan.DnsWhoisSubnetTools
import com.lanwan.sentinel.model.UpnpPortMapping
import com.lanwan.sentinel.ui.MainViewModel
import com.lanwan.sentinel.ui.components.*
import com.lanwan.sentinel.ui.theme.HyperColors
import com.lanwan.sentinel.ui.theme.HyperType
import com.lanwan.sentinel.ui.theme.LocalHyperPalette
import kotlinx.coroutines.launch

private enum class NetTool(val label: String) {
    DEEP_AUDIT("Deep Audit"),
    MESH_PRO("Mesh Pro"),
    FORENSICS("Forensics Pro"),
    GW_AUDIT("Gateway TLS/Sec"),
    PING("Ping Pro"),
    TRACEROUTE("Traceroute"),
    PORTS("Port Scan"),
    DNS_DIG("DNS Dig"),
    WHOIS("WHOIS"),
    SUBNET("CIDR / VLSM"),
    RAW_SOCKET("TCP/UDP Craft"),
    WOL("Wake-on-LAN"),
    OUI("MAC OUI")
}

@Composable
fun ToolboxScreen(vm: MainViewModel) {
    val localNet by vm.repo.localNetwork.collectAsStateWithLifecycle()
    var selectedToolName by rememberSaveable { mutableStateOf(NetTool.DEEP_AUDIT.name) }
    val selectedTool = NetTool.entries.firstOrNull { it.name == selectedToolName } ?: NetTool.DEEP_AUDIT
    val toolLabels = remember { NetTool.entries.map { it.label } }

    Column(modifier = Modifier.fillMaxSize()) {
        Box(modifier = Modifier.padding(horizontal = 16.dp, vertical = 6.dp)) {
            HyperSinglePillTabs(
                tabs = toolLabels,
                selectedIndex = NetTool.entries.indexOf(selectedTool),
                onSelect = { idx -> selectedToolName = NetTool.entries[idx].name },
                scrollable = true
            )
        }

        Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
            when (selectedTool) {
                NetTool.DEEP_AUDIT -> DeepAuditToolView(vm, localNet.gatewayIp.ifBlank { "192.168.1.1" })
                NetTool.MESH_PRO -> MeshProToolView(vm)
                NetTool.FORENSICS -> ForensicsProToolView(vm)
                NetTool.GW_AUDIT -> GatewayAuditToolView(vm, localNet.gatewayIp.ifBlank { "192.168.1.1" })
                NetTool.PING -> PingToolView(vm, localNet.gatewayIp.ifBlank { "1.1.1.1" })
                NetTool.TRACEROUTE -> TracerouteToolView(vm)
                NetTool.PORTS -> PortScannerToolView(vm, localNet.gatewayIp.ifBlank { "192.168.1.1" })
                NetTool.DNS_DIG -> DnsDigToolView(vm)
                NetTool.WHOIS -> WhoisToolView(vm)
                NetTool.SUBNET -> SubnetCalculatorView(localNet.subnetCidr.ifBlank { "192.168.1.0/24" })
                NetTool.RAW_SOCKET -> RawSocketToolView(vm, localNet.gatewayIp.ifBlank { "192.168.1.1" })
                NetTool.WOL -> WakeOnLanToolView(vm)
                NetTool.OUI -> OuiLookupToolView()
            }
        }
    }
}

@Composable
private fun DeepAuditToolView(vm: MainViewModel, defaultTarget: String) {
    val p = LocalHyperPalette.current
    val audit by vm.repo.lastDeepAuditReport.collectAsStateWithLifecycle()
    val busy by vm.deepAuditBusy.collectAsStateWithLifecycle()
    val status by vm.deepAuditStatus.collectAsStateWithLifecycle()
    val toolBusy by vm.toolBusy.collectAsStateWithLifecycle()
    val customPortOut by vm.customPortScanOutput.collectAsStateWithLifecycle()
    var scanIp by remember(defaultTarget) { mutableStateOf(defaultTarget) }
    var portSpec by remember { mutableStateOf("1-1024") }
    var upnpPendingDelete by remember { mutableStateOf<Triple<String, String, UpnpPortMapping>?>(null) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            HyperCard {
                Text("Tổng Kiểm Toán Sâu (12 Giao thức • UPnP NAT • SNMP ARP • ONT Ẩn • Kernel)", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
                Spacer(Modifier.height(6.dp))
                Text(
                    "Kiểm chứng gói tin thực (ADB 5555 CNXN, SMBv1/Signing, Redis, MQTT ẩn danh, Docker 2375, VNC, FTP anon, Telnet, RTSP Camera, DNS CHAOS, HTTP /.env/.git, TLS Cert), trích xuất cổng NAT UPnP IGD, bảng ARP thật từ Router SNMP, săn Modem GPON/ONT ẩn sau Double-NAT & đọc tầng Kernel/Root Android.",
                    color = p.textSecondary,
                    fontSize = 12.sp,
                    lineHeight = 17.sp
                )
                Spacer(Modifier.height(10.dp))
                HyperPrimaryButton(
                    text = if (busy) "Đang chạy Tổng Kiểm Toán Sâu..." else "Chạy Tổng Kiểm Toán Toàn Hệ Thống",
                    icon = Icons.Rounded.GppBad,
                    accentColor = HyperColors.HyperCrimson,
                    enabled = !busy,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = { vm.runFullSystemDeepAudit() }
                )
                if (busy || status.isNotBlank()) {
                    Spacer(Modifier.height(6.dp))
                    Text(status, color = HyperColors.HyperCrimson, fontSize = 11.5.sp)
                }
            }
        }

        val rep = audit
        if (rep != null && rep.auditedAtMs > 0L) {
            item {
                val dossier = buildString {
                    appendLine("=== NETSENTINEL DEEP SYSTEM AUDIT DOSSIER (v2.5) ===")
                    appendLine(rep.summaryLine)
                    appendLine("\n--- 1) VERIFIED WIRE-LEVEL FINDINGS (${rep.exploitFindings.size}) ---")
                    if (rep.exploitFindings.isEmpty()) {
                        appendLine("Không phát hiện lỗ hổng xác nhận nào trên 12 giao thức.")
                    } else {
                        rep.exploitFindings.forEachIndexed { idx, f ->
                            appendLine("${idx + 1}. [${f.severity.name} | CVSS ${f.cvssScore}] ${f.targetIp}:${f.port}/${f.protocol} — ${f.title}")
                            appendLine("   WireProof  : ${f.wireProof}")
                            appendLine("   Remediation: ${f.remediation}")
                        }
                    }
                    rep.upnpIgdReport?.let { u ->
                        appendLine("\n--- 2) UPNP IGD NAT PORT MAPPINGS (${u.portMappings.size} total, ${u.riskyMappingsCount} risky) ---")
                        appendLine("Gateway=${u.gatewayIp} | ExternalIP=${u.externalIp.ifBlank { "N/A" }} | Status=${u.connectionStatus.ifBlank { "N/A" }} | Uptime=${u.uptimeSeconds}s")
                        if (u.errorNote.isNotBlank()) appendLine("Note: ${u.errorNote}")
                        u.portMappings.forEach { m ->
                            appendLine("  * ${m.protocol} WAN:${m.externalPort} -> ${m.internalClient}:${m.internalPort} (enabled=${m.enabled}, desc='${m.description}')")
                        }
                    }
                    if (rep.snmpHarvestedMacs.isNotEmpty()) {
                        appendLine("\n--- 3) SNMP ROUTER ARP HARVEST (${rep.snmpHarvestedMacs.size} real MACs) ---")
                        if (rep.snmpRouterSystemInfo.isNotBlank()) appendLine("Router: ${rep.snmpRouterSystemInfo}")
                        rep.snmpHarvestedMacs.entries.take(40).forEach { (ip, mac) -> appendLine("  * $ip -> $mac") }
                    }
                    if (rep.upstreamModems.isNotEmpty()) {
                        appendLine("\n--- 4) HIDDEN UPSTREAM GPON / ONT MODEMS (${rep.upstreamModems.size}) ---")
                        rep.upstreamModems.forEach { um ->
                            appendLine("  * Hop ${um.hopNumber} ${um.ip} (${um.reachableVia}): ${um.notes}")
                            appendLine("    TR-069=${um.signature.tr069Exposed} | BasicAuth=${um.signature.httpCleartextBasicAuth} | TLS=${um.signature.tlsSubjectCn}")
                        }
                    }
                    rep.kernelReport?.let { kr ->
                        appendLine("\n--- 5) ANDROID KERNEL / ROOT TELEMETRY ---")
                        appendLine(kr.rawDiagnostics)
                        if (kr.listeningSockets.isNotEmpty()) {
                            appendLine("Listening Sockets (${kr.listeningSockets.size}):")
                            kr.listeningSockets.take(20).forEach { s ->
                                appendLine("  * ${s.protocol} ${s.localAddr}:${s.localPort} (${s.state}) uid=${s.uid} ${s.processName}")
                            }
                        }
                    }
                }
                CopyableTerminalBox(
                    title = "DEEP AUDIT WIRE DOSSIER",
                    text = dossier.trim(),
                    textColor = Color(0xFFFCA5A5),
                    onCopied = { vm.postToast("Đã copy toàn bộ Hồ sơ Kiểm toán Sâu") }
                )
            }
            val upnp = rep.upnpIgdReport
            if (upnp != null && upnp.portMappings.isNotEmpty()) {
                item {
                    HyperCard(padding = 14.dp) {
                        Text(
                            "Cổng NAT UPnP IGD (${upnp.portMappings.size}) — ${upnp.gatewayIp}",
                            color = p.textPrimary,
                            fontWeight = FontWeight.Bold,
                            fontSize = 14.sp
                        )
                        Spacer(Modifier.height(6.dp))
                        upnp.portMappings.forEach { m ->
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 4.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(Modifier.weight(1f)) {
                                    Text(
                                        "${m.protocol} WAN:${m.externalPort} -> ${m.internalClient}:${m.internalPort}",
                                        style = HyperType.codeMono,
                                        color = p.textPrimary,
                                        fontWeight = FontWeight.SemiBold
                                    )
                                    if (m.description.isNotBlank()) {
                                        Text(m.description, color = p.textSecondary, fontSize = 11.sp)
                                    }
                                }
                                HyperOutlineButton(
                                    text = "Xóa port NAT",
                                    compact = true,
                                    accentColor = HyperColors.HyperCrimson,
                                    enabled = upnp.controlUrl.isNotBlank() && upnp.serviceType.isNotBlank(),
                                    onClick = { upnpPendingDelete = Triple(upnp.controlUrl, upnp.serviceType, m) }
                                )
                            }
                        }
                    }
                }
            }
        }

        item {
            HyperCard {
                Text("Quét Dải Cổng Mở rộng (1–1024 hoặc tùy chỉnh tới 4096 cổng)", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = scanIp,
                    onValueChange = { scanIp = it },
                    label = { Text("IP mục tiêu (LAN / Router / Camera / Server)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(Modifier.height(6.dp))
                OutlinedTextField(
                    value = portSpec,
                    onValueChange = { portSpec = it },
                    label = { Text("Dải cổng (VD: 1-1024 hoặc 21-25,80,443,554,3000-9000)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(Modifier.height(8.dp))
                Row(modifier = Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf("1-1024", "top", "tv", "cam", "router", "8000-9200").forEach { preset ->
                        FilterChip(
                            selected = portSpec == preset,
                            onClick = { portSpec = preset },
                            label = { Text(preset, fontSize = 11.5.sp) }
                        )
                    }
                }
                Spacer(Modifier.height(8.dp))
                HyperPrimaryButton(
                    text = if (toolBusy) "Đang quét dải cổng..." else "Quét Dải Cổng & Grab Banner",
                    icon = Icons.Rounded.Radar,
                    accentColor = HyperColors.HyperBlue,
                    enabled = !toolBusy,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = { vm.runToolboxCustomPortScan(scanIp, portSpec) }
                )
                if (customPortOut.isNotBlank()) {
                    Spacer(Modifier.height(8.dp))
                    CopyableTerminalBox(
                        title = "CUSTOM PORT SCANNER OUTPUT",
                        text = customPortOut,
                        textColor = Color(0xFF93C5FD),
                        onCopied = { vm.postToast("Đã copy kết quả quét cổng") }
                    )
                }
            }
        }
    }

    upnpPendingDelete?.let { (controlUrl, serviceType, mapping) ->
        AlertDialog(
            onDismissRequest = { upnpPendingDelete = null },
            title = { Text("Xóa ánh xạ cổng UPnP NAT?", fontWeight = FontWeight.Bold) },
            text = {
                Text("Thao tác này gửi DeletePortMapping tới Router để đóng ${mapping.protocol} cổng WAN ${mapping.externalPort} -> ${mapping.internalClient}:${mapping.internalPort}.")
            },
            confirmButton = {
                HyperPrimaryButton(
                    text = "Xóa port NAT",
                    accentColor = HyperColors.HyperCrimson,
                    compact = true,
                    onClick = {
                        vm.deleteUpnpMappingConfirmed(
                            controlUrl = controlUrl,
                            serviceType = serviceType,
                            externalPort = mapping.externalPort,
                            protocol = mapping.protocol,
                            confirmedByUser = true
                        )
                        upnpPendingDelete = null
                    }
                )
            },
            dismissButton = { TextButton(onClick = { upnpPendingDelete = null }) { Text("Hủy") } }
        )
    }
}

@Composable
private fun MeshProToolView(vm: MainViewModel) {
    val p = LocalHyperPalette.current
    val mesh by vm.repo.lastMeshReport.collectAsStateWithLifecycle()
    val busy by vm.meshBusy.collectAsStateWithLifecycle()

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            HyperCard {
                Text("Wi-Fi Mesh Topology, Backhaul & Roaming Pro", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
                Spacer(Modifier.height(6.dp))
                Text(
                    "Gom cụm tất cả radio 2.4/5/6GHz cùng SSID thành từng Node Mesh vật lý, đối chiếu IP LAN từng Node, bắt lỗi Sticky Client, trùng kênh Backhaul, chuẩn 802.11r/k/v và phát hiện Rogue Mesh giả mạo.",
                    color = p.textSecondary,
                    fontSize = 12.sp,
                    lineHeight = 17.sp
                )
                Spacer(Modifier.height(10.dp))
                HyperPrimaryButton(
                    text = if (busy) "Đang quét & phân tích cụm Mesh..." else "Chạy kiểm tra Mesh Pro ngay",
                    icon = Icons.Rounded.WifiTethering,
                    accentColor = HyperColors.HyperIndigo,
                    enabled = !busy,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = { vm.runStandaloneMeshAudit() }
                )
            }
        }
        val m = mesh
        if (m != null && m.analyzedAtMs > 0L) {
            item {
                val report = buildString {
                    appendLine("=== NETSENTINEL WI-FI MESH PRO AUDIT ===")
                    appendLine("SSID        : ${m.ssid.ifBlank { "N/A" }}")
                    appendLine("Topology    : ${if (m.isMeshDetected) "MULTI-NODE MESH" else "SINGLE AP"} (${m.nodeCount} nodes / ${m.radioCount} radios)")
                    appendLine("Health/Roam : Mesh=${m.meshHealthScore}/100 | Roaming=${m.roamingScore}/100")
                    appendLine("StickyClient: ${m.stickyClientDetected} (connected=${m.connectedRssiDbm}dBm vs strongest=${m.strongestRssiDbm}dBm, delta=+${m.stickyClientDeltaDbm}dB)")
                    appendLine("Overlap/Rogue: backhaulOverlap=${m.backhaulOverlapCount} | rogueMesh=${m.rogueMeshCount}")
                    appendLine("\n--- PHYSICAL NODES (${m.nodes.size}) ---")
                    m.nodes.forEachIndexed { idx, n ->
                        appendLine("${idx + 1}. [${n.role}] ${n.label}")
                        appendLine("   BSSID=${n.primaryBssid} | LAN=${n.matchedLanIp.ifBlank { "unmapped" }} | RSSI=${n.bestRssiDbm}dBm | ${n.wifiStandardLabel}")
                        appendLine("   Bands=${n.bands.joinToString("/")} | CH=${n.channels.joinToString(",")} | 11r=${n.supports80211r} 11k=${n.supports80211k} 11v=${n.supports80211v}")
                    }
                    if (m.issues.isNotEmpty()) {
                        appendLine("\n--- MESH ISSUES (${m.issues.size}) ---")
                        m.issues.forEachIndexed { i, s -> appendLine("${i + 1}. $s") }
                    }
                    if (m.recommendations.isNotEmpty()) {
                        appendLine("\n--- RECOMMENDATIONS ---")
                        m.recommendations.forEach { appendLine("* $it") }
                    }
                }
                CopyableTerminalBox(
                    title = "MESH PRO DIAGNOSTIC REPORT",
                    text = report.trim(),
                    textColor = Color(0xFFA5B4FC),
                    onCopied = { vm.postToast("Đã copy báo cáo Mesh Pro") }
                )
            }
        }
    }
}

@Composable
private fun ForensicsProToolView(vm: MainViewModel) {
    val p = LocalHyperPalette.current
    val forensics by vm.repo.lastForensicsReport.collectAsStateWithLifecycle()
    val busy by vm.forensicsBusy.collectAsStateWithLifecycle()
    val sweepStatus by vm.fullSweepStatus.collectAsStateWithLifecycle()

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            HyperCard {
                Text("Deep Forensics Pro (Bufferbloat • Path-MTU • NAT/CGNAT • DNS Hijack • IPv6)", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
                Spacer(Modifier.height(6.dp))
                Text(
                    "Đo 5 nhịp đa tầng (GW/DNS/1.1.1.1/8.8.8.8), kiểm tra Bufferbloat khi tải nặng, Path-MTU DF 1472B, Double NAT/CGNAT 100.64.0.0/10, bẫy NXDOMAIN Sinkhole & rò rỉ IPv6 Dual-Stack.",
                    color = p.textSecondary,
                    fontSize = 12.sp,
                    lineHeight = 17.sp
                )
                Spacer(Modifier.height(10.dp))
                HyperPrimaryButton(
                    text = if (busy) "Đang chạy 10 cảm biến đo sâu..." else "Chạy Deep Forensics Pro ngay",
                    icon = Icons.Rounded.Science,
                    accentColor = HyperColors.HyperCyan,
                    enabled = !busy,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = { vm.runStandaloneDeepForensics() }
                )
                if (busy && sweepStatus.isNotBlank()) {
                    Spacer(Modifier.height(6.dp))
                    Text(sweepStatus, color = HyperColors.HyperBlue, fontSize = 11.5.sp, fontWeight = FontWeight.Medium)
                }
            }
        }
        val rep = forensics
        if (rep != null && rep.capturedAtMs > 0L) {
            item {
                val consoleText = buildString {
                    appendLine("=== NETSENTINEL DEEP FORENSICS PRO ===")
                    appendLine("Bottleneck : ${rep.bottleneckOrigin.labelVi}")
                    appendLine("Detail     : ${rep.bottleneckExplanationVi}")
                    if (rep.bufferbloatGrade.isNotBlank()) {
                        appendLine("Bufferbloat: Grade ${rep.bufferbloatGrade} (idle=${rep.bufferbloatIdleMs.toInt()}ms -> loaded=${rep.bufferbloatLoadedMs.toInt()}ms, +${rep.bufferbloatDeltaMs.toInt()}ms)")
                    }
                    if (rep.mtuNote.isNotBlank()) appendLine("Path-MTU   : ${if (rep.mtuProbeOk) "OK" else "FRAGMENTED"} — ${rep.mtuNote}")
                    appendLine("IPv6 Stack : active=${rep.ipv6Active}${if (rep.ipv6LeakWarning.isNotBlank()) " | WARN: ${rep.ipv6LeakWarning}" else ""}")
                    if (rep.natPathSummary.isNotBlank()) appendLine("NAT Path   : ${rep.natPathSummary}")
                    appendLine("DNS Bench  : Local=${rep.localDnsLookupMs}ms vs 1.1.1.1=${rep.cloudflareDnsLookupMs}ms | Hijack=${rep.dnsHijackSuspected}")
                    if (rep.httpsHandshakeMs > 0) appendLine("TLS 443    : ${rep.httpsHandshakeMs}ms | CaptivePortal=${rep.captivePortalDetected}")
                    if (rep.wifiInterferenceSummary.isNotBlank()) appendLine("Wi-Fi RF   : score=${rep.wifiCongestionScore}/100 — ${rep.wifiInterferenceSummary}")
                    if (rep.hiddenFaults.isNotEmpty()) {
                        appendLine("\n--- HIDDEN FAULTS (${rep.hiddenFaults.size}) ---")
                        rep.hiddenFaults.forEachIndexed { idx, f -> appendLine("${idx + 1}. $f") }
                    }
                }
                CopyableTerminalBox(
                    title = "DEEP FORENSICS OUTPUT",
                    text = consoleText.trim(),
                    textColor = Color(0xFF6EE7B7),
                    onCopied = { vm.postToast("Đã copy báo cáo Deep Forensics") }
                )
            }
        }
    }
}

@Composable
private fun GatewayAuditToolView(vm: MainViewModel, defaultIp: String) {
    val p = LocalHyperPalette.current
    val audit by vm.toolboxGwAudit.collectAsStateWithLifecycle()
    val busy by vm.toolBusy.collectAsStateWithLifecycle()
    var targetIp by remember(defaultIp) { mutableStateOf(defaultIp) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            HyperCard {
                Text("Gateway / Router Hardware & TLS Security Auditor", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
                Spacer(Modifier.height(6.dp))
                Text(
                    "Đọc dấu vân tay phần cứng Modem/Router/Switch: cổng quản trị mở, HTTP Title/Server/BasicAuth, chứng chỉ TLS X.509 SHA-256, SSH Banner, SNMPv2c 'public', TR-069 (7547) & UPnP (1900).",
                    color = p.textSecondary,
                    fontSize = 12.sp,
                    lineHeight = 17.sp
                )
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = targetIp,
                        onValueChange = { targetIp = it },
                        label = { Text("IP Gateway / Router") },
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp)
                    )
                    HyperPrimaryButton(
                        text = if (busy) "Đang dò..." else "Audit",
                        icon = Icons.Rounded.VerifiedUser,
                        accentColor = HyperColors.HyperIndigo,
                        enabled = !busy && targetIp.isNotBlank(),
                        modifier = Modifier.heightIn(min = 52.dp),
                        onClick = { vm.runToolboxGatewayAudit(targetIp) }
                    )
                }
            }
        }
        val sig = audit
        if (sig != null && sig.probedAtMs > 0L) {
            item {
                val report = buildString {
                    appendLine("=== GATEWAY HARDWARE & TLS AUDIT ===")
                    appendLine("Target IP     : ${sig.gatewayIp}")
                    appendLine("Vendor / Model: ${sig.vendor.ifBlank { "Unknown" }} / ${sig.modelHint.ifBlank { "Unknown" }}")
                    appendLine("Open Ports    : ${sig.openMgmtPorts.joinToString(", ").ifBlank { "None" }}")
                    if (sig.httpTitle.isNotBlank()) appendLine("HTTP Title    : ${sig.httpTitle}")
                    if (sig.httpServer.isNotBlank()) appendLine("HTTP Server   : ${sig.httpServer}")
                    appendLine("HTTP BasicAuth: ${if (sig.httpCleartextBasicAuth) "EXPOSED (Cleartext!)" else "No"}")
                    if (sig.tlsCertThumbprint.isNotBlank()) {
                        appendLine("TLS Subject CN: ${sig.tlsSubjectCn.ifBlank { "—" }}")
                        appendLine("TLS SHA-256   : ${sig.tlsCertThumbprint}")
                        appendLine("TLS SelfSigned: ${sig.tlsSelfSigned}")
                    }
                    if (sig.sshBanner.isNotBlank()) appendLine("SSH Banner    : ${sig.sshBanner}")
                    if (sig.snmpSysDescr.isNotBlank()) appendLine("SNMP 'public' : EXPOSED — ${sig.snmpSysDescr}")
                    appendLine("TR-069 (7547) : ${if (sig.tr069Exposed) "EXPOSED" else "Closed"}")
                    appendLine("UPnP (1900)   : ${if (sig.upnpExposed) "EXPOSED" else "Closed"}")
                }
                CopyableTerminalBox(
                    title = "GATEWAY HARDWARE & TLS AUDIT",
                    text = report.trim(),
                    textColor = Color(0xFF93C5FD),
                    onCopied = { vm.postToast("Đã copy kết quả Gateway TLS Audit") }
                )
            }
        }
    }
}

@Composable
private fun PingToolView(vm: MainViewModel, defaultHost: String) {
    val p = LocalHyperPalette.current
    val running by vm.pingRunning.collectAsStateWithLifecycle()
    val log by vm.pingToolLog.collectAsStateWithLifecycle()
    val history by vm.pingToolHistory.collectAsStateWithLifecycle()
    var host by remember(defaultHost) { mutableStateOf(defaultHost) }

    val valid = history.filter { it >= 0 }
    val loss = if (history.isEmpty()) 0 else (history.count { it < 0 } * 100 / history.size)

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            HyperCard {
                Text("Ping Pro (ICMP / TCP RTT & Packet Loss)", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(value = host, onValueChange = { host = it }, label = { Text("IP / Domain") }, modifier = Modifier.weight(1f), singleLine = true, shape = RoundedCornerShape(14.dp))
                    HyperPrimaryButton(
                        text = if (running) "Dừng" else "Ping",
                        icon = if (running) Icons.Rounded.Stop else Icons.Rounded.PlayArrow,
                        accentColor = if (running) HyperColors.HyperCrimson else HyperColors.HyperBlue,
                        enabled = running || host.isNotBlank(),
                        modifier = Modifier.heightIn(min = 52.dp),
                        onClick = { vm.togglePingTool(host) }
                    )
                }
                if (history.isNotEmpty()) {
                    Spacer(Modifier.height(8.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        HyperBadge("Avg ${if (valid.isEmpty()) "-" else "${valid.average().toInt()}ms"}", HyperColors.HyperBlue)
                        HyperBadge("Min ${valid.minOrNull() ?: "-"}ms", HyperColors.HyperEmerald)
                        HyperBadge("Max ${valid.maxOrNull() ?: "-"}ms", HyperColors.HyperAmber)
                        HyperBadge("Loss $loss%", if (loss > 0) HyperColors.HyperCrimson else HyperColors.HyperEmerald)
                    }
                }
            }
        }
        item {
            CopyableTerminalBox(
                title = "PING PRO LOG",
                text = log.joinToString("\n").ifBlank { "Nhập IP hoặc tên miền rồi bấm Ping..." },
                textColor = Color(0xFF6EE7B7),
                onCopied = { vm.postToast("Đã copy log Ping Pro") },
                onClear = if (log.isNotEmpty()) ({ vm.clearPingToolLog() }) else null
            )
        }
    }
}

@Composable
private fun TracerouteToolView(vm: MainViewModel) {
    val p = LocalHyperPalette.current
    val hops by vm.tracerouteHops.collectAsStateWithLifecycle()
    val running by vm.tracerouteRunning.collectAsStateWithLifecycle()
    var host by remember { mutableStateOf("1.1.1.1") }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        item {
            HyperCard {
                Text("Traceroute (Theo vết từng Hop định tuyến)", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(value = host, onValueChange = { host = it }, label = { Text("Đích WAN / LAN") }, modifier = Modifier.weight(1f), singleLine = true, shape = RoundedCornerShape(14.dp))
                    HyperPrimaryButton(
                        text = if (running) "Đang dò..." else "Trace",
                        icon = Icons.Rounded.Route,
                        enabled = !running && host.isNotBlank(),
                        modifier = Modifier.heightIn(min = 52.dp),
                        onClick = { vm.runTracerouteTool(host) }
                    )
                }
            }
        }
        items(hops, key = { it.ttl }, contentType = { "traceroute_hop" }) { hop ->
            HyperCard(padding = 12.dp, cornerRadius = 16.dp) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text("Hop ${hop.ttl.toString().padStart(2, '0')}   ${hop.hopIp}", color = p.textPrimary, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, fontSize = 12.5.sp)
                    HyperBadge(
                        if (hop.rttMs >= 0) "${hop.rttMs} ms" else "* * *",
                        if (hop.reachedTarget) HyperColors.HyperEmerald else if (hop.rttMs >= 0) HyperColors.HyperBlue else p.textMuted
                    )
                }
            }
        }
    }
}

@Composable
private fun PortScannerToolView(vm: MainViewModel, defaultIp: String) {
    val p = LocalHyperPalette.current
    val results by vm.toolboxPortResults.collectAsStateWithLifecycle()
    val busy by vm.toolBusy.collectAsStateWithLifecycle()
    var ip by remember(defaultIp) { mutableStateOf(defaultIp) }
    var ports by remember { mutableStateOf("21,22,23,53,80,443,445,554,3306,3389,8000,8080,8291,8728,37777") }
    var lastScannedTarget by remember(defaultIp) { mutableStateOf("") }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        item {
            HyperCard {
                Text("Quét Cổng & Banner Grabbing tùy chỉnh", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(value = ip, onValueChange = { ip = it }, label = { Text("IP / Hostname đích") }, modifier = Modifier.fillMaxWidth(), singleLine = true)
                Spacer(Modifier.height(6.dp))
                OutlinedTextField(value = ports, onValueChange = { ports = it }, label = { Text("Cổng (VD: 22,80,443 hoặc 1-1024)") }, modifier = Modifier.fillMaxWidth(), singleLine = true)
                Spacer(Modifier.height(10.dp))
                HyperPrimaryButton(
                    text = if (busy) "Đang quét cổng & banner..." else "Quét cổng ngay",
                    icon = Icons.Rounded.Security,
                    enabled = !busy && ip.isNotBlank() && ports.isNotBlank(),
                    modifier = Modifier.fillMaxWidth(),
                    onClick = {
                        lastScannedTarget = ip.trim()
                        vm.runToolboxPortScan(ip, ports)
                    }
                )
            }
        }
        if (!busy && lastScannedTarget.isNotBlank() && results.isEmpty()) {
            item {
                HyperCard(padding = 16.dp) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Icon(Icons.Rounded.VerifiedUser, null, tint = HyperColors.HyperEmerald, modifier = Modifier.size(24.dp))
                        Column {
                            Text(
                                "0 cổng mở trên $lastScannedTarget",
                                color = p.textPrimary,
                                fontWeight = FontWeight.Bold,
                                fontSize = 13.5.sp
                            )
                            Text(
                                "Không phát hiện cổng TCP nào phản hồi trong dải vừa quét (tất cả đều đóng hoặc bị lọc).",
                                color = p.textSecondary,
                                fontSize = 12.sp
                            )
                        }
                    }
                }
            }
        }
        items(results, key = { it.port }, contentType = { "port_finding" }) { pf ->
            HyperCard(padding = 12.dp, cornerRadius = 16.dp) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    Text("TCP/${pf.port} • ${pf.service}", color = p.textPrimary, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                    HyperBadge(pf.risk.labelVi, riskColor(pf.risk))
                }
                if (pf.banner.isNotBlank()) Text("Banner: ${pf.banner}", color = HyperColors.HyperBlue, fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                if (pf.note.isNotBlank()) Text(pf.note, color = p.textSecondary, fontSize = 11.5.sp)
            }
        }
    }
}

@Composable
private fun DnsDigToolView(vm: MainViewModel) {
    val p = LocalHyperPalette.current
    val result by vm.dnsDigResult.collectAsStateWithLifecycle()
    val busy by vm.toolBusy.collectAsStateWithLifecycle()
    var domain by remember { mutableStateOf("google.com") }
    var server by remember { mutableStateOf("1.1.1.1") }
    var recType by remember { mutableStateOf("A") }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        item {
            HyperCard {
                Text("DNS Dig (RFC 1035 Wire Protocol)", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = domain, onValueChange = { domain = it }, label = { Text("Domain") }, modifier = Modifier.weight(0.6f), singleLine = true)
                    OutlinedTextField(value = server, onValueChange = { server = it }, label = { Text("DNS Server") }, modifier = Modifier.weight(0.4f), singleLine = true)
                }
                Spacer(Modifier.height(6.dp))
                Row(modifier = Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf("A", "AAAA", "MX", "NS", "TXT", "CNAME", "PTR", "SOA").forEach { t ->
                        FilterChip(selected = recType == t, onClick = { recType = t }, label = { Text(t, fontSize = 11.5.sp) })
                    }
                }
                Spacer(Modifier.height(8.dp))
                HyperPrimaryButton(
                    text = if (busy) "Đang truy vấn DNS..." else "Truy vấn DNS $recType",
                    icon = Icons.Rounded.Dns,
                    enabled = !busy && domain.isNotBlank(),
                    modifier = Modifier.fillMaxWidth(),
                    onClick = { vm.runDnsDigTool(domain, recType, server) }
                )
            }
        }
        result?.let { r ->
            item {
                HyperCard {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            "${r.domain} (${r.recordType}) @ ${r.server}",
                            color = p.textPrimary,
                            fontWeight = FontWeight.Bold,
                            fontSize = 13.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f)
                        )
                        Spacer(Modifier.width(8.dp))
                        HyperBadge("${r.rcode} • ${r.rttMs}ms", if (r.rcode == "NOERROR") HyperColors.HyperEmerald else HyperColors.HyperCrimson)
                    }
                    if (r.error != null) Text(r.error, color = HyperColors.HyperCrimson, fontSize = 12.sp)
                    Spacer(Modifier.height(6.dp))
                    if (r.answers.isEmpty()) {
                        Text("Không có bản ghi Answer trả về.", color = p.textSecondary, fontSize = 12.sp)
                    } else {
                        r.answers.forEach { ans ->
                            Text("${ans.type}  TTL=${ans.ttl}s  ->  ${ans.value}", color = HyperColors.HyperBlue, fontFamily = FontFamily.Monospace, fontSize = 12.sp, modifier = Modifier.padding(vertical = 2.dp))
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun WhoisToolView(vm: MainViewModel) {
    val p = LocalHyperPalette.current
    val output by vm.whoisOutput.collectAsStateWithLifecycle()
    val busy by vm.toolBusy.collectAsStateWithLifecycle()
    var query by remember { mutableStateOf("cloudflare.com") }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            HyperCard {
                Text("WHOIS Lookup (TCP 43 + Auto IANA Referral)", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(value = query, onValueChange = { query = it }, label = { Text("IP WAN hoặc Domain") }, modifier = Modifier.weight(1f), singleLine = true, shape = RoundedCornerShape(14.dp))
                    HyperPrimaryButton(
                        text = if (busy) "..." else "Tra cứu",
                        icon = Icons.Rounded.Search,
                        enabled = !busy && query.isNotBlank(),
                        modifier = Modifier.heightIn(min = 52.dp),
                        onClick = { vm.runWhoisTool(query) }
                    )
                }
            }
        }
        if (output.isNotBlank()) {
            item {
                CopyableTerminalBox(
                    title = "WHOIS RECORD",
                    text = output.take(6000),
                    textColor = Color(0xFFE2E8F0),
                    onCopied = { vm.postToast("Đã copy kết quả WHOIS") }
                )
            }
        }
    }
}

@Composable
private fun SubnetCalculatorView(defaultCidr: String) {
    val p = LocalHyperPalette.current
    var cidr by remember(defaultCidr) { mutableStateOf(defaultCidr) }
    val calc = remember(cidr) { DnsWhoisSubnetTools.calculateSubnet(cidr) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            HyperCard {
                Text("Tính toán Chia mạng CIDR / Subnet / VLSM", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = cidr,
                    onValueChange = { cidr = it },
                    label = { Text("Nhập IP/Prefix (VD: 10.20.0.1/22)") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace)
                )
            }
        }
        item {
            calc.fold(
                onSuccess = { c ->
                    HyperCard {
                        Text("Kết quả Subnet ${c.inputCidr}", color = HyperColors.HyperBlue, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                        Spacer(Modifier.height(6.dp))
                        CalcRow("Network Address", c.networkAddress)
                        CalcRow("Broadcast Address", c.broadcastAddress)
                        CalcRow("Subnet Mask", c.subnetMask)
                        CalcRow("Wildcard Mask (ACL)", c.wildcardMask)
                        CalcRow("First Usable Host", c.firstHost)
                        CalcRow("Last Usable Host", c.lastHost)
                        CalcRow("Usable Hosts", "${c.usableHosts} / ${c.totalAddresses}")
                        CalcRow("Phân loại IP", c.addressClass)
                        CalcRow("Binary Mask", c.binaryMask)
                        if (c.splitHalves.isNotEmpty()) {
                            Spacer(Modifier.height(8.dp))
                            Text("Chia đôi VLSM (2 Subnet con):", color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 12.5.sp)
                            c.splitHalves.forEach { s ->
                                Text("• $s", color = HyperColors.HyperEmerald, fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                            }
                        }
                    }
                },
                onFailure = { err ->
                    HyperCard { Text("Định dạng không hợp lệ: ${err.message}", color = HyperColors.HyperCrimson, fontSize = 12.sp) }
                }
            )
        }
    }
}

@Composable
private fun CalcRow(k: String, v: String) {
    val p = LocalHyperPalette.current
    Row(
        Modifier.fillMaxWidth().padding(vertical = 3.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.Top
    ) {
        Text(k, color = p.textMuted, fontSize = 12.sp)
        Spacer(Modifier.width(10.dp))
        Text(
            text = v,
            color = p.textPrimary,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.SemiBold,
            fontSize = 12.sp,
            textAlign = TextAlign.End,
            modifier = Modifier.weight(1f)
        )
    }
}

@Composable
private fun RawSocketToolView(vm: MainViewModel, defaultHost: String) {
    val p = LocalHyperPalette.current
    val output by vm.rawSocketOutput.collectAsStateWithLifecycle()
    val busy by vm.toolBusy.collectAsStateWithLifecycle()
    var host by remember(defaultHost) { mutableStateOf(defaultHost) }
    var port by remember { mutableStateOf("80") }
    var isUdp by remember { mutableStateOf(false) }
    var isHex by remember { mutableStateOf(false) }
    var payload by remember(defaultHost) { mutableStateOf("HEAD / HTTP/1.0\\r\\nHost: $defaultHost\\r\\n\\r\\n") }
    val portValid = remember(port) { RouterInputValidator.isValidPort(port) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            HyperCard {
                Text("Raw TCP / UDP Packet Crafter & Response Inspector", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = host, onValueChange = { host = it }, label = { Text("Host / IP") }, modifier = Modifier.weight(0.66f), singleLine = true)
                    OutlinedTextField(
                        value = port,
                        onValueChange = { port = it },
                        label = { Text("Port") },
                        isError = !portValid,
                        modifier = Modifier.weight(0.34f),
                        singleLine = true
                    )
                }
                if (!portValid) {
                    Text(
                        text = "Cổng phải là số nguyên từ 1 đến 65535",
                        color = HyperColors.HyperCrimson,
                        fontSize = 11.sp,
                        modifier = Modifier.padding(top = 4.dp)
                    )
                }
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(vertical = 6.dp)
                ) {
                    FilterChip(selected = !isUdp, onClick = { isUdp = false }, label = { Text("TCP") })
                    FilterChip(selected = isUdp, onClick = { isUdp = true }, label = { Text("UDP") })
                    FilterChip(selected = !isHex, onClick = { isHex = false }, label = { Text("ASCII") })
                    FilterChip(selected = isHex, onClick = { isHex = true }, label = { Text("HEX") })
                }
                OutlinedTextField(
                    value = payload,
                    onValueChange = { payload = it },
                    label = { Text(if (isHex) "Hex bytes (VD: 48 45 4C 4C 4F)" else "Payload (hỗ trợ \\r\\n)") },
                    modifier = Modifier.fillMaxWidth(),
                    textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                )
                Spacer(Modifier.height(10.dp))
                HyperPrimaryButton(
                    text = if (busy) "Đang gửi gói..." else "Gửi gói Raw ${if (isUdp) "UDP" else "TCP"}",
                    icon = Icons.AutoMirrored.Rounded.Send,
                    enabled = !busy && host.isNotBlank() && portValid,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = {
                        val validPort = RouterInputValidator.parseStrictlyValidatedPort(port) ?: return@HyperPrimaryButton
                        vm.runRawSocketTool(host, validPort, isUdp, payload, isHex)
                    }
                )
            }
        }
        if (output.isNotBlank()) {
            item {
                CopyableTerminalBox(
                    title = "RAW SOCKET RESPONSE",
                    text = output,
                    textColor = Color(0xFF93C5FD),
                    onCopied = { vm.postToast("Đã copy kết quả Raw Socket") }
                )
            }
        }
    }
}

@Composable
private fun WakeOnLanToolView(vm: MainViewModel) {
    val p = LocalHyperPalette.current
    val devices by vm.repo.devices.collectAsStateWithLifecycle()
    val macDevices = remember(devices) { devices.filter { it.mac.isNotBlank() }.take(12) }
    var mac by remember { mutableStateOf("") }
    var targetIp by remember { mutableStateOf("") }
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            HyperCard {
                Text("Wake-on-LAN (Bật Máy tính / Server từ xa)", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = mac,
                    onValueChange = { mac = it },
                    label = { Text("Địa chỉ MAC (VD: D4:BE:D9:11:22:33)") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace)
                )
                Spacer(Modifier.height(6.dp))
                OutlinedTextField(
                    value = targetIp,
                    onValueChange = { targetIp = it },
                    label = { Text("IP đích / Directed Broadcast (tùy chọn — kiểm chứng bật lại)") },
                    placeholder = { Text("VD: 192.168.1.50") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace)
                )
                if (macDevices.isNotEmpty()) {
                    Spacer(Modifier.height(8.dp))
                    Text("Chọn nhanh thiết bị trong LAN:", color = p.textSecondary, fontSize = 11.5.sp)
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState())
                            .padding(top = 4.dp),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        macDevices.forEach { d ->
                            AssistChip(
                                onClick = {
                                    mac = d.mac
                                    targetIp = d.ip
                                },
                                label = { Text("${d.displayName.take(16)} (${d.mac.takeLast(8)})", fontSize = 11.sp) }
                            )
                        }
                    }
                }
                Spacer(Modifier.height(10.dp))
                HyperPrimaryButton(
                    text = "Gửi Magic Packet (UDP 9)",
                    icon = Icons.Rounded.PowerSettingsNew,
                    enabled = mac.isNotBlank(),
                    modifier = Modifier.fillMaxWidth(),
                    onClick = { vm.sendWakeOnLan(mac, targetIp.trim()) }
                )
            }
        }
    }
}

@Composable
private fun OuiLookupToolView() {
    val p = LocalHyperPalette.current
    var query by remember { mutableStateOf("") }
    val allOuiList = remember { OuiDatabase.allVendors() }
    val lookupRes = remember(query) { if (query.length >= 6) OuiDatabase.lookup(query) else null }
    val allVendors = remember(query, allOuiList) {
        val q = query.trim().lowercase()
        allOuiList.filter {
            q.isEmpty() || it.first.lowercase().contains(q) || it.second.lowercase().contains(q)
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        item {
            HyperCard {
                Text("Tra cứu Hãng Phần cứng MAC OUI (Offline)", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    label = { Text("Nhập MAC hoặc tên hãng (MikroTik, Hikvision, Cisco...)") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true
                )
                lookupRes?.let { (vendor, cat) ->
                    Spacer(Modifier.height(8.dp))
                    HyperBadge("$vendor • ${cat.labelVi}", HyperColors.HyperBlue)
                }
            }
        }
        items(allVendors.take(60), key = { it.first }, contentType = { "oui_vendor" }) { (prefix, label) ->
            HyperCard(padding = 11.dp, cornerRadius = 14.dp) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text(prefix, color = HyperColors.HyperBlue, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, fontSize = 12.5.sp)
                    Spacer(Modifier.width(10.dp))
                    Text(label, color = p.textPrimary, fontSize = 12.sp, textAlign = TextAlign.End, modifier = Modifier.weight(1f))
                }
            }
        }
    }
}

@Composable
private fun CopyableTerminalBox(
    title: String,
    text: String,
    textColor: Color,
    onCopied: () -> Unit,
    onClear: (() -> Unit)? = null
) {
    val clipboard = LocalClipboard.current
    val clipScope = rememberCoroutineScope()
    Surface(shape = RoundedCornerShape(18.dp), color = Color(0xFF0C111B), modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = title,
                    color = Color(0xFF94A3B8),
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    fontSize = 10.sp
                )
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp), verticalAlignment = Alignment.CenterVertically) {
                    if (onClear != null) {
                        IconButton(onClick = onClear, modifier = Modifier.size(48.dp)) {
                            Icon(Icons.Rounded.DeleteSweep, contentDescription = "Xóa log", tint = Color(0xFFFCA5A5), modifier = Modifier.size(18.dp))
                        }
                    }
                    IconButton(
                        onClick = {
                            clipScope.launch {
                                clipboard.setClipEntry(ClipEntry(ClipData.newPlainText("NetSentinel", text)))
                            }
                            onCopied()
                        },
                        modifier = Modifier.size(48.dp)
                    ) {
                        Icon(Icons.Rounded.ContentCopy, contentDescription = "Copy", tint = Color(0xFF93C5FD), modifier = Modifier.size(18.dp))
                    }
                }
            }
            Spacer(Modifier.height(6.dp))
            Text(
                text = text,
                color = textColor,
                fontFamily = FontFamily.Monospace,
                fontSize = 11.sp,
                lineHeight = 16.sp
            )
        }
    }
}
