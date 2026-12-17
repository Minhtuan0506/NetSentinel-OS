package com.lanwan.sentinel.ui.screens

import android.content.ClipData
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.ClipEntry
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.lanwan.sentinel.engine.mgmt.TelemetryCollectorService
import com.lanwan.sentinel.ui.MainViewModel
import com.lanwan.sentinel.ui.components.*
import com.lanwan.sentinel.ui.theme.HyperColors
import com.lanwan.sentinel.ui.theme.HyperType
import com.lanwan.sentinel.ui.theme.LocalHyperPalette
import kotlinx.coroutines.launch
import java.util.Locale

@Composable
fun WanSecurityScreen(
    vm: MainViewModel,
    onShareFile: (String) -> Unit,
    onOpenAiHubSettings: () -> Unit = {}
) {
    val p = LocalHyperPalette.current
    val localNet by vm.repo.localNetwork.collectAsStateWithLifecycle()
    val wan by vm.repo.wanTelemetry.collectAsStateWithLifecycle()
    val pingTargets by vm.repo.pingTargets.collectAsStateWithLifecycle()
    val uniquePingTargets = remember(pingTargets) { pingTargets.distinctBy { it.host } }
    val slaMonitoring by vm.slaMonitoring.collectAsStateWithLifecycle()
    val speedBusy by vm.speedTestBusy.collectAsStateWithLifecycle()
    val exportingReport by vm.exportReportBusy.collectAsStateWithLifecycle()
    val sslResult by vm.sslAuditResult.collectAsStateWithLifecycle()
    val sslBusy by vm.sslBusy.collectAsStateWithLifecycle()

    var customSlaHost by remember { mutableStateOf("") }
    var sslHost by remember { mutableStateOf("cloudflare.com") }
    var sslPort by remember { mutableStateOf("443") }
    val sslPortValid = remember(sslPort) {
        sslPort.isBlank() || RouterInputValidator.isValidPort(sslPort)
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // 1. WAN & Perimeter Identity Card + Audit Report Export
        item(key = "wan_identity_card", contentType = "wan_identity_card") {
            HyperCard {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        "Thông tin Đường truyền WAN & Biên mạng",
                        color = p.textPrimary,
                        fontWeight = FontWeight.Bold,
                        fontSize = 15.5.sp,
                        modifier = Modifier.weight(1f)
                    )
                    IconButton(
                        modifier = Modifier.size(48.dp),
                        onClick = { vm.refreshNetworkAndWan() }
                    ) {
                        Icon(Icons.Rounded.Refresh, "Cập nhật WAN", tint = HyperColors.HyperBlue)
                    }
                }
                InfoRow("Public IPv4", wan.publicIp, HyperColors.HyperBlue)
                InfoRow("Nhà mạng (ISP)", wan.isp, p.textPrimary)
                InfoRow("ASN / Vị trí", "${wan.asn} • ${wan.city}, ${wan.country}", p.textSecondary)
                InfoRow("Gateway LAN", "${localNet.gatewayIp} (${localNet.gatewayMac.ifBlank { "MAC N/A" }})", p.textSecondary)
                InfoRow("DNS Servers", localNet.dnsServers.joinToString(", ").ifBlank { "—" }, p.textSecondary)
                InfoRow("Wi-Fi RF", if (localNet.wifiSsid.isNotBlank()) "${localNet.wifiSsid} • ${localNet.rssiDbm}dBm • ${localNet.linkSpeedMbps}Mbps (${localNet.frequencyMhz}MHz)" else localNet.transportType, p.textSecondary)

                Spacer(Modifier.height(8.dp))
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Icon(
                        if (wan.dnsIntegrityOk) Icons.Rounded.VerifiedUser else Icons.Rounded.Warning,
                        null,
                        tint = if (wan.dnsIntegrityOk) HyperColors.HyperEmerald else HyperColors.HyperCrimson,
                        modifier = Modifier.size(18.dp)
                    )
                    Text(wan.dnsIntegrityNote, color = if (wan.dnsIntegrityOk) HyperColors.HyperEmerald else HyperColors.HyperCrimson, fontSize = 12.sp, fontWeight = FontWeight.Medium)
                }

                Spacer(Modifier.height(10.dp))
                HyperPrimaryButton(
                    text = if (exportingReport) "Đang xuất báo cáo..." else "Xuất Báo cáo Kiểm toán LAN/WAN (.md)",
                    icon = Icons.Rounded.Description,
                    enabled = !exportingReport,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = {
                        vm.exportAuditReportAsync(
                            onReady = { file -> onShareFile(file.absolutePath) }
                        )
                    }
                )
            }
        }

        // 2. WAN Throughput SpeedTest Card
        item(key = "wan_speed_test", contentType = "wan_speed_test") {
            HyperCard {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Đo Băng thông Đường truyền WAN", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                        Text(wan.speedTestStatus, color = p.textSecondary, fontSize = 11.5.sp)
                    }
                    Spacer(Modifier.width(8.dp))
                    HyperPrimaryButton(
                        text = if (speedBusy) "Đang đo..." else "Đo tốc độ",
                        icon = Icons.Rounded.Speed,
                        compact = true,
                        enabled = !speedBusy,
                        onClick = { vm.runWanSpeedTest() }
                    )
                }
                Spacer(Modifier.height(10.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceEvenly) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Text("DOWNLOAD", color = p.textMuted, fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
                        Text(
                            text = String.format(Locale.US, "%.1f Mbps", wan.downloadMbps),
                            color = p.emeraldInk,
                            style = HyperType.metricHero,
                            fontSize = 20.sp
                        )
                    }
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Text("UPLOAD", color = p.textMuted, fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
                        Text(
                            text = String.format(Locale.US, "%.1f Mbps", wan.uploadMbps),
                            color = p.blueInk,
                            style = HyperType.metricHero,
                            fontSize = 20.sp
                        )
                    }
                }
            }
        }

        // 3. Multi-Target Continuous SLA Monitor
        item(key = "wan_sla_monitor", contentType = "wan_sla_monitor") {
            HyperCard {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Giám sát SLA Đa điểm (Latency / Jitter / Loss)", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                        Text("Phát hiện ngay rớt mạng Gateway / ISP / Server công ty", color = p.textSecondary, fontSize = 11.5.sp)
                    }
                    Spacer(Modifier.width(8.dp))
                    Switch(checked = slaMonitoring, onCheckedChange = { vm.toggleSlaMonitor() })
                }
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = customSlaHost,
                        onValueChange = { customSlaHost = it },
                        placeholder = { Text("Thêm IP Server / VPN / Domain công ty...", fontSize = 12.sp) },
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp)
                    )
                    HyperTonalButton(
                        text = "Thêm",
                        icon = Icons.Rounded.Add,
                        enabled = customSlaHost.isNotBlank(),
                        modifier = Modifier.heightIn(min = 52.dp),
                        onClick = {
                            if (customSlaHost.isNotBlank()) {
                                vm.addCustomSlaTarget(customSlaHost, customSlaHost)
                                customSlaHost = ""
                            }
                        }
                    )
                }
            }
        }

        items(uniquePingTargets, key = { it.host }, contentType = { "sla_target" }) { t ->
            val ok = t.lastRttMs >= 0 && t.lossPercent < 5.0
            val isDefaultTarget = t.label in setOf("LAN Gateway", "Company/ISP DNS", "Cloudflare WAN", "Google WAN")
            HyperCard(padding = 13.dp, cornerRadius = 18.dp) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(t.label, color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
                        Text(t.host, color = p.textMuted, fontFamily = FontFamily.Monospace, fontSize = 11.5.sp)
                    }
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        HyperBadge(
                            text = if (t.lastRttMs >= 0) "${t.lastRttMs} ms" else if (t.sent == 0) "Chờ đo" else "TIMEOUT",
                            color = if (t.sent == 0) HyperColors.HyperBlue else if (ok) HyperColors.HyperEmerald else HyperColors.HyperCrimson
                        )
                        if (!isDefaultTarget) {
                            IconButton(
                                onClick = { vm.removeCustomSlaTarget(t.host) },
                                modifier = Modifier.size(48.dp)
                            ) {
                                Icon(
                                    Icons.Rounded.Close,
                                    contentDescription = "Xóa điểm SLA",
                                    tint = p.textMuted,
                                    modifier = Modifier.size(18.dp)
                                )
                            }
                        }
                    }
                }
                if (t.sent > 0) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = String.format(
                            Locale.US,
                            "Min %dms • Avg %.1fms • Max %dms • Jitter %.1fms • Loss %.1f%% (%d/%d)",
                            t.minRttMs, t.avgRttMs, t.maxRttMs, t.jitterMs, t.lossPercent, t.lost, t.sent
                        ),
                        color = p.textSecondary,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 10.5.sp
                    )
                }
            }
        }

        // 4. SSL/TLS Certificate & Cipher Auditor
        item(key = "wan_ssl_auditor", contentType = "wan_ssl_auditor") {
            HyperCard {
                Text("Kiểm tra Chứng chỉ SSL/TLS & Mã hóa HTTPS", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = sslHost,
                        onValueChange = { sslHost = it },
                        label = { Text("Domain / IP HTTPS") },
                        modifier = Modifier.weight(0.68f),
                        singleLine = true
                    )
                    OutlinedTextField(
                        value = sslPort,
                        onValueChange = { sslPort = it },
                        label = { Text("Port") },
                        isError = !sslPortValid,
                        modifier = Modifier.weight(0.32f),
                        singleLine = true
                    )
                }
                Spacer(Modifier.height(10.dp))
                HyperPrimaryButton(
                    text = if (sslBusy) "Đang bắt tay TLS..." else "Kiểm tra SSL/TLS Certificate",
                    icon = Icons.Rounded.Https,
                    enabled = !sslBusy && sslHost.isNotBlank() && sslPortValid,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = {
                        val effectivePort = if (sslPort.isBlank()) 443 else (RouterInputValidator.parseStrictlyValidatedPort(sslPort) ?: 443)
                        vm.auditSslCertificate(sslHost, effectivePort)
                    }
                )

                sslResult?.let { res ->
                    Spacer(Modifier.height(10.dp))
                    if (res.error != null) {
                        Text("Lỗi TLS: ${res.error}", color = HyperColors.HyperCrimson, fontSize = 12.sp)
                    } else {
                        val expiryColor = when {
                            res.daysRemaining <= 14 -> HyperColors.HyperCrimson
                            res.daysRemaining <= 30 -> HyperColors.HyperAmber
                            else -> HyperColors.HyperEmerald
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            HyperBadge(res.protocol, HyperColors.HyperBlue)
                            HyperBadge("Còn ${res.daysRemaining} ngày", expiryColor)
                            if (res.isSelfSigned) HyperBadge("Self-Signed", HyperColors.HyperAmber)
                        }
                        Spacer(Modifier.height(6.dp))
                        Text("Cipher: ${res.cipherSuite}", color = p.textPrimary, fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                        Text("Subject: ${res.subject}", color = p.textSecondary, fontSize = 11.5.sp)
                        Text("Issuer: ${res.issuer}", color = p.textSecondary, fontSize = 11.5.sp)
                        Text("Hiệu lực: ${res.validFrom} -> ${res.validUntil}", color = p.textMuted, fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                        if (res.sans.isNotEmpty()) {
                            Text("SANs: ${res.sans.joinToString(", ")}", color = p.textSecondary, fontSize = 11.sp)
                        }
                    }
                }
            }
        }

        // 5. Company-wide Router Syslog & NetFlow Integration Recipe Card
        item(key = "wan_syslog_netflow", contentType = "wan_syslog_netflow") {
            val clipboard = LocalClipboard.current
            val clipScope = rememberCoroutineScope()
            val myIp = localNet.localIp.ifBlank { "<IP-DIEN-THOAI>" }
            val mikrotikSnippet = "# MikroTik RouterOS (Syslog + NetFlow v5):\n" +
                "/system logging action add name=sentinel target=remote remote=$myIp remote-port=${TelemetryCollectorService.SYSLOG_PORT}\n" +
                "/system logging add topics=firewall,critical,warning action=sentinel\n" +
                "/ip traffic-flow set enabled=yes\n" +
                "/ip traffic-flow target add dst-address=$myIp port=${TelemetryCollectorService.NETFLOW_PORT} version=5"
            HyperCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        "Đồng bộ Lưu lượng Toàn công ty (Syslog & NetFlow v5)",
                        color = p.textPrimary,
                        fontWeight = FontWeight.Bold,
                        fontSize = 14.5.sp,
                        modifier = Modifier.weight(1f)
                    )
                    IconButton(
                        onClick = {
                            clipScope.launch {
                                clipboard.setClipEntry(ClipEntry(ClipData.newPlainText("NetSentinel MikroTik", mikrotikSnippet)))
                            }
                            vm.postToast("Đã copy lệnh MikroTik Syslog/NetFlow vào Clipboard")
                        },
                        modifier = Modifier.size(48.dp)
                    ) {
                        Icon(
                            Icons.Rounded.ContentCopy,
                            contentDescription = "Copy lệnh MikroTik",
                            tint = HyperColors.HyperBlue,
                            modifier = Modifier.size(18.dp)
                        )
                    }
                }
                Text(
                    "Trên mạng Switch doanh nghiệp, để giám sát 100% gói tin mọi PC/Camera ra WAN ngay trên điện thoại này, hãy trỏ Syslog & Traffic-Flow từ Router chính về:",
                    color = p.textSecondary,
                    fontSize = 12.sp,
                    modifier = Modifier.padding(top = 4.dp)
                )
                Spacer(Modifier.height(8.dp))
                Surface(shape = RoundedCornerShape(14.dp), color = Color(0xFF0C111B), modifier = Modifier.fillMaxWidth()) {
                    Text(
                        text = mikrotikSnippet,
                        color = Color(0xFF7DD3FC),
                        style = HyperType.codeMono,
                        fontSize = 10.5.sp,
                        lineHeight = 15.sp,
                        modifier = Modifier.padding(12.dp)
                    )
                }
            }
        }

        // Canonical deep-link card to Multi-Provider AI Hub & VPS Settings
        item(key = "wan_ai_hub_link", contentType = "wan_ai_hub_link") {
            HyperCard(padding = 14.dp) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("AI Hub • VPS Cloud • Kho Keystore", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                        Text(
                            "Chỉnh Multi-Provider AI Hub, Token VPS & bảo mật Keystore tại một nơi duy nhất.",
                            color = p.textSecondary,
                            fontSize = 11.5.sp
                        )
                    }
                    Spacer(Modifier.width(8.dp))
                    HyperTonalButton(
                        text = "Mở AI Hub",
                        icon = Icons.Rounded.Key,
                        compact = true,
                        onClick = onOpenAiHubSettings
                    )
                }
            }
        }
    }
}

@Composable
private fun InfoRow(label: String, value: String, valueColor: Color) {
    val p = LocalHyperPalette.current
    Row(
        modifier = Modifier.fillMaxWidth().padding(vertical = 3.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.Top
    ) {
        Text(label, color = p.textMuted, fontSize = 12.sp)
        Spacer(Modifier.width(12.dp))
        Text(
            text = value,
            color = valueColor,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.Medium,
            fontSize = 12.sp,
            textAlign = TextAlign.End,
            modifier = Modifier.weight(1f)
        )
    }
}
