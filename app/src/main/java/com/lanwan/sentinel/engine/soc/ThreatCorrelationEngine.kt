package com.lanwan.sentinel.engine.soc

import com.lanwan.sentinel.data.OuiDatabase
import com.lanwan.sentinel.engine.dpi.PacketCodec
import com.lanwan.sentinel.model.*
import java.util.Locale

/**
 * Cross-Layer Enterprise Threat Correlation & Asset Fusion Engine.
 * Tightly links all subsystems together:
 *  1) Router DHCP/ARP -> LAN Inventory Asset Fusion (solves Android MAC visibility restriction!)
 *  2) Wi-Fi Spectrum × Company Site -> Evil Twin / Rogue AP detection
 *  3) Open Risky Ports × Live DPI/NetFlow WAN Traffic -> Active Exposed Host Exfiltration correlation
 *  4) Gateway MAC × DNS Integrity × Gateway SLA Loss -> MITM / Outage incident fusion
 *  5) Unified Risk Score & Actionable SOC Recommendations fed directly to UI & AI SOC!
 */
object ThreatCorrelationEngine {

    /**
     * Fuses authoritative DHCP lease entries from company RouterOS into our discovered LAN devices.
     * Populates real MAC addresses, hostnames, OUI hardware vendors, and categories even when Android blocks /proc/net/arp.
     */
    fun fuseRouterLeasesIntoDevices(
        existingDevices: List<NetworkDevice>,
        leases: List<DhcpLeaseEntry>,
        gatewayIp: String
    ): Pair<List<NetworkDevice>, Int> {
        if (leases.isEmpty()) return existingDevices to 0
        val byIp = existingDevices.associateBy { it.ip }.toMutableMap()
        var fusedCount = 0

        for (lease in leases) {
            if (lease.ip.isBlank() || lease.ip.count { it == '.' } != 3) continue
            val normMac = if (lease.mac.isNotBlank()) OuiDatabase.normalizeMac(lease.mac) else ""
            val (vendor, vendorCat) = OuiDatabase.lookup(normMac)
            val prev = byIp[lease.ip]
            if (prev != null) {
                val upgradedMac = if (prev.mac.isBlank() && normMac.isNotBlank()) normMac else prev.mac
                val upgradedHost = if (prev.hostname.isBlank() && lease.hostname.isNotBlank()) lease.hostname else prev.hostname
                val upgradedVendor = if (prev.vendor.startsWith("Không xác định") && !vendor.startsWith("Không xác định")) vendor else prev.vendor
                val upgradedCat = if (prev.category == DeviceCategory.UNKNOWN) {
                    OuiDatabase.inferCategoryFromSignals(
                        vendorCategory = vendorCat,
                        openPorts = prev.openPorts.map { it.port }.toSet(),
                        services = prev.discoveredServices,
                        hostname = upgradedHost,
                        isGateway = lease.ip == gatewayIp
                    )
                } else prev.category

                if (upgradedMac != prev.mac || upgradedHost != prev.hostname || upgradedVendor != prev.vendor) {
                    fusedCount++
                }
                val leaseOnline = lease.status.isBlank() ||
                    lease.status.equals("bound", ignoreCase = true) ||
                    lease.status.equals("unifi-online", ignoreCase = true) ||
                    lease.status.equals("unifi-client", ignoreCase = true)
                byIp[lease.ip] = prev.copy(
                    mac = upgradedMac,
                    hostname = upgradedHost,
                    vendor = upgradedVendor,
                    category = upgradedCat,
                    isOnline = prev.isOnline || leaseOnline,
                    discoveredServices = (prev.discoveredServices + "Router DHCP Lease (${lease.status.ifBlank { "bound" }})").distinct()
                )
            } else {
                fusedCount++
                val inferred = OuiDatabase.inferCategoryFromSignals(
                    vendorCategory = vendorCat,
                    openPorts = emptySet(),
                    services = listOf("Router DHCP"),
                    hostname = lease.hostname,
                    isGateway = lease.ip == gatewayIp
                )
                val leaseOnline = lease.status.isBlank() ||
                    lease.status.equals("bound", ignoreCase = true) ||
                    lease.status.equals("unifi-online", ignoreCase = true) ||
                    lease.status.equals("unifi-client", ignoreCase = true)
                byIp[lease.ip] = NetworkDevice(
                    ip = lease.ip,
                    mac = normMac,
                    hostname = lease.hostname,
                    vendor = vendor,
                    category = inferred,
                    isOnline = leaseOnline,
                    isGateway = lease.ip == gatewayIp,
                    discoveredServices = listOf("Router DHCP Lease")
                )
            }
        }
        return byIp.values.toList() to fusedCount
    }

    /**
     * Runs full cross-layer correlation across LAN, Wi-Fi RF, DPI Packets, DLP, Alerts, and WAN SLA.
     */
    fun correlate(
        localNet: LocalNetworkSnapshot,
        wan: WanTelemetry,
        wifiScan: WifiScanSnapshot,
        devices: List<NetworkDevice>,
        alerts: List<SecurityAlert>,
        packets: List<PacketRecord>,
        dlpStats: List<DlpDestinationStat>,
        pingTargets: List<PingTargetStats>,
        activeSite: CompanySiteProfile?,
        fusedFromRouterCount: Int = 0,
        mikrotikRest: MikroTikRestSnapshot? = null
    ): CorrelationReport {
        val findings = mutableListOf<CorrelatedFinding>()
        var penalty = 0
        var evilTwinCount = 0
        var exposedOutboundCount = 0

        // 1. Evil Twin / Rogue Wi-Fi AP Detection (Same SSID, suspicious downgrade or mismatched OUI/BSSID)
        val targetSsid = activeSite?.expectedSsid?.ifBlank { localNet.wifiSsid } ?: localNet.wifiSsid
        if (targetSsid.isNotBlank() && wifiScan.accessPoints.size >= 2) {
            val sameSsidAps = wifiScan.accessPoints.filter { it.ssid.equals(targetSsid, ignoreCase = true) }
            val hasSecureAp = sameSsidAps.any { !it.isInsecure }
            val insecureTwin = sameSsidAps.filter { it.isInsecure }
            if (hasSecureAp && insecureTwin.isNotEmpty()) {
                evilTwinCount += insecureTwin.size
                penalty += 25
                findings += CorrelatedFinding(
                    id = "corr-evil-twin",
                    severity = AlertSeverity.CRITICAL,
                    title = "Nghi vấn Evil Twin / Rogue AP giả mạo SSID '$targetSsid'!",
                    detail = "Phát hiện ${insecureTwin.size} AP trùng tên '$targetSsid' nhưng hạ cấp bảo mật (${insecureTwin.joinToString { "${it.bssid}/${it.securitySummary}" }}) trong khi AP chính đang mã hóa an toàn.",
                    recommendedAction = "Ngắt kết nối ngay, định vị vật lý AP giả theo RSSI mạnh nhất và kiểm tra cổng Switch."
                )
            }
            val vendors = sameSsidAps.map { it.vendor }.filter { !it.startsWith("Không xác định") }.distinct()
            if (vendors.size >= 2) {
                penalty += 10
                findings += CorrelatedFinding(
                    id = "corr-mixed-ap-vendor",
                    severity = AlertSeverity.WARNING,
                    title = "Nhiều hãng AP khác nhau cùng phát SSID '$targetSsid'",
                    detail = "Các hãng phát hiện: ${vendors.joinToString(", ")}. Xác nhận đây là thiết bị công ty hay AP cắm trái phép.",
                    recommendedAction = "Đối chiếu BSSID với danh sách AP đã duyệt trong hệ thống quản trị."
                )
            }
        }

        // 2. Exposed Risky Device × Active Outbound WAN Traffic Correlation
        val outboundBySrcIp = packets
            .filter { !PacketCodec.isPrivateOrLanIp(it.dstIp) && it.dstIp != "COLLECTOR" }
            .groupBy { it.srcIp }

        val riskyDevices = devices.filter { it.riskLevel.weight >= RiskLevel.HIGH.weight }
        for (dev in riskyDevices) {
            val outFlows = outboundBySrcIp[dev.ip].orEmpty()
            if (outFlows.isNotEmpty()) {
                exposedOutboundCount++
                penalty += 18
                val dstSummary = outFlows.map { it.hostOrSni.ifBlank { "${it.dstIp}:${it.dstPort}" } }.distinct().take(3).joinToString(", ")
                findings += CorrelatedFinding(
                    id = "corr-exposed-out-${dev.ip}",
                    severity = AlertSeverity.CRITICAL,
                    title = "Thiết bị có lỗ hổng (${dev.displayName}) đang gửi lưu lượng ra WAN!",
                    detail = "IP ${dev.ip} (${dev.category.labelVi}) mở cổng rủi ro [${dev.openPorts.filter { it.risk.weight >= RiskLevel.HIGH.weight }.joinToString { "${it.port}/${it.service}" }}] đồng thời gửi ${outFlows.size} luồng ra: $dstSummary.",
                    affectedIps = listOf(dev.ip),
                    recommendedAction = "Tách VLAN cô lập Internet cho thiết bị (đặc biệt Camera/NVR/DB) hoặc chặn IP đích trên Router."
                )
            }
        }

        // 3. Camera / NVR Exposure Audit
        val riskyCameras = devices.filter {
            it.category == DeviceCategory.CAMERA_NVR && it.openPorts.any { p -> p.port in setOf(23, 554, 34567, 80) }
        }
        if (riskyCameras.isNotEmpty()) {
            penalty += minOf(15, riskyCameras.size * 5)
            findings += CorrelatedFinding(
                id = "corr-cam-hardening",
                severity = AlertSeverity.HIGH,
                title = "${riskyCameras.size} Camera/NVR mở cổng quản trị/RTSP dễ bị tấn công",
                detail = "IPs: ${riskyCameras.joinToString { it.ip }} mở Telnet/HTTP/RTSP/XMeye. Cần kiểm tra xác thực Digest & chặn chiều ra WAN.",
                affectedIps = riskyCameras.map { it.ip },
                recommendedAction = "Mở tab Camera ONVIF trong chi tiết từng thiết bị để test luồng RTSP không mật khẩu và đặt vào VLAN Camera riêng."
            )
        }

        // 4. Rogue / Unauthorized Devices on LAN
        val rogues = devices.filter { it.isOnline && !it.isTrusted }
        if (rogues.isNotEmpty()) {
            penalty += minOf(20, rogues.size * 8)
            findings += CorrelatedFinding(
                id = "corr-rogues",
                severity = AlertSeverity.HIGH,
                title = "${rogues.size} thiết bị lạ / chưa cấp phép đang Online trong LAN",
                detail = rogues.take(5).joinToString(" • ") { "${it.ip} (${it.vendor})" },
                affectedIps = rogues.map { it.ip },
                recommendedAction = "Xác minh chủ sở hữu hoặc dùng MikroTik API chặn ngay trong Address-List."
            )
        }

        // 5. MITM / DNS Hijack / ARP Spoofing Fusion
        val arpAlerts = alerts.filter { !it.acknowledged && it.category == AlertCategory.ARP_SPOOF }
        if (arpAlerts.isNotEmpty() || !wan.dnsIntegrityOk) {
            penalty += 25
            findings += CorrelatedFinding(
                id = "corr-mitm-dns",
                severity = AlertSeverity.CRITICAL,
                title = "Nghi vấn can thiệp lớp mạng (ARP Spoof / DNS Hijack)",
                detail = buildString {
                    if (arpAlerts.isNotEmpty()) append("Phát hiện ${arpAlerts.size} cảnh báo đổi MAC Gateway. ")
                    if (!wan.dnsIntegrityOk) append("DNS bất thường: ${wan.dnsIntegrityNote}")
                },
                recommendedAction = "Bật ARP Inspection / DHCP Snooping trên Switch, cố định Static ARP Gateway và kiểm tra cấu hình DNS Router."
            )
        }

        // 6. DLP Outbound Exfiltration Correlation
        val flaggedDlp = dlpStats.filter { it.flaggedExfil }
        if (flaggedDlp.isNotEmpty()) {
            penalty += 20
            findings += CorrelatedFinding(
                id = "corr-dlp-exfil",
                severity = AlertSeverity.CRITICAL,
                title = "Phát hiện ${flaggedDlp.size} đích WAN có lưu lượng đẩy ra vượt ngưỡng DLP",
                detail = flaggedDlp.take(4).joinToString(" • ") { "${it.destination} (${it.bytesOut / 1024 / 1024} MB OUT)" },
                affectedIps = flaggedDlp.map { it.ip },
                recommendedAction = "Kiểm tra gói tin chi tiết, xuất file .pcap mở bằng Wireshark và thêm luật chặn IP/Domain nếu trái phép."
            )
        }

        // 7. WAN / Gateway SLA Degradation Correlation
        val degradedTargets = pingTargets.filter { it.sent >= 3 && (it.lossPercent >= 10.0 || it.jitterMs >= 45.0) }
        if (degradedTargets.isNotEmpty()) {
            penalty += 10
            findings += CorrelatedFinding(
                id = "corr-wan-sla",
                severity = AlertSeverity.WARNING,
                title = "Chất lượng đường truyền LAN/WAN suy giảm (${degradedTargets.size} mục tiêu)",
                detail = degradedTargets.joinToString(" • ") {
                    "${it.label}: Loss ${String.format(Locale.US, "%.1f", it.lossPercent)}%, Jitter ${String.format(Locale.US, "%.1f", it.jitterMs)}ms"
                },
                recommendedAction = "Chạy Traceroute xác định hop nghẽn cổ chai và kiểm tra tải CPU/Interface trên Router chính."
            )
        }

        // 8. Wi-Fi Severe Channel Congestion
        val severeChannels = wifiScan.congestion.filter { it.apCount + it.overlappingCount >= 6 }
        if (severeChannels.isNotEmpty()) {
            penalty += 5
            findings += CorrelatedFinding(
                id = "corr-wifi-rf",
                severity = AlertSeverity.INFO,
                title = "Nhiễu & chồng kênh Wi-Fi nặng trên ${severeChannels.size} kênh",
                detail = "Nên chuyển AP 2.4GHz sang kênh ${wifiScan.recommended24Channel} và 5GHz sang kênh ${wifiScan.recommended5Channel}.",
                recommendedAction = "Mở AI SOC chế độ 'Wi-Fi / Roaming' để lập kế hoạch phân kênh toàn văn phòng."
            )
        }

        // 9. Verified Deep Device-Level Faults (SNMP public, Cleartext HTTP Basic Auth, Unauth RTSP, Telnet/Redis/Docker)
        val devicesWithFaults = devices.filter { it.detectedFaults.isNotEmpty() }
        if (devicesWithFaults.isNotEmpty()) {
            val hasCriticalFault = devicesWithFaults.any { d ->
                d.detectedFaults.any { it.contains("NGUY HIỂM") || it.contains("không yêu cầu xác thực") || it.contains("Telnet") }
            }
            penalty += if (hasCriticalFault) 16 else 8
            findings += CorrelatedFinding(
                id = "corr-deep-device-faults",
                severity = if (hasCriticalFault) AlertSeverity.HIGH else AlertSeverity.WARNING,
                title = "Phát hiện lỗi cấu hình bảo mật trên ${devicesWithFaults.size} thiết bị LAN",
                detail = devicesWithFaults.take(4).joinToString(" • ") { d ->
                    "${d.displayName} (${d.ip}): ${d.detectedFaults.first()}"
                },
                affectedIps = devicesWithFaults.map { it.ip },
                recommendedAction = "Chạy AI chế độ 'Chẩn đoán & Fix sâu' hoặc 'AI Cấu hình Router' để lấy lệnh vá chuẩn từng thiết bị."
            )
        }

        // 10. RouterOS Live Health, Brute-Force & Insecure Service Audit
        if (mikrotikRest != null && mikrotikRest.error == null) {
            if (mikrotikRest.enabledInsecureServices.isNotEmpty()) {
                penalty += 12
                findings += CorrelatedFinding(
                    id = "corr-router-insecure-svc",
                    severity = AlertSeverity.HIGH,
                    title = "Router ${mikrotikRest.identity.ifBlank { mikrotikRest.boardName }} đang bật dịch vụ không mã hóa: ${mikrotikRest.enabledInsecureServices.joinToString()}",
                    detail = "Các dịch vụ cleartext (${mikrotikRest.enabledInsecureServices.joinToString(", ")}) dễ bị nghe lén mật khẩu quản trị trên LAN/WAN.",
                    recommendedAction = "Dùng 'AI Cấu hình Router' để tắt 1 chạm telnet/ftp/www ngay trên MikroTik."
                )
            }
            val cpu = mikrotikRest.cpuLoad.toIntOrNull() ?: 0
            if (cpu >= 80) {
                penalty += 10
                findings += CorrelatedFinding(
                    id = "corr-router-cpu",
                    severity = AlertSeverity.HIGH,
                    title = "CPU Router quá tải ($cpu%)",
                    detail = "${mikrotikRest.boardName} (${mikrotikRest.version}) tải CPU cao, dễ gây rớt gói và lag toàn công ty.",
                    recommendedAction = "Kiểm tra kết nối bất thường / vòng lặp Layer 2 / FastTrack trên MikroTik."
                )
            }
            val authFailLogs = mikrotikRest.recentLogs.filter { ln ->
                val l = ln.lowercase()
                l.contains("login failure") || l.contains("authentication failed") ||
                    l.contains("auth fail") || l.contains("invalid user") || l.contains("bad password")
            }
            if (authFailLogs.size >= 3) {
                penalty += 14
                findings += CorrelatedFinding(
                    id = "corr-router-bruteforce",
                    severity = AlertSeverity.CRITICAL,
                    title = "RouterOS đang bị dò mật khẩu (${authFailLogs.size} log login failure)!",
                    detail = authFailLogs.take(2).joinToString(" | "),
                    recommendedAction = "Tắt ngay SSH/WinBox từ WAN, giới hạn address-list quản trị nội bộ và chặn IP tấn công."
                )
            }
        }

        // 11. CGNAT / Double-NAT WAN check
        if (wan.publicIp.startsWith("100.") || PacketCodec.isPrivateOrLanIp(wan.publicIp)) {
            val second = wan.publicIp.split(".").getOrNull(1)?.toIntOrNull() ?: -1
            if (PacketCodec.isPrivateOrLanIp(wan.publicIp) || second in 64..127) {
                findings += CorrelatedFinding(
                    id = "corr-cgnat",
                    severity = AlertSeverity.INFO,
                    title = "Đường truyền WAN nằm sau CGNAT / Double-NAT (${wan.publicIp})",
                    detail = "IP WAN không phải IP Public trực tiếp, có thể gây lỗi mở port VPN/Camera từ xa.",
                    recommendedAction = "Chuyển Modem nhà mạng sang Bridge Mode hoặc yêu cầu ISP cấp Public IPv4 / dùng WireGuard về VPS."
                )
            }
        }

        val score = (100 - penalty).coerceIn(10, 100)
        val label = when {
            score >= 88 -> "An toàn cao"
            score >= 70 -> "Ổn định — Có lưu ý"
            score >= 45 -> "Cảnh báo Rủi ro"
            else -> "Báo động An ninh!"
        }

        return CorrelationReport(
            generatedAtMs = System.currentTimeMillis(),
            healthScore = score,
            threatLevelLabel = label,
            findings = findings.sortedByDescending { it.severity.ordinal },
            evilTwinCount = evilTwinCount,
            exposedOutboundCount = exposedOutboundCount,
            fusedFromRouterCount = fusedFromRouterCount
        )
    }
}
