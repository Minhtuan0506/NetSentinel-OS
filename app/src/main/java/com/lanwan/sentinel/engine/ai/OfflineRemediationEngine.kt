package com.lanwan.sentinel.engine.ai

import com.lanwan.sentinel.data.SentinelRepository
import com.lanwan.sentinel.engine.dpi.PacketCodec
import com.lanwan.sentinel.engine.lan.DeviceFingerprintEngine
import com.lanwan.sentinel.engine.mgmt.RouterAutomationEngine
import com.lanwan.sentinel.model.*
import java.net.URI

/**
 * Deterministic Offline Remediation Engine (v3.0.0).
 *
 * Works with ZERO API key and zero internet connectivity: inspects live LAN/WAN/Wi-Fi/UPnP/DPI/Audit
 * telemetry and emits real, validated, clickable [AiRouterAction], [AiSuggestedRule], and
 * [AiAppCommand] items alongside plain-Vietnamese issue cards.
 */
object OfflineRemediationEngine {

    fun buildReport(
        localNet: LocalNetworkSnapshot,
        wan: WanTelemetry,
        devices: List<NetworkDevice>,
        alerts: List<SecurityAlert>,
        wifi: WifiScanSnapshot?,
        upnp: UpnpIgdAuditReport?,
        activePacks: Set<ShieldPackId>
    ): AiFinalUserReport {
        val effectiveWifi = wifi ?: WifiScanSnapshot()
        val syntheticAudit = if (upnp != null) {
            DeepSystemAuditReport(
                auditedAtMs = upnp.auditedAtMs.takeIf { it > 0L } ?: System.currentTimeMillis(),
                upnpIgdReport = upnp
            )
        } else null
        return buildDetailedReport(
            userRequest = "Kiểm tra & đề xuất khắc phục ngoại tuyến",
            localNet = localNet,
            wan = wan,
            devices = devices,
            alerts = alerts,
            wifiScan = effectiveWifi,
            correlation = CorrelationReport(
                healthScore = estimateHealthScore(localNet, wan, devices, alerts, effectiveWifi, upnp, null, null, null)
            ),
            forensics = null,
            meshReport = null,
            deepAudit = syntheticAudit,
            upnpOverride = upnp,
            activePacks = activePacks,
            aiConfigured = false,
            aiErrorNote = ""
        )
    }

    fun buildDetailedReport(
        userRequest: String,
        localNet: LocalNetworkSnapshot,
        wan: WanTelemetry,
        devices: List<NetworkDevice>,
        alerts: List<SecurityAlert>,
        wifiScan: WifiScanSnapshot,
        correlation: CorrelationReport,
        forensics: DeepForensicsReport? = null,
        meshReport: MeshTopologyReport? = null,
        deepAudit: DeepSystemAuditReport? = null,
        upnpOverride: UpnpIgdAuditReport? = null,
        activePacks: Set<ShieldPackId> = emptySet(),
        aiConfigured: Boolean = false,
        aiErrorNote: String = "",
        protectedServiceUrls: List<String> = emptyList(),
        nowMs: Long = System.currentTimeMillis()
    ): AiFinalUserReport {
        val issues = mutableListOf<SimpleIssueItem>()
        val pendingActions = mutableListOf<AiRouterAction>()
        val pendingRules = mutableListOf<AiSuggestedRule>()
        val pendingAppCommands = mutableListOf<AiAppCommand>()

        fun addRuleSafe(type: RuleType, rawValue: String, reason: String) {
            val clean = rawValue.trim()
            if (!SentinelRepository.isValidFirewallRuleValue(type, clean)) return
            if (isProtectedServiceTarget(type, clean, protectedServiceUrls)) return
            if (pendingRules.any { it.type == type && it.value.equals(clean, ignoreCase = true) }) return
            pendingRules += AiSuggestedRule(type = type, value = clean, reason = reason)
        }

        fun addActionSafe(
            id: String,
            target: RouterCommandTarget,
            action: String,
            payload: String,
            description: String,
            rollbackHint: String
        ) {
            if (target == RouterCommandTarget.MIKROTIK_BLOCK_IP &&
                isProtectedServiceTarget(RuleType.BLOCK_IP, payload, protectedServiceUrls)
            ) {
                return
            }
            val (risk, reason) = RouterAutomationEngine.classifySafety(target, action, payload)
            if (risk == CommandRiskLevel.BLOCKED) return
            if (pendingActions.any { it.target == target && it.payload.equals(payload, ignoreCase = true) }) return
            pendingActions += AiRouterAction(
                id = id,
                target = target,
                action = action,
                payload = payload,
                description = description,
                rollbackHint = rollbackHint,
                riskLevel = risk,
                safetyReason = reason
            )
        }

        val upnp = upnpOverride ?: deepAudit?.upnpIgdReport

        // 1. Forensics checks (preserving full backward compatibility with v2.x assertions)
        if (forensics != null) {
            when (forensics.bottleneckOrigin) {
                BottleneckOrigin.WAN_OFFLINE -> issues += SimpleIssueItem(
                    title = "Mất tín hiệu Internet từ nhà mạng",
                    severity = AlertSeverity.CRITICAL,
                    explanation = forensics.bottleneckExplanationVi,
                    howToFix = "1) Kiểm tra đèn PON/LOS trên modem cáp quang (nếu đèn đỏ là đứt/lỏng dây quang). 2) Tắt nguồn modem 30 giây rồi bật lại. 3) Gọi tổng đài nhà mạng kiểm tra đường dây."
                )
                BottleneckOrigin.WIFI_LOCAL_BOTTLENECK -> issues += SimpleIssueItem(
                    title = "Sóng Wi-Fi / cục phát trong nhà bị nghẽn",
                    severity = AlertSeverity.HIGH,
                    explanation = forensics.bottleneckExplanationVi,
                    howToFix = "1) Đổi kênh Wi-Fi sang kênh ${wifiScan.recommended24Channel} (2.4GHz) hoặc ưu tiên dùng sóng 5GHz. 2) Đặt cục phát ở chỗ thoáng, tránh sát tường dày/lò vi sóng và khởi động lại cục phát."
                )
                BottleneckOrigin.ISP_WAN_BOTTLENECK -> issues += SimpleIssueItem(
                    title = "Đường truyền ra ngoài của nhà mạng bị chậm",
                    severity = AlertSeverity.HIGH,
                    explanation = forensics.bottleneckExplanationVi,
                    howToFix = "Wi-Fi trong nhà vẫn tốt. Kiểm tra xem có máy nào đang tải nặng không; nếu không, hãy liên hệ nhà mạng (${wan.isp}) để kiểm tra suy hao quang hoặc định tuyến."
                )
                BottleneckOrigin.DNS_BOTTLENECK -> {
                    issues += SimpleIssueItem(
                        title = "Hệ thống tra địa chỉ web (DNS) đang chậm hoặc bất thường",
                        severity = AlertSeverity.HIGH,
                        explanation = forensics.bottleneckExplanationVi,
                        howToFix = "Đổi máy chủ DNS trên cục phát Wi-Fi sang 1.1.1.1 và 8.8.8.8 để mở trang web và ứng dụng nhanh, ổn định hơn."
                    )
                    addActionSafe(
                        id = "off-dns-harden",
                        target = RouterCommandTarget.MIKROTIK_DNS_HARDEN,
                        action = "SET",
                        payload = "1.1.1.1,8.8.8.8",
                        description = "Chuyển DNS Router sang Cloudflare/Google (1.1.1.1, 8.8.8.8)",
                        rollbackHint = "Khôi phục DNS nhà mạng trong phần IP -> DNS"
                    )
                }
                BottleneckOrigin.HEALTHY -> Unit
            }
            if (forensics.doubleNatDetected) {
                issues += SimpleIssueItem(
                    title = "Mạng đang bị nối chồng 2 cục phát (Double NAT)",
                    severity = AlertSeverity.WARNING,
                    explanation = "Hai cục phát đều tự cấp mạng riêng (${forensics.natPathSummary}), dễ làm gọi video/chơi game chập chờn hoặc khó xem Camera từ xa.",
                    howToFix = "Chuyển cục phát phụ sang chế độ Access Point (AP Mode) hoặc nhờ nhà mạng bật Bridge trên modem chính."
                )
            }
            if (forensics.dnsHijackSuspected) {
                issues += SimpleIssueItem(
                    title = "Phát hiện can thiệp chuyển hướng địa chỉ mạng (DNS)",
                    severity = AlertSeverity.CRITICAL,
                    explanation = forensics.dnsHijackDetail,
                    howToFix = "Đổi ngay DNS trên Router/Modem về 1.1.1.1 và 8.8.8.8 và đổi mật khẩu quản trị cục phát Wi-Fi."
                )
                addActionSafe(
                    id = "off-dns-hijack-fix",
                    target = RouterCommandTarget.MIKROTIK_DNS_HARDEN,
                    action = "SET",
                    payload = "1.1.1.1,8.8.8.8",
                    description = "Khóa lại DNS an toàn 1.1.1.1, 8.8.8.8 chống chiếm quyền DNS",
                    rollbackHint = "Khôi phục DNS cũ trên Router"
                )
            }
            if (forensics.bufferbloatDeltaMs >= 50.0 && forensics.bufferbloatGrade.isNotBlank()) {
                issues += SimpleIssueItem(
                    title = "Mạng bị nghẽn hàng đợi khi có máy tải nặng (Bufferbloat hạng ${forensics.bufferbloatGrade})",
                    severity = if (forensics.bufferbloatDeltaMs >= 100.0) AlertSeverity.HIGH else AlertSeverity.WARNING,
                    explanation = "Khi một máy trong nhà tải file/xem 4K, độ trễ mạng tăng vọt thêm +${forensics.bufferbloatDeltaMs.toInt()}ms khiến game và gọi video bị giật.",
                    howToFix = "Bật tính năng ưu tiên băng thông thông minh (QoS / SQM / Smart Queue) trên cục phát Wi-Fi để chia đều tốc độ cho mọi máy."
                )
            }
            if (!forensics.mtuProbeOk && forensics.mtuNote.isNotBlank()) {
                issues += SimpleIssueItem(
                    title = "Gói tin đường truyền bị phân mảnh (lỗi cỡ gói MTU)",
                    severity = AlertSeverity.WARNING,
                    explanation = forensics.mtuNote,
                    howToFix = "Trong trang cài đặt WAN/PPPoE của Modem, chỉnh MTU về 1492 (hoặc bật MSS Clamping) để mở web và ứng dụng không bị đứng."
                )
            }
            if (forensics.ipv6LeakWarning.isNotBlank()) {
                issues += SimpleIssueItem(
                    title = "Lưu lượng IPv6 đi song song ngoài lá chắn lọc IPv4",
                    severity = AlertSeverity.WARNING,
                    explanation = forensics.ipv6LeakWarning,
                    howToFix = "Nếu cần kiểm soát chặt toàn bộ lưu lượng trên máy, tắt tạm IPv6 trên cục phát hoặc bổ sung luật chặn trực tiếp trên Router."
                )
            }
            if (forensics.captivePortalDetected) {
                issues += SimpleIssueItem(
                    title = "Mạng Wi-Fi yêu cầu đăng nhập trình duyệt (Captive Portal)",
                    severity = AlertSeverity.WARNING,
                    explanation = "Mạng hiện tại đang chặn hoặc chuyển hướng truy cập web cho đến khi xác nhận đăng nhập trên trang cổng chào.",
                    howToFix = "Mở trình duyệt để hoàn tất đăng nhập Wi-Fi công cộng, tránh nhập mật khẩu ngân hàng trên mạng mở."
                )
            }
            if (forensics.cgnatDetected && !forensics.doubleNatDetected) {
                issues += SimpleIssueItem(
                    title = "Đường truyền nhà mạng dùng chung IP (CGNAT)",
                    severity = AlertSeverity.INFO,
                    explanation = "Nhà mạng cấp IP chia sẻ (${forensics.natPathSummary}), không ảnh hưởng lướt web nhưng có thể khó mở cổng Camera/VPN từ xa.",
                    howToFix = "Nếu cần mở port Camera hoặc VPN trực tiếp, hãy yêu cầu nhà mạng cấp IPv4 Public riêng."
                )
            }
            if (23 in forensics.gatewaySig.openMgmtPorts || forensics.gatewaySig.httpCleartextBasicAuth || forensics.gatewaySig.snmpSysDescr.isNotBlank()) {
                issues += SimpleIssueItem(
                    title = "Cục phát ${forensics.gatewaySig.friendlyRouterLabel.ifBlank { "Wi-Fi" }} đang mở cổng điều khiển kém an toàn",
                    severity = AlertSeverity.HIGH,
                    explanation = "Cục phát vẫn bật dịch vụ quản trị cũ không mã hóa, kẻ xấu trong mạng có thể dò mật khẩu điều khiển.",
                    howToFix = "Mở trang quản trị cục phát (hoặc để AI tự tắt), tắt Telnet/FTP/SNMP mặc định và đổi mật khẩu quản trị mạnh."
                )
                if (23 in forensics.gatewaySig.openMgmtPorts) {
                    addActionSafe(
                        id = "off-gw-telnet",
                        target = RouterCommandTarget.MIKROTIK_DISABLE_SERVICE,
                        action = "DISABLE",
                        payload = "telnet",
                        description = "Tắt dịch vụ Telnet (port 23) kém an toàn trên Router",
                        rollbackHint = "Bật lại telnet trong IP -> Services"
                    )
                    addRuleSafe(RuleType.BLOCK_PORT, "23", "Chặn giao thức Telnet 23 không mã hóa")
                }
            }
        }

        // 2. WAN DNS Integrity direct check
        if (!wan.dnsIntegrityOk) {
            if (issues.none { it.title.contains("DNS", ignoreCase = true) }) {
                issues += SimpleIssueItem(
                    title = "Cảnh báo chuyển hướng hoặc bất thường DNS WAN",
                    severity = AlertSeverity.CRITICAL,
                    explanation = wan.dnsIntegrityNote.ifBlank { "Phân giải tên miền có dấu hiệu sai lệch so với máy chủ tin cậy." },
                    howToFix = "Đổi DNS Router về 1.1.1.1 / 8.8.8.8 và kiểm tra lại cấu hình WAN/PPPoE."
                )
            }
            addActionSafe(
                id = "off-wan-dns-harden",
                target = RouterCommandTarget.MIKROTIK_DNS_HARDEN,
                action = "SET",
                payload = "1.1.1.1,8.8.8.8",
                description = "Đổi DNS Router sang 1.1.1.1 và 8.8.8.8",
                rollbackHint = "Khôi phục DNS cũ trên Router"
            )
        }

        // 3. Mesh checks
        if (meshReport != null && meshReport.analyzedAtMs > 0L) {
            if (meshReport.rogueMeshCount > 0) {
                issues += SimpleIssueItem(
                    title = "Phát hiện cục phát Wi-Fi nghi giả mạo cùng tên '${meshReport.ssid}'",
                    severity = AlertSeverity.CRITICAL,
                    explanation = "Có thiết bị phát cùng tên Wi-Fi nhưng khác chuẩn mã hóa/hãng với hệ thống Mesh của bạn.",
                    howToFix = "Kiểm tra lại các cục phát Wi-Fi trong nhà, bật chuẩn bảo mật WPA2/WPA3 đồng nhất và đổi mật khẩu Wi-Fi."
                )
            }
            if (meshReport.backhaulOverlapCount > 0) {
                issues += SimpleIssueItem(
                    title = "Các cục phát Wi-Fi Mesh đang phát đè chung kênh sóng",
                    severity = AlertSeverity.WARNING,
                    explanation = "Phát hiện ${meshReport.backhaulOverlapCount} cặp Node Mesh chồng kênh sóng với nhau, dễ gây tụt tốc độ và giật khi nhiều người dùng cùng lúc.",
                    howToFix = "Đặt kênh 2.4GHz tách biệt (1, 6, 11) hoặc bật chế độ tối ưu kênh tự động (Auto Channel Optimization) trong app quản lý Mesh."
                )
            }
            if (meshReport.stickyClientDetected) {
                issues += SimpleIssueItem(
                    title = "Wi-Fi Mesh chưa tự chuyển sang cục phát gần hơn",
                    severity = AlertSeverity.WARNING,
                    explanation = "Điện thoại đang bám cục sóng yếu dù ngay cạnh có cục Mesh mạnh hơn +${meshReport.stickyClientDeltaDbm} dB.",
                    howToFix = "Bật tính năng Fast Roaming (chuyển vùng nhanh) trên ứng dụng quản lý Wi-Fi Mesh hoặc tắt/bật lại Wi-Fi."
                )
            }
        }

        // 4. Device-level deterministic remediation (Telnet 23, ADB 5555, RDP/VNC/FTP, Cameras, Untrusted Rogues)
        val adbTvs = devices.filter { it.isOnline && it.openPorts.any { p -> p.port == 5555 } }
        if (adbTvs.isNotEmpty()) {
            issues += SimpleIssueItem(
                title = "Smart TV / Android Box (${adbTvs.first().displayName}) đang mở cổng gỡ lỗi ADB 5555",
                severity = AlertSeverity.CRITICAL,
                explanation = "Cổng ADB 5555 cho phép cài ứng dụng hoặc điều khiển ngầm TV qua mạng Wi-Fi mà không cần mật khẩu.",
                howToFix = "Vào Cài đặt trên TV/Box -> Tùy chọn nhà phát triển -> Tắt ngay 'Gỡ lỗi qua mạng / USB Debugging'."
            )
            addRuleSafe(RuleType.BLOCK_PORT, "5555", "Chặn cổng gỡ lỗi ADB 5555 không bảo vệ")
        }

        val telnetDevices = devices.filter { it.isOnline && it.openPorts.any { p -> p.port == 23 } }
        if (telnetDevices.isNotEmpty()) {
            val hasGwTelnet = telnetDevices.any { it.isGateway || it.ip == localNet.gatewayIp }
            if (hasGwTelnet) {
                addActionSafe(
                    id = "off-disable-telnet",
                    target = RouterCommandTarget.MIKROTIK_DISABLE_SERVICE,
                    action = "DISABLE",
                    payload = "telnet",
                    description = "Tắt dịch vụ Telnet (port 23) trên Gateway",
                    rollbackHint = "Bật lại dịch vụ telnet trong Router nếu cần"
                )
            }
            addRuleSafe(RuleType.BLOCK_PORT, "23", "Chặn lưu lượng Telnet (23) không mã hóa")
        }

        val riskyCameras = devices.filter { cam ->
            cam.isOnline && cam.category == DeviceCategory.CAMERA_NVR && (
                cam.openPorts.any { p -> p.port == 23 || p.port == 34567 } ||
                    cam.openPorts.any { p ->
                        (p.port == 554 || p.port == 8554) && (
                            p.risk.weight >= RiskLevel.HIGH.weight ||
                                DeviceFingerprintEngine.isConfirmedUnauthRtspBanner(p.banner) ||
                                p.banner.contains("unauth", ignoreCase = true)
                            )
                    } ||
                    cam.detectedFaults.any { f ->
                        (f.contains("RTSP", ignoreCase = true) && (
                            f.contains("không yêu cầu xác thực", ignoreCase = true) ||
                                f.contains("không mật khẩu", ignoreCase = true) ||
                                f.contains("NGUY HIỂM", ignoreCase = true)
                            )) || f.contains("Telnet", ignoreCase = true)
                    }
                )
        }
        riskyCameras.take(3).forEach { cam ->
            addActionSafe(
                id = "off-cam-iso-${cam.ip}",
                target = RouterCommandTarget.MIKROTIK_ISOLATE_WAN,
                action = "ADD",
                payload = cam.ip,
                description = "Cô lập Internet cho Camera ${cam.displayName} (${cam.ip}) nhưng giữ xem nội bộ",
                rollbackHint = "Gỡ rule chặn WAN của ${cam.ip} trong Firewall Router"
            )
        }

        val rogueDevices = devices.filter { it.isOnline && !it.isTrusted && !it.isGateway && !it.isLocalDevice }
        if (rogueDevices.isNotEmpty()) {
            issues += SimpleIssueItem(
                title = "Phát hiện ${rogueDevices.size} thiết bị lạ chưa tin cậy đang kết nối LAN",
                severity = AlertSeverity.HIGH,
                explanation = rogueDevices.take(4).joinToString(", ") { "${it.displayName} (${it.ip})" },
                howToFix = "Kiểm tra danh sách thiết bị, đánh dấu tin cậy nếu là máy trong nhà hoặc bấm chặn IP lạ ngay."
            )
            rogueDevices.take(4).forEach { rogue ->
                addRuleSafe(RuleType.BLOCK_IP, rogue.ip, "Chặn thiết bị lạ chưa cấp phép (${rogue.displayName})")
                addActionSafe(
                    id = "off-blk-rogue-${rogue.ip}",
                    target = RouterCommandTarget.MIKROTIK_BLOCK_IP,
                    action = "ADD",
                    payload = rogue.ip,
                    description = "Chặn IP thiết bị lạ ${rogue.ip} trên Router",
                    rollbackHint = "Gỡ ${rogue.ip} khỏi Address-List NetSentinel_Block"
                )
            }
        }

        // 5. Security Alerts remediation (strictly hostile attack/exfil/tunnel/rogue categories; never WAN_OUTAGE or public/active DNS)
        val blockableAlertCategories = setOf(
            AlertCategory.ATTACK_INTRUSION,
            AlertCategory.EXFILTRATION_DLP,
            AlertCategory.DNS_TUNNEL,
            AlertCategory.ROGUE_DEVICE
        )
        val activeDnsSet = localNet.dnsServers.map { it.trim().lowercase() }.toSet()
        for (al in alerts.filterNot { it.acknowledged }.take(8)) {
            val sevWeight = al.severity.ordinal
            val isFreshAlert = al.timestampMs <= 0L || (nowMs - al.timestampMs) <= 1_800_000L
            if (isFreshAlert && sevWeight >= AlertSeverity.HIGH.ordinal && al.category in blockableAlertCategories) {
                val targetVal = al.targetIp.trim()
                if (targetVal.isNotBlank() &&
                    targetVal != localNet.gatewayIp &&
                    targetVal != localNet.localIp &&
                    targetVal.lowercase() !in activeDnsSet &&
                    !AiUserReportParser.isProtectedPublicDnsIp(targetVal) &&
                    !PacketCodec.isPrivateOrLanIp(targetVal)
                ) {
                    addRuleSafe(RuleType.BLOCK_IP, targetVal, "Chặn IP đích từ cảnh báo: ${al.title.take(60)}")
                }
                val srcVal = al.sourceIp.trim()
                if (srcVal.isNotBlank() &&
                    srcVal != localNet.gatewayIp &&
                    srcVal != localNet.localIp &&
                    srcVal.lowercase() !in activeDnsSet &&
                    !AiUserReportParser.isProtectedPublicDnsIp(srcVal) &&
                    !PacketCodec.isPrivateOrLanIp(srcVal)
                ) {
                    addRuleSafe(RuleType.BLOCK_IP, srcVal, "Chặn IP nguồn nghi tấn công: ${al.title.take(60)}")
                }
            }
            if (issues.size < 8 && issues.none { it.title.equals(al.title, ignoreCase = true) }) {
                issues += SimpleIssueItem(
                    title = al.title,
                    severity = al.severity,
                    explanation = al.detail,
                    howToFix = "Kiểm tra kết nối bất thường và áp dụng luật chặn đề xuất bên dưới."
                )
            }
        }

        // 6. Deep Audit & UPnP IGD remediation
        if (deepAudit != null && deepAudit.auditedAtMs > 0L) {
            deepAudit.exploitFindings
                .filter { it.severity.weight >= RiskLevel.HIGH.weight }
                .take(5)
                .forEach { f ->
                    if (issues.none { it.title.equals(f.title, ignoreCase = true) }) {
                        issues += SimpleIssueItem(
                            title = f.title,
                            severity = if (f.severity == RiskLevel.CRITICAL) AlertSeverity.CRITICAL else AlertSeverity.HIGH,
                            explanation = "Đã xác minh trực tiếp qua gói tin thực (${f.targetIp}:${f.port}): ${f.wireProof}",
                            howToFix = f.remediation.ifBlank { "Kiểm tra lại dịch vụ trên ${f.targetIp} và khóa cổng không cần thiết." }
                        )
                    }
                    if (f.port in setOf(21, 23, 445, 2375, 3389, 5555, 5900, 6379)) {
                        addRuleSafe(RuleType.BLOCK_PORT, f.port.toString(), "Chặn cổng rủi ro ${f.port} (${f.title.take(48)})")
                    }
                }
        }

        if (upnp != null && (upnp.riskyMappingsCount > 0 || upnp.portMappings.any { isRiskyUpnpPort(it) })) {
            val riskyMappings = upnp.portMappings.filter { isRiskyUpnpPort(it) }.ifEmpty { upnp.portMappings.take(3) }
            val riskyCount = maxOf(upnp.riskyMappingsCount, riskyMappings.size)
            if (issues.none { it.title.contains("UPnP", ignoreCase = true) }) {
                issues += SimpleIssueItem(
                    title = "Router đang tự mở $riskyCount cổng NAT rủi ro ra Internet qua UPnP",
                    severity = AlertSeverity.HIGH,
                    explanation = "UPnP IGD đang chuyển tiếp cổng từ ngoài Internet thẳng vào thiết bị trong LAN mà không cần bạn phê duyệt.",
                    howToFix = "Mở trang quản trị Router -> tắt UPnP ngay và xóa các Port Mapping không cần thiết."
                )
            }
            riskyMappings.take(3).forEach { m ->
                val proto = if (m.protocol.equals("UDP", true)) "udp" else "tcp"
                addActionSafe(
                    id = "off-upnp-${m.externalPort}",
                    target = RouterCommandTarget.MIKROTIK_FIREWALL_DROP_PORT,
                    action = "ADD",
                    payload = "$proto:${m.externalPort}:forward",
                    description = "Chặn chuyển tiếp cổng UPnP rủi ro $proto/${m.externalPort} -> ${m.internalClient}",
                    rollbackHint = "Gỡ luật drop cổng ${m.externalPort} trên Router"
                )
            }
        }

        // 7. Wi-Fi RF Congestion remediation
        val congested24 = wifiScan.congestion.firstOrNull {
            it.band.contains("2.4") && (it.overlappingCount >= 3 || it.apCount >= 4)
        }
        val insecureWifi = wifiScan.accessPoints.any { it.isInsecure }
        if (congested24 != null && wifiScan.recommended24Channel in listOf(1, 6, 11) && congested24.channel != wifiScan.recommended24Channel) {
            issues += SimpleIssueItem(
                title = "Kênh Wi-Fi 2.4GHz (${congested24.channel}) đang bị nhiễu chồng kênh (${congested24.apCount} AP)",
                severity = AlertSeverity.WARNING,
                explanation = "Có ${congested24.apCount} điểm phát đè lên vùng kênh ${congested24.channel}, làm suy giảm tốc độ và tăng độ trễ.",
                howToFix = "Chuyển kênh phát 2.4GHz sang kênh sạch hơn (${wifiScan.recommended24Channel}) hoặc ưu tiên băng tần 5GHz."
            )
            val freqMhz = when (wifiScan.recommended24Channel) {
                1 -> 2412
                6 -> 2437
                11 -> 2462
                else -> 2412
            }
            addActionSafe(
                id = "off-wifi-ch-${wifiScan.recommended24Channel}",
                target = RouterCommandTarget.MIKROTIK_WIFI_CONFIG,
                action = "SET",
                payload = "wlan1::::$freqMhz",
                description = "Đổi kênh Wi-Fi 2.4GHz sang kênh ${wifiScan.recommended24Channel} (${freqMhz}MHz) giảm nhiễu",
                rollbackHint = "Đặt lại tần số Wi-Fi tự động (auto) trên Router"
            )
        } else if (insecureWifi) {
            issues += SimpleIssueItem(
                title = "Phát hiện điểm phát Wi-Fi bảo mật yếu (OPEN/WEP) gần khu vực",
                severity = AlertSeverity.WARNING,
                explanation = "Sóng Wi-Fi không mã hóa hoặc mã hóa cũ dễ bị nghe lén lưu lượng.",
                howToFix = "Luôn kết nối Wi-Fi sử dụng WPA2-AES hoặc WPA3."
            )
        }

        // 8. Shield Pack enablement recommendation (when MALWARE_C2 is off)
        if (ShieldPackId.MALWARE_C2 !in activePacks) {
            pendingAppCommands += AiAppCommand(
                id = "off-pack-malware",
                target = AiAppCommandTarget.PLAYBOOK_MANAGE,
                action = "ENABLE_PACK",
                payload = ShieldPackId.MALWARE_C2.name,
                description = "Bật Khiên Mã độc & C2 bảo vệ tên miền độc hại ngoại tuyến",
                rollbackHint = "Tắt gói Khiên Mã độc trong tab Bảo vệ",
                undoPayload = "PLAYBOOK_MANAGE:DISABLE_PACK:${ShieldPackId.MALWARE_C2.name}",
                riskLevel = CommandRiskLevel.SAFE,
                requiresExplicitConfirm = false,
                safetyReason = "Kích hoạt bộ lọc tên miền mã độc cục bộ hoàn toàn an toàn."
            )
        }

        // 9. Correlation findings merge
        for (f in correlation.findings.take(6)) {
            if (issues.size >= 8) break
            if (issues.none { it.title.equals(f.title, ignoreCase = true) }) {
                issues += SimpleIssueItem(
                    title = f.title,
                    severity = f.severity,
                    explanation = f.detail,
                    howToFix = f.recommendedAction.ifBlank { "Kiểm tra lại thiết bị này trong mục Thiết bị." }
                )
            }
        }

        val effectiveScore = correlation.healthScore.coerceIn(0, 100)
        val status = when {
            !localNet.isConnected -> SimpleHealthStatus.CAN_CHU_Y
            issues.any { it.severity == AlertSeverity.CRITICAL } || effectiveScore < 55 -> SimpleHealthStatus.NGUY_HIEM
            issues.isNotEmpty() || effectiveScore < 85 -> SimpleHealthStatus.CAN_CHU_Y
            else -> SimpleHealthStatus.AN_TOAN
        }
        val online = devices.count { it.isOnline }
        val headline = when {
            !localNet.isConnected -> "Điện thoại chưa kết nối Wi-Fi hoặc mạng nội bộ"
            status == SimpleHealthStatus.NGUY_HIEM && issues.isNotEmpty() ->
                "Phát hiện ${issues.size} vấn đề nghiêm trọng cần xử lý ngay"
            status == SimpleHealthStatus.NGUY_HIEM ->
                "Điểm an toàn mạng đang thấp ($effectiveScore/100) — cần kiểm tra ngay"
            status == SimpleHealthStatus.CAN_CHU_Y && issues.isNotEmpty() ->
                "Tìm thấy ${issues.size} điểm cần chỉnh trong mạng ($online thiết bị)"
            status == SimpleHealthStatus.CAN_CHU_Y ->
                "Mạng ổn định nhưng còn điểm cần tối ưu ($effectiveScore/100, $online thiết bị)"
            else -> "Mạng đang khỏe và ổn định ($online thiết bị đang dùng)"
        }
        val summary = buildString {
            if (!localNet.isConnected) {
                append("Điện thoại chưa kết nối Wi-Fi hoặc mạng nội bộ. Hãy bật Wi-Fi để kiểm tra.")
            } else {
                append("Đã kiểm tra sâu $online thiết bị đang kết nối, ${wifiScan.accessPoints.size} sóng Wi-Fi xung quanh và đường truyền nhà mạng (${wan.isp}). ")
                if (forensics != null) {
                    append("${forensics.bottleneckOrigin.plainUserVi}. ")
                }
                if (aiConfigured && aiErrorNote.isNotBlank()) {
                    append("(Lưu ý: AI Cloud tạm gián đoạn: ${aiErrorNote.take(90)}, hệ thống đã tự tổng hợp bằng 10 cảm biến trực tiếp trên máy.) ")
                }
                if (issues.isEmpty()) {
                    append("Chưa phát hiện thiết bị lạ hay lỗi ẩn nào.")
                } else if (pendingRules.isNotEmpty() || pendingActions.isNotEmpty()) {
                    append("Đã tạo sẵn ${pendingRules.size} luật chặn và ${pendingActions.size} thao tác đề xuất 1 chạm bên dưới.")
                } else if (pendingAppCommands.isNotEmpty()) {
                    append("Chưa cần luật chặn trực tiếp; đã gợi ý ${pendingAppCommands.size} bước tăng cường bảo vệ bên dưới.")
                } else {
                    append("Hãy làm theo hướng dẫn từng mục bên dưới để khắc phục.")
                }
            }
        }
        val advice = listOfNotNull(
            if (!aiConfigured) {
                "Vào Cài đặt nhập Khóa AI để AI phân tích sâu 3 vòng và tự xử lý trực tiếp lỗi trên cục phát giúp bạn."
            } else if (aiErrorNote.isNotBlank()) {
                "Kiểm tra lại kết nối Internet hoặc Model AI trong Cài đặt -> Tùy chỉnh AI để bật lại phân tích 3 vòng đám mây."
            } else null,
            if (wifiScan.accessPoints.isNotEmpty()) "Nếu Wi-Fi hay giật, hãy đặt kênh 2.4GHz sang kênh ${wifiScan.recommended24Channel} và ưu tiên kết nối băng tần 5GHz." else null,
            if (ShieldPackId.MALWARE_C2 !in activePacks) "Bật Khiên Mã độc & C2 trong tab Bảo vệ để chặn tên miền nguy hiểm ngay cả khi không có Internet AI." else null,
            "Đổi mật khẩu Wi-Fi mạnh và đánh dấu các máy quen thuộc trong mục Thiết bị để dễ phát hiện máy dùng chùa."
        )
        val techLines = buildString {
            val headerNote = when {
                !aiConfigured -> "Báo cáo điều tra & khắc phục ngoại tuyến (chưa cài Khóa AI)."
                aiErrorNote.isNotBlank() -> "Báo cáo điều tra cục bộ (AI Cloud tạm lỗi: $aiErrorNote)."
                else -> "Báo cáo điều tra cục bộ 10 cảm biến."
            }
            appendLine("$headerNote Điểm sức khỏe: $effectiveScore/100 • Gateway: ${localNet.gatewayIp} • Public IP: ${wan.publicIp}.")
            forensics?.forensicSummaryLines?.forEach { appendLine("- $it") }
            deepAudit?.summaryLine?.takeIf { it.isNotBlank() }?.let { appendLine("- Deep Audit: $it") }
            if (pendingRules.isNotEmpty()) {
                appendLine("- Đề xuất luật DPI (${pendingRules.size}): ${pendingRules.joinToString { "${it.type.name}=${it.value}" }}")
            }
            if (pendingActions.isNotEmpty()) {
                appendLine("- Đề xuất thao tác Router (${pendingActions.size}): ${pendingActions.joinToString { "${it.target.name}(${it.payload})" }}")
            }
        }.trim()

        return AiFinalUserReport(
            generatedAtMs = nowMs,
            userRequest = userRequest.ifBlank { "Kiểm tra toàn bộ mạng" },
            status = status,
            headline = headline,
            plainSummary = summary,
            foundIssues = issues,
            autoFixedItems = emptyList(),
            bestAdvice = advice,
            pendingActions = pendingActions,
            pendingRules = pendingRules,
            technicalReport = techLines,
            modelUsed = "Offline Remediation Engine (10 cảm biến)",
            devicesChecked = devices.size,
            wifiApsChecked = wifiScan.accessPoints.size,
            rootCauseConfidencePct = if (forensics != null && forensics.capturedAtMs > 0L) 88 else 78,
            overallScore = effectiveScore,
            pendingAppCommands = pendingAppCommands
        )
    }

    internal fun isProtectedServiceTarget(
        type: RuleType,
        rawValue: String,
        protectedServiceUrls: Collection<String>
    ): Boolean {
        if (protectedServiceUrls.isEmpty()) return false
        val clean = rawValue.trim()
        if (clean.isEmpty()) return false

        val protectedHosts = protectedServiceUrls.mapNotNull { extractHostFromUrl(it) }
        if (protectedHosts.isEmpty()) return false

        return when (type) {
            RuleType.BLOCK_DOMAIN -> {
                val domainClean = clean.removePrefix("*.").trimEnd('.').lowercase()
                if (domainClean.isEmpty()) return false
                protectedHosts.any { host ->
                    PacketCodec.parseIpv4Bytes(host) == null &&
                        PacketCodec.parseIpv6Bytes(host) == null &&
                        (domainClean == host ||
                            domainClean.endsWith(".$host") ||
                            host.endsWith(".$domainClean"))
                }
            }
            RuleType.BLOCK_IP -> {
                val targetCidr = parseRuleCidr(clean) ?: return false
                protectedHosts.any { host ->
                    val infraCidr = parseRuleCidr(host) ?: return@any false
                    cidrsOverlap(targetCidr, infraCidr)
                }
            }
            else -> false
        }
    }

    private fun extractHostFromUrl(rawUrl: String): String? {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty()) return null
        val uri = runCatching {
            if (trimmed.contains("://")) URI(trimmed) else URI("https://$trimmed")
        }.getOrNull() ?: return null
        val host = uri.host?.trim()?.trim('[', ']')?.trimEnd('.')?.lowercase().orEmpty()
        return host.takeIf { it.isNotEmpty() }
    }

    private sealed interface SimpleCidr {
        data class V4(val net: Long, val prefix: Int) : SimpleCidr
        data class V6(val bytes: ByteArray, val prefix: Int) : SimpleCidr
    }

    private fun parseRuleCidr(raw: String): SimpleCidr? {
        val clean = raw.trim()
        if (clean.isEmpty()) return null
        if (clean.startsWith('[')) {
            val closeIdx = clean.indexOf(']')
            if (closeIdx <= 1) return null
            val addr = clean.substring(1, closeIdx).trim()
            val after = clean.substring(closeIdx + 1).trim()
            val v6 = PacketCodec.parseIpv6Bytes(addr) ?: return null
            val prefix = if (after.startsWith('/')) {
                after.substring(1).trim().toIntOrNull()?.takeIf { it in 0..128 } ?: return null
            } else 128
            return SimpleCidr.V6(maskV6(v6, prefix), prefix)
        }
        val slashIdx = clean.indexOf('/')
        val addrPart = if (slashIdx >= 0) clean.substring(0, slashIdx).trim() else clean
        val prefixPart = if (slashIdx >= 0) clean.substring(slashIdx + 1).trim() else null

        val v4 = PacketCodec.parseIpv4Bytes(addrPart)
        if (v4 != null) {
            val prefix = prefixPart?.toIntOrNull()?.takeIf { it in 0..32 } ?: if (prefixPart != null) return null else 32
            val u32 = (((v4[0].toLong() and 0xFFL) shl 24) or
                ((v4[1].toLong() and 0xFFL) shl 16) or
                ((v4[2].toLong() and 0xFFL) shl 8) or
                (v4[3].toLong() and 0xFFL)) and 0xFFFFFFFFL
            val mask = if (prefix <= 0) 0L else (0xFFFFFFFFL shl (32 - prefix)) and 0xFFFFFFFFL
            return SimpleCidr.V4(u32 and mask, prefix)
        }

        val v6 = PacketCodec.parseIpv6Bytes(addrPart) ?: return null
        val prefix = prefixPart?.toIntOrNull()?.takeIf { it in 0..128 } ?: if (prefixPart != null) return null else 128
        return SimpleCidr.V6(maskV6(v6, prefix), prefix)
    }

    private fun maskV6(raw: ByteArray, prefix: Int): ByteArray {
        val out = ByteArray(16)
        val full = prefix / 8
        for (i in 0 until full) out[i] = raw[i]
        val rem = prefix % 8
        if (rem > 0 && full < 16) {
            out[full] = (raw[full].toInt() and ((0xFF shl (8 - rem)) and 0xFF)).toByte()
        }
        return out
    }

    private fun cidrsOverlap(a: SimpleCidr, b: SimpleCidr): Boolean = when {
        a is SimpleCidr.V4 && b is SimpleCidr.V4 -> {
            val minP = minOf(a.prefix, b.prefix)
            val mask = if (minP <= 0) 0L else (0xFFFFFFFFL shl (32 - minP)) and 0xFFFFFFFFL
            (a.net and mask) == (b.net and mask)
        }
        a is SimpleCidr.V6 && b is SimpleCidr.V6 -> ipv6Overlap(a.bytes, a.prefix, b.bytes, b.prefix)
        a is SimpleCidr.V6 && b is SimpleCidr.V4 && isV4Mapped(a.bytes, a.prefix) -> {
            if (a.prefix < 96) true else {
                val u32 = (((a.bytes[12].toLong() and 0xFFL) shl 24) or
                    ((a.bytes[13].toLong() and 0xFFL) shl 16) or
                    ((a.bytes[14].toLong() and 0xFFL) shl 8) or
                    (a.bytes[15].toLong() and 0xFFL)) and 0xFFFFFFFFL
                val p4 = (a.prefix - 96).coerceIn(0, 32)
                val mask = if (minOf(p4, b.prefix) <= 0) 0L else (0xFFFFFFFFL shl (32 - minOf(p4, b.prefix))) and 0xFFFFFFFFL
                (u32 and mask) == (b.net and mask)
            }
        }
        a is SimpleCidr.V4 && b is SimpleCidr.V6 && isV4Mapped(b.bytes, b.prefix) -> cidrsOverlap(b, a)
        else -> false
    }

    private fun isV4Mapped(bytes: ByteArray, prefix: Int): Boolean {
        val bits = minOf(prefix, 96)
        val expected = ByteArray(16).apply { this[10] = 0xFF.toByte(); this[11] = 0xFF.toByte() }
        return ipv6Overlap(bytes, prefix, expected, bits)
    }

    private fun ipv6Overlap(a: ByteArray, pa: Int, b: ByteArray, pb: Int): Boolean {
        val bits = minOf(pa, pb)
        val full = bits / 8
        for (i in 0 until full) if (a[i] != b[i]) return false
        val rem = bits % 8
        if (rem > 0) {
            val mask = (0xFF shl (8 - rem)) and 0xFF
            if ((a[full].toInt() and mask) != (b[full].toInt() and mask)) return false
        }
        return true
    }

    private fun isRiskyUpnpPort(mapping: UpnpPortMapping): Boolean =
        mapping.internalPort in setOf(21, 22, 23, 80, 445, 554, 2375, 3389, 5555, 5900, 6379, 8080) ||
            mapping.externalPort in setOf(21, 22, 23, 80, 445, 554, 2375, 3389, 5555, 5900, 6379, 8080)

    private fun estimateHealthScore(
        localNet: LocalNetworkSnapshot,
        wan: WanTelemetry,
        devices: List<NetworkDevice>,
        alerts: List<SecurityAlert>,
        wifiScan: WifiScanSnapshot,
        upnp: UpnpIgdAuditReport?,
        forensics: DeepForensicsReport?,
        meshReport: MeshTopologyReport?,
        deepAudit: DeepSystemAuditReport?
    ): Int {
        if (!localNet.isConnected) return 60
        var score = 100
        if (!wan.dnsIntegrityOk) score -= 25
        score -= (devices.count { it.isOnline && !it.isTrusted && !it.isGateway && !it.isLocalDevice } * 8).coerceAtMost(24)
        score -= (devices.count { it.riskLevel == RiskLevel.CRITICAL } * 18).coerceAtMost(36)
        score -= (alerts.count { !it.acknowledged && it.severity == AlertSeverity.CRITICAL } * 15).coerceAtMost(30)
        score -= (alerts.count { !it.acknowledged && it.severity == AlertSeverity.HIGH } * 8).coerceAtMost(16)
        if ((upnp?.riskyMappingsCount ?: 0) > 0) score -= 12
        if (wifiScan.congestion.any { it.overlappingCount >= 3 || it.apCount >= 4 }) score -= 6
        if (forensics?.dnsHijackSuspected == true) score -= 25
        if ((meshReport?.rogueMeshCount ?: 0) > 0) score -= 25
        if ((deepAudit?.criticalCount ?: 0) > 0) score -= 20
        return score.coerceIn(0, 100)
    }
}
