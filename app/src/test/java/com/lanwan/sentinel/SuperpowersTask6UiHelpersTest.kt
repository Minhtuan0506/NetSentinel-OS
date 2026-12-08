package com.lanwan.sentinel

import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.components.TopologyLayoutHelper
import com.lanwan.sentinel.ui.screens.ConsumerTextFormatter
import com.lanwan.sentinel.ui.screens.DeviceCredentialsResolver
import com.lanwan.sentinel.ui.screens.RouterProfileFormHelper
import com.lanwan.sentinel.ui.screens.WebViewSecurityPolicy
import org.junit.Assert.*
import org.junit.Test
import kotlin.math.PI

/**
 * NetSentinel OS v2.6.1 Superpowers Hardening — Task 6 TDD Suite.
 *
 * Tests all extracted pure UI security, formatting, validation, credential fallback,
 * image downsampling, and topology geometry helpers BEFORE/ALONGSIDE UI wiring:
 * 1. ConsumerTextFormatter (plain-Vietnamese jargon sanitization, header profile precedence, firewall toast)
 * 2. WebViewSecurityPolicy (committed URL host/scheme checks, autofill origin guard, TOFU SSL policy & SHA-256)
 * 3. RouterProfileFormHelper (default port derivation by connector type & strict 1..65535 port validation)
 * 4. TopologyLayoutHelper (single-satellite centered PI*0.5 angle & non-clipped radiusY factor)
 * 5. DeviceCredentialsResolver (RouterProfile fallback when device-creds.enc has blank passwords & bitmap sample size)
 */
class SuperpowersTask6UiHelpersTest {

    // ==================== 1. CONSUMER PLAIN-VIETNAMESE JARGON FORMATTER ====================

    @Test
    fun test_01_consumer_verified_after_fix_strips_raw_app_state_jargon() {
        val raw = "Kiểm chứng trạng thái App: mode=SIMPLE, VPN=false, Watchdog=true, Collector=false, AI-Observer=true, Profile=Nhà riêng"
        val friendly = ConsumerTextFormatter.formatVerifiedAfterFixForConsumer(raw)

        assertFalse("Must not leak raw mode=SIMPLE", friendly.contains("mode=SIMPLE"))
        assertFalse("Must not leak raw VPN=false", friendly.contains("VPN=false"))
        assertFalse("Must not leak raw Collector=false", friendly.contains("Collector="))
        assertFalse("Must not leak raw AI-Observer=", friendly.contains("AI-Observer="))
        assertTrue("Should mention profile name naturally", friendly.contains("Nhà riêng"))
        assertTrue("Should mention plain Vietnamese shield/app state", friendly.contains("Lá chắn"))
    }

    @Test
    fun test_02_consumer_verified_after_fix_translates_dpi_dns_and_model_checks() {
        val dpiRaw = "Đã xác nhận 2 luật chặn DPI đang hoạt động trong bộ lọc tường lửa (tổng 5 luật bật)"
        val dpiFriendly = ConsumerTextFormatter.formatVerifiedAfterFixForConsumer(dpiRaw)
        assertFalse("Should not expose raw DPI acronym", dpiFriendly.contains("DPI"))
        assertTrue("Should keep blocked rule count", dpiFriendly.contains("2"))

        val dnsRaw = "Kiểm chứng lại DNS sau tối ưu: Thông suốt (12ms)"
        val dnsFriendly = ConsumerTextFormatter.formatVerifiedAfterFixForConsumer(dnsRaw)
        assertTrue("Should communicate healthy browsing", dnsFriendly.contains("ổn định", ignoreCase = true) || dnsFriendly.contains("thông suốt", ignoreCase = true))

        val modelRaw = "Kiểm chứng lại Model AI (gpt-4o): Sẵn sàng (142ms)"
        val modelFriendly = ConsumerTextFormatter.formatVerifiedAfterFixForConsumer(modelRaw)
        assertFalse("Must not leak raw model ID or latency", modelFriendly.contains("gpt-4o") || modelFriendly.contains("142ms"))
    }

    @Test
    fun test_03_consumer_device_fault_formatter_translates_protocol_jargon() {
        val snmp = ConsumerTextFormatter.formatDeviceFaultForConsumer("SNMPv2c community 'public' đang mở đọc bảng ARP")
        assertFalse("Should hide raw SNMPv2c jargon", snmp.contains("SNMPv2c"))
        assertTrue("Should advise closing/securing in plain Vietnamese", snmp.contains("mật khẩu", ignoreCase = true))

        val adb = ConsumerTextFormatter.formatDeviceFaultForConsumer("ADB 5555 CNXN mở không xác thực trên Android TV")
        assertFalse("Should hide raw CNXN token", adb.contains("CNXN"))
        assertTrue("Should explain remote control risk simply", adb.contains("điều khiển", ignoreCase = true) || adb.contains("từ xa", ignoreCase = true))

        val basicAuth = ConsumerTextFormatter.formatDeviceFaultForConsumer("HTTP Basic Auth cleartext exposed on port 80")
        assertFalse("Should hide raw cleartext/Basic Auth jargon", basicAuth.contains("cleartext", ignoreCase = true))
        assertTrue("Should warn about unencrypted login", basicAuth.contains("mã hóa", ignoreCase = true) || basicAuth.contains("mật khẩu", ignoreCase = true))

        val rtsp = ConsumerTextFormatter.formatDeviceFaultForConsumer("RTSP stream unauthenticated on port 554")
        assertTrue("Should warn about Camera password", rtsp.contains("Camera", ignoreCase = true))
    }

    @Test
    fun test_04_consumer_header_prefers_active_profile_and_shows_physical_wifi_subtitle() {
        val officeProfile = NetworkProfile(
            id = "prof-office",
            name = "Văn phòng",
            ssid = "Office_5G",
            transportType = "WI-FI"
        )
        val homeLocalNet = LocalNetworkSnapshot(
            isConnected = true,
            wifiSsid = "Home_WiFi",
            transportType = "WI-FI"
        )

        val (primary, subtitle) = ConsumerTextFormatter.resolveConsumerHeaderDisplay(officeProfile, homeLocalNet)
        assertEquals("Mạng đang xem: Văn phòng", primary)
        assertNotNull("Should include subtle subtitle when viewing a different saved network", subtitle)
        assertTrue("Subtitle should reference physical Wi-Fi Home_WiFi", subtitle!!.contains("Home_WiFi"))

        val matchingProfile = NetworkProfile(
            id = "prof-home",
            name = "Home_WiFi",
            ssid = "Home_WiFi",
            transportType = "WI-FI"
        )
        val (samePrimary, sameSub) = ConsumerTextFormatter.resolveConsumerHeaderDisplay(matchingProfile, homeLocalNet)
        assertEquals("Mạng đang xem: Home_WiFi", samePrimary)
        assertNull("No redundant subtitle when active profile matches current Wi-Fi", sameSub)

        val (noProfilePrimary, noProfileSub) = ConsumerTextFormatter.resolveConsumerHeaderDisplay(null, homeLocalNet)
        assertEquals("Wi-Fi: Home_WiFi", noProfilePrimary)
        assertNull(noProfileSub)
    }

    @Test
    fun test_05_consumer_firewall_rule_feedback_reflects_added_and_vpn_state() {
        val activeMsg = ConsumerTextFormatter.formatFirewallRuleFeedback("192.168.1.99", added = true, vpnRunning = true)
        assertEquals("Đã bật chặn 192.168.1.99 thành công!", activeMsg)

        val savedNeedsShieldMsg = ConsumerTextFormatter.formatFirewallRuleFeedback("bad.example.com", added = true, vpnRunning = false)
        assertEquals("Đã lưu luật chặn bad.example.com — chạm 'Bật Lá chắn' để kích hoạt ngay", savedNeedsShieldMsg)

        val failedMsg = ConsumerTextFormatter.formatFirewallRuleFeedback("bad", added = false, vpnRunning = true)
        assertFalse("Failure toast must not claim success", failedMsg.contains("thành công"))
        assertTrue("Failure toast should explain failure", failedMsg.contains("không hợp lệ", ignoreCase = true) || failedMsg.contains("đã tồn tại", ignoreCase = true))
    }

    // ==================== 2. WEBVIEW SECURITY POLICY (E6) ====================

    @Test
    fun test_06_webview_scheme_and_allowlist_blocks_non_http_and_external_escapes() {
        assertTrue(WebViewSecurityPolicy.isSafeHttpOrHttpsScheme("http://192.168.1.1/login"))
        assertTrue(WebViewSecurityPolicy.isSafeHttpOrHttpsScheme("https://10.0.0.1:8443/"))
        assertFalse(WebViewSecurityPolicy.isSafeHttpOrHttpsScheme("file:///etc/passwd"))
        assertFalse(WebViewSecurityPolicy.isSafeHttpOrHttpsScheme("content://com.android.providers/secrets"))
        assertFalse(WebViewSecurityPolicy.isSafeHttpOrHttpsScheme("intent://scan/#Intent;end"))
        assertFalse(WebViewSecurityPolicy.isSafeHttpOrHttpsScheme("javascript:alert(1)"))
        assertFalse(WebViewSecurityPolicy.isSafeHttpOrHttpsScheme("data:text/html,<h1>x</h1>"))
        assertFalse(WebViewSecurityPolicy.isSafeHttpOrHttpsScheme(""))

        // AdminBrowser enforces WebViewAiBridge.isAllowlistedBrowserUrl against committed URL
        assertTrue(
            WebViewSecurityPolicy.shouldAllowNavigationUrl(
                targetUrl = "http://192.168.1.1/wifi.htm",
                committedUrl = "http://192.168.1.1/index.htm",
                enforceAllowlist = true
            )
        )
        assertFalse(
            "AdminBrowser MUST block redirect to external attacker host",
            WebViewSecurityPolicy.shouldAllowNavigationUrl(
                targetUrl = "https://evil.attacker.com/phish",
                committedUrl = "http://192.168.1.1/index.htm",
                enforceAllowlist = true
            )
        )
        assertFalse(
            "AdminBrowser MUST block loopback pivot",
            WebViewSecurityPolicy.shouldAllowNavigationUrl(
                targetUrl = "http://127.0.0.1:8080/internal",
                committedUrl = "http://192.168.1.1/index.htm",
                enforceAllowlist = true
            )
        )
        assertFalse(
            "DeviceDetail WebView MUST block file:// even when enforceAllowlist=false",
            WebViewSecurityPolicy.shouldAllowNavigationUrl(
                targetUrl = "file:///data/data/com.lanwan.sentinel/files/routers.enc",
                committedUrl = "http://192.168.1.1/",
                enforceAllowlist = false
            )
        )
    }

    @Test
    fun test_07_webview_autofill_validates_committed_url_host_and_transport() {
        assertTrue(
            "LAN non-loopback HTTP matching credential host is allowed",
            WebViewSecurityPolicy.canAutofillCredentialsForCommittedUrl("http://192.168.1.1/login", "192.168.1.1")
        )
        assertTrue(
            "HTTPS matching credential host is allowed",
            WebViewSecurityPolicy.canAutofillCredentialsForCommittedUrl("https://router.company.com/admin", "router.company.com")
        )
        assertFalse(
            "Blank/null committed URL MUST abort autofill",
            WebViewSecurityPolicy.canAutofillCredentialsForCommittedUrl("", "192.168.1.1")
        )
        assertFalse(
            "Mismatched host MUST abort autofill (prevents urlInput spoofing)",
            WebViewSecurityPolicy.canAutofillCredentialsForCommittedUrl("https://evil.example.com/login", "192.168.1.1")
        )
        assertFalse(
            "Public HTTP (non-LAN, non-HTTPS) MUST abort autofill",
            WebViewSecurityPolicy.canAutofillCredentialsForCommittedUrl("http://router.company.com/login", "router.company.com")
        )
        assertFalse(
            "Loopback HTTP 127.0.0.1 MUST abort autofill",
            WebViewSecurityPolicy.canAutofillCredentialsForCommittedUrl("http://127.0.0.1/login", "127.0.0.1")
        )
    }

    @Test
    fun test_08_webview_ssl_tofu_policy_cancels_non_lan_and_non_untrusted_and_pins_lan_fingerprint() {
        val fp1 = WebViewSecurityPolicy.sha256FingerprintHex("router-cert-v1".toByteArray())
        val fp2 = WebViewSecurityPolicy.sha256FingerprintHex("mitm-cert-v2".toByteArray())
        assertEquals("SHA-256 hex with colons should be 95 chars (32 bytes * 2 + 31 colons)", 95, fp1.length)
        assertNotEquals(fp1, fp2)

        // 1. Non-LAN host -> ALWAYS CANCEL even if allowSelfSignedLan=true and SSL_UNTRUSTED
        assertEquals(
            WebViewSecurityPolicy.SslDecision.CANCEL,
            WebViewSecurityPolicy.evaluateSslError(
                errorUrl = "https://8.8.8.8/admin",
                committedUrl = "https://8.8.8.8/",
                isUntrustedError = true,
                allowSelfSignedLan = true,
                approvedFingerprints = mapOf("8.8.8.8" to fp1),
                certFingerprint = fp1
            )
        )

        // 2. Loopback 127.0.0.1 -> ALWAYS CANCEL (isLanNonLoopbackIp rejects loopback!)
        assertEquals(
            WebViewSecurityPolicy.SslDecision.CANCEL,
            WebViewSecurityPolicy.evaluateSslError(
                errorUrl = "https://127.0.0.1/admin",
                committedUrl = "https://127.0.0.1/",
                isUntrustedError = true,
                allowSelfSignedLan = true,
                approvedFingerprints = emptyMap(),
                certFingerprint = fp1
            )
        )

        // 3. LAN host with non-SSL_UNTRUSTED error (e.g. expired / mismatch) -> ALWAYS CANCEL
        assertEquals(
            WebViewSecurityPolicy.SslDecision.CANCEL,
            WebViewSecurityPolicy.evaluateSslError(
                errorUrl = "https://192.168.1.1/",
                committedUrl = "https://192.168.1.1/",
                isUntrustedError = false,
                allowSelfSignedLan = true,
                approvedFingerprints = mapOf("192.168.1.1" to fp1),
                certFingerprint = fp1
            )
        )

        // 4. LAN host + SSL_UNTRUSTED + default allowSelfSignedLan=false + not yet approved -> STRICT CANCEL (TLS Trust Shield OFF)
        assertEquals(
            WebViewSecurityPolicy.SslDecision.CANCEL,
            WebViewSecurityPolicy.evaluateSslError(
                errorUrl = "https://192.168.1.1/",
                committedUrl = "https://192.168.1.1/",
                isUntrustedError = true,
                allowSelfSignedLan = false,
                approvedFingerprints = emptyMap(),
                certFingerprint = fp1
            )
        )

        // 5. LAN host + SSL_UNTRUSTED + allowSelfSignedLan=false MUST still CANCEL even if fingerprint was previously approved
        assertEquals(
            WebViewSecurityPolicy.SslDecision.CANCEL,
            WebViewSecurityPolicy.evaluateSslError(
                errorUrl = "https://192.168.1.1/status",
                committedUrl = "https://192.168.1.1/",
                isUntrustedError = true,
                allowSelfSignedLan = false,
                approvedFingerprints = mapOf("192.168.1.1" to fp1),
                certFingerprint = fp1
            )
        )

        // 6. LAN host + SSL_UNTRUSTED + fingerprint CHANGED mid-session -> PROMPT_TOFU even if allowSelfSignedLan=true!
        assertEquals(
            WebViewSecurityPolicy.SslDecision.PROMPT_TOFU,
            WebViewSecurityPolicy.evaluateSslError(
                errorUrl = "https://192.168.1.1/status",
                committedUrl = "https://192.168.1.1/",
                isUntrustedError = true,
                allowSelfSignedLan = true,
                approvedFingerprints = mapOf("192.168.1.1" to fp1),
                certFingerprint = fp2
            )
        )

        // 7. LAN host + SSL_UNTRUSTED + allowSelfSignedLan=true + UNSEEN cert -> MUST still PROMPT_TOFU (NEVER silent PROCEED!)
        assertEquals(
            "First contact on unseen LAN self-signed cert MUST prompt TOFU even when allowSelfSignedLan=true (guards v2.6.0 upgrades)",
            WebViewSecurityPolicy.SslDecision.PROMPT_TOFU,
            WebViewSecurityPolicy.evaluateSslError(
                errorUrl = "https://192.168.1.1/",
                committedUrl = "https://192.168.1.1/",
                isUntrustedError = true,
                allowSelfSignedLan = true,
                approvedFingerprints = emptyMap(),
                certFingerprint = fp1
            )
        )

        // 8. Blank / unreadable certificate fingerprint -> ALWAYS CANCEL (never prompt or proceed without verifiable SHA-256!)
        assertEquals(
            "Blank fingerprint MUST fail closed with CANCEL",
            WebViewSecurityPolicy.SslDecision.CANCEL,
            WebViewSecurityPolicy.evaluateSslError(
                errorUrl = "https://192.168.1.1/",
                committedUrl = "https://192.168.1.1/",
                isUntrustedError = true,
                allowSelfSignedLan = true,
                approvedFingerprints = mapOf("192.168.1.1" to fp1),
                certFingerprint = ""
            )
        )
        assertEquals(
            "Whitespace fingerprint MUST fail closed with CANCEL",
            WebViewSecurityPolicy.SslDecision.CANCEL,
            WebViewSecurityPolicy.evaluateSslError(
                errorUrl = "https://192.168.1.1/",
                committedUrl = "https://192.168.1.1/",
                isUntrustedError = true,
                allowSelfSignedLan = false,
                approvedFingerprints = emptyMap(),
                certFingerprint = "   "
            )
        )
    }

    // ==================== 3. CONNECTOR DEFAULT PORT & PORT VALIDATION ====================

    @Test
    fun test_09_connector_default_port_and_strict_port_validation() {
        assertEquals(22, RouterProfileFormHelper.defaultPortForConnector(RouterConnectorType.SSH_CLI))
        assertEquals(22, RouterProfileFormHelper.defaultPortForConnector(RouterConnectorType.OPENWRT_SSH))
        assertEquals(8728, RouterProfileFormHelper.defaultPortForConnector(RouterConnectorType.MIKROTIK_BINARY_API))
        assertEquals(80, RouterProfileFormHelper.defaultPortForConnector(RouterConnectorType.WEB_ADMIN))
        assertEquals(443, RouterProfileFormHelper.defaultPortForConnector(RouterConnectorType.MIKROTIK_REST_HTTPS))
        assertEquals(8443, RouterProfileFormHelper.defaultPortForConnector(RouterConnectorType.UNIFI_REST_HTTPS))

        assertEquals(22, RouterProfileFormHelper.parseValidatedPort("", RouterConnectorType.SSH_CLI))
        assertEquals(8728, RouterProfileFormHelper.parseValidatedPort("  ", RouterConnectorType.MIKROTIK_BINARY_API))
        assertEquals(8443, RouterProfileFormHelper.parseValidatedPort("8443", RouterConnectorType.UNIFI_REST_HTTPS))
        assertEquals(1, RouterProfileFormHelper.parseValidatedPort("1", RouterConnectorType.WEB_ADMIN))
        assertEquals(65535, RouterProfileFormHelper.parseValidatedPort("65535", RouterConnectorType.WEB_ADMIN))

        assertNull("Port 0 must be rejected", RouterProfileFormHelper.parseValidatedPort("0", RouterConnectorType.SSH_CLI))
        assertNull("Negative port must be rejected", RouterProfileFormHelper.parseValidatedPort("-22", RouterConnectorType.SSH_CLI))
        assertNull("Port > 65535 must be rejected", RouterProfileFormHelper.parseValidatedPort("65536", RouterConnectorType.SSH_CLI))
        assertNull("Non-numeric port must be rejected", RouterProfileFormHelper.parseValidatedPort("abc", RouterConnectorType.SSH_CLI))

        assertTrue(RouterProfileFormHelper.isValidTcpUdpPort("443"))
        assertFalse(RouterProfileFormHelper.isValidTcpUdpPort("0"))
        assertFalse(RouterProfileFormHelper.isValidTcpUdpPort("70000"))
        assertFalse(RouterProfileFormHelper.isValidTcpUdpPort(""))
    }

    // ==================== 4. TOPOLOGY SINGLE-SATELLITE GEOMETRY ====================

    @Test
    fun test_10_topology_single_satellite_centered_and_radius_y_non_clipping() {
        val singleAngle = TopologyLayoutHelper.satelliteAngleRadians(index = 0, totalCount = 1)
        assertEquals("Lone satellite must be centered at PI * 0.5", PI * 0.5, singleAngle, 1e-6)

        val firstOfThree = TopologyLayoutHelper.satelliteAngleRadians(index = 0, totalCount = 3)
        val midOfThree = TopologyLayoutHelper.satelliteAngleRadians(index = 1, totalCount = 3)
        val lastOfThree = TopologyLayoutHelper.satelliteAngleRadians(index = 2, totalCount = 3)
        assertEquals(PI * 0.12, firstOfThree, 1e-6)
        assertEquals(PI * 0.50, midOfThree, 1e-6)
        assertEquals(PI * 0.88, lastOfThree, 1e-6)

        assertEquals(0.36f, TopologyLayoutHelper.SATELLITE_RADIUS_Y_FACTOR, 1e-6f)
    }

    // ==================== 5. DEVICE DETAIL CREDENTIALS FALLBACK & BITMAP DOWNSAMPLING ====================

    @Test
    fun test_11_device_credentials_falls_back_to_matching_router_profile_when_blank() {
        val blankStored = DeviceCredentials(ip = "192.168.88.1")
        val routerProfile = RouterProfile(
            id = "rtr-1",
            name = "MikroTik Core",
            connectorType = RouterConnectorType.MIKROTIK_BINARY_API,
            urlOrHost = "192.168.88.1",
            port = 8729,
            username = "netadmin",
            password = "secret-router-pass"
        )

        val resolved = DeviceCredentialsResolver.resolveEffectiveCredentials(
            ip = "192.168.88.1",
            storedCreds = blankStored,
            profileRouters = listOf(routerProfile)
        )
        assertEquals("netadmin", resolved.mikrotikUser)
        assertEquals("secret-router-pass", resolved.mikrotikPassword)
        assertEquals(8729, resolved.mikrotikApiPort)
        assertTrue("Port 8729 should enable TLS flag", resolved.mikrotikUseTls)
        assertEquals("netadmin", resolved.sshUser)
        assertEquals("secret-router-pass", resolved.sshPassword)

        // Existing non-blank device-creds password MUST NOT be clobbered by router fallback
        val customStored = DeviceCredentials(
            ip = "192.168.88.1",
            sshUser = "root",
            sshPassword = "custom-ssh-only",
            mikrotikUser = "mt-user",
            mikrotikPassword = "custom-mt-password"
        )
        val preserved = DeviceCredentialsResolver.resolveEffectiveCredentials(
            ip = "192.168.88.1",
            storedCreds = customStored,
            profileRouters = listOf(routerProfile)
        )
        assertEquals("custom-ssh-only", preserved.sshPassword)
        assertEquals("root", preserved.sshUser)
        assertEquals("custom-mt-password", preserved.mikrotikPassword)
        assertEquals("mt-user", preserved.mikrotikUser)
    }

    @Test
    fun test_12_bitmap_downsample_inSampleSize_caps_max_dimension_1280() {
        assertEquals(1, DeviceCredentialsResolver.calculateInSampleSize(640, 480, 1280))
        assertEquals(1, DeviceCredentialsResolver.calculateInSampleSize(1280, 720, 1280))
        assertEquals(2, DeviceCredentialsResolver.calculateInSampleSize(2560, 1440, 1280))
        assertEquals(4, DeviceCredentialsResolver.calculateInSampleSize(4096, 3072, 1280))
        assertEquals(1, DeviceCredentialsResolver.calculateInSampleSize(0, 0, 1280))
    }

    @Test
    fun test_13_consumer_firewall_rule_feedback_distinguishes_dns_guard_vs_full_dpi() {
        // 1. BLOCK_DOMAIN works under DNS_GUARD -> immediate success, no shield upgrade needed
        val domainDnsGuard = ConsumerTextFormatter.evaluateFirewallRuleFeedback(
            ruleType = RuleType.BLOCK_DOMAIN,
            ruleValue = "malware.example",
            added = true,
            vpnRunning = true,
            vpnMode = VpnInspectionMode.DNS_GUARD
        )
        assertEquals("Đã bật chặn malware.example thành công!", domainDnsGuard.message)
        assertFalse(domainDnsGuard.needsShieldAction)
        assertNull(domainDnsGuard.requiredShieldMode)
        assertEquals(
            domainDnsGuard.message,
            ConsumerTextFormatter.formatFirewallRuleFeedback(
                RuleType.BLOCK_DOMAIN, "malware.example", added = true, vpnRunning = true, vpnMode = VpnInspectionMode.DNS_GUARD
            )
        )

        // 2. BLOCK_IP under DNS_GUARD -> truthful warning + FULL_DPI upgrade prompt
        val ipDnsGuard = ConsumerTextFormatter.evaluateFirewallRuleFeedback(
            ruleType = RuleType.BLOCK_IP,
            ruleValue = "192.168.1.99",
            added = true,
            vpnRunning = true,
            vpnMode = VpnInspectionMode.DNS_GUARD
        )
        assertFalse("BLOCK_IP under DNS_GUARD must NOT claim active success", ipDnsGuard.message.contains("thành công"))
        assertTrue("Must mention Full DPI requirement", ipDnsGuard.message.contains("Full DPI"))
        assertTrue(ipDnsGuard.needsShieldAction)
        assertEquals(VpnInspectionMode.FULL_DPI, ipDnsGuard.requiredShieldMode)
        assertTrue(ipDnsGuard.isUpgradeFromDnsGuard)

        // 3. BLOCK_PORT under DNS_GUARD -> truthful warning + FULL_DPI upgrade prompt
        val portDnsGuard = ConsumerTextFormatter.evaluateFirewallRuleFeedback(
            ruleType = RuleType.BLOCK_PORT,
            ruleValue = "23",
            added = true,
            vpnRunning = true,
            vpnMode = VpnInspectionMode.DNS_GUARD
        )
        assertFalse("BLOCK_PORT under DNS_GUARD must NOT claim active success", portDnsGuard.message.contains("thành công"))
        assertTrue("Must mention Full DPI requirement", portDnsGuard.message.contains("Full DPI"))
        assertTrue(portDnsGuard.needsShieldAction)
        assertEquals(VpnInspectionMode.FULL_DPI, portDnsGuard.requiredShieldMode)
        assertTrue(portDnsGuard.isUpgradeFromDnsGuard)

        // 4. BLOCK_IP & BLOCK_PORT under FULL_DPI -> immediate active success
        val ipFullDpi = ConsumerTextFormatter.evaluateFirewallRuleFeedback(
            ruleType = RuleType.BLOCK_IP,
            ruleValue = "192.168.1.99",
            added = true,
            vpnRunning = true,
            vpnMode = VpnInspectionMode.FULL_DPI
        )
        assertEquals("Đã bật chặn 192.168.1.99 thành công!", ipFullDpi.message)
        assertFalse(ipFullDpi.needsShieldAction)
        assertNull(ipFullDpi.requiredShieldMode)

        val portFullDpi = ConsumerTextFormatter.evaluateFirewallRuleFeedback(
            ruleType = RuleType.BLOCK_PORT,
            ruleValue = "23",
            added = true,
            vpnRunning = true,
            vpnMode = VpnInspectionMode.FULL_DPI
        )
        assertEquals("Đã bật chặn 23 thành công!", portFullDpi.message)
        assertFalse(portFullDpi.needsShieldAction)

        // 5. VPN stopped -> BLOCK_DOMAIN prompts DNS_GUARD; BLOCK_IP & BLOCK_PORT prompt FULL_DPI
        val domainStopped = ConsumerTextFormatter.evaluateFirewallRuleFeedback(
            ruleType = RuleType.BLOCK_DOMAIN,
            ruleValue = "bad.example.com",
            added = true,
            vpnRunning = false,
            vpnMode = VpnInspectionMode.DNS_GUARD
        )
        assertTrue(domainStopped.needsShieldAction)
        assertEquals(VpnInspectionMode.DNS_GUARD, domainStopped.requiredShieldMode)
        assertFalse(domainStopped.isUpgradeFromDnsGuard)

        val ipStopped = ConsumerTextFormatter.evaluateFirewallRuleFeedback(
            ruleType = RuleType.BLOCK_IP,
            ruleValue = "10.0.0.55",
            added = true,
            vpnRunning = false,
            vpnMode = VpnInspectionMode.DNS_GUARD
        )
        assertTrue(ipStopped.needsShieldAction)
        assertEquals(VpnInspectionMode.FULL_DPI, ipStopped.requiredShieldMode)
        assertFalse(ipStopped.isUpgradeFromDnsGuard)
        assertTrue(ipStopped.message.contains("Full DPI"))

        val portStopped = ConsumerTextFormatter.evaluateFirewallRuleFeedback(
            ruleType = RuleType.BLOCK_PORT,
            ruleValue = "5555",
            added = true,
            vpnRunning = false,
            vpnMode = VpnInspectionMode.DNS_GUARD
        )
        assertTrue(portStopped.needsShieldAction)
        assertEquals(VpnInspectionMode.FULL_DPI, portStopped.requiredShieldMode)
        assertFalse(portStopped.isUpgradeFromDnsGuard)

        // 6. Failed add -> no shield action
        val failed = ConsumerTextFormatter.evaluateFirewallRuleFeedback(
            ruleType = RuleType.BLOCK_IP,
            ruleValue = "invalid-ip",
            added = false,
            vpnRunning = false,
            vpnMode = VpnInspectionMode.DNS_GUARD
        )
        assertFalse(failed.needsShieldAction)
        assertNull(failed.requiredShieldMode)
    }
}
