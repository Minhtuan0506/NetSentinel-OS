package com.lanwan.sentinel.ui

import com.lanwan.sentinel.model.AiDialect
import com.lanwan.sentinel.model.AiFinalUserReport
import com.lanwan.sentinel.model.AiHubConfig
import com.lanwan.sentinel.model.AiProviderConfig
import com.lanwan.sentinel.model.AiProviderSlot
import com.lanwan.sentinel.model.ConsumerNavTab
import com.lanwan.sentinel.model.LanTlsCertPin
import com.lanwan.sentinel.model.LocalNetworkSnapshot
import com.lanwan.sentinel.model.RouterConnectorType
import com.lanwan.sentinel.model.SimpleHealthStatus
import com.lanwan.sentinel.model.VpnInspectionMode
import com.lanwan.sentinel.ui.screens.AiDraftGuard
import com.lanwan.sentinel.ui.screens.AiProviderDraft
import com.lanwan.sentinel.ui.screens.ConsumerDeepLinkRouter
import com.lanwan.sentinel.ui.screens.ConsumerHeroStateMapper
import com.lanwan.sentinel.ui.screens.ConsumerHeroTone
import com.lanwan.sentinel.ui.screens.ConsumerTextFormatter
import com.lanwan.sentinel.ui.screens.RouterInputValidator
import com.lanwan.sentinel.ui.screens.RouterProfileFormHelper
import com.lanwan.sentinel.ui.screens.WebViewSecurityPolicy
import com.lanwan.sentinel.ui.screens.WebViewSessionHolder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UiPolicyAndConsumerLogicV3Test {

    @Test
    fun tlsTrustShieldOffCancelsSelfSignedLanImmediatelyAndOnPromptsTofu() {
        val certFp = WebViewSecurityPolicy.sha256FingerprintHex("router-self-signed-v3".toByteArray())
        val rotatedFp = WebViewSecurityPolicy.sha256FingerprintHex("rotated-mitm-cert-v3".toByteArray())

        // TLS Trust Shield OFF -> ALWAYS CANCEL (strict CA-only) even on LAN & even if session map has an approved fingerprint!
        assertEquals(
            WebViewSecurityPolicy.SslDecision.CANCEL,
            WebViewSecurityPolicy.evaluateSslError(
                errorUrl = "https://192.168.1.1/login",
                committedUrl = "https://192.168.1.1/",
                isUntrustedError = true,
                allowSelfSignedLan = false,
                approvedFingerprints = emptyMap(),
                certFingerprint = certFp
            )
        )
        assertEquals(
            WebViewSecurityPolicy.SslDecision.CANCEL,
            WebViewSecurityPolicy.evaluateSslError(
                errorUrl = "https://192.168.1.1/status",
                committedUrl = "https://192.168.1.1/",
                isUntrustedError = true,
                allowSelfSignedLan = false,
                approvedFingerprints = mapOf("192.168.1.1" to certFp),
                certFingerprint = certFp
            )
        )

        // TLS Trust Shield ON -> unseen LAN cert prompts TOFU; pinned cert proceeds; changed cert re-prompts TOFU
        assertEquals(
            WebViewSecurityPolicy.SslDecision.PROMPT_TOFU,
            WebViewSecurityPolicy.evaluateSslError(
                errorUrl = "https://192.168.1.1/login",
                committedUrl = "https://192.168.1.1/",
                isUntrustedError = true,
                allowSelfSignedLan = true,
                approvedFingerprints = emptyMap(),
                certFingerprint = certFp
            )
        )
        assertEquals(
            WebViewSecurityPolicy.SslDecision.PROCEED,
            WebViewSecurityPolicy.evaluateSslError(
                errorUrl = "https://192.168.1.1/status",
                committedUrl = "https://192.168.1.1/",
                isUntrustedError = true,
                allowSelfSignedLan = true,
                approvedFingerprints = mapOf("192.168.1.1" to certFp),
                certFingerprint = certFp
            )
        )
        assertEquals(
            WebViewSecurityPolicy.SslDecision.PROMPT_TOFU,
            WebViewSecurityPolicy.evaluateSslError(
                errorUrl = "https://192.168.1.1/status",
                committedUrl = "https://192.168.1.1/",
                isUntrustedError = true,
                allowSelfSignedLan = true,
                approvedFingerprints = mapOf("192.168.1.1" to certFp),
                certFingerprint = rotatedFp
            )
        )

        // Shared URL normalization rejects dangerous schemes
        assertEquals("https://192.168.1.1/cgi-bin", WebViewSecurityPolicy.normalizeHttpOrHttpsInput("https://192.168.1.1/cgi-bin"))
        assertEquals("http://192.168.1.1", WebViewSecurityPolicy.normalizeHttpOrHttpsInput("192.168.1.1"))
        assertNull(WebViewSecurityPolicy.normalizeHttpOrHttpsInput("javascript:alert(1)"))
        assertNull(WebViewSecurityPolicy.normalizeHttpOrHttpsInput("file:///etc/passwd"))
        assertNull(WebViewSecurityPolicy.normalizeHttpOrHttpsInput("intent://scan/#Intent;end"))
    }

    @Test
    fun consumerHeroStateMachineNeverShowsSafeTitleOnAmberOrBlueOnLowScore() {
        val connectedWifi = LocalNetworkSnapshot(
            isConnected = true,
            wifiSsid = "Home_5G",
            transportType = "WI-FI",
            gatewayIp = "192.168.1.1"
        )
        val staleSafeReport = AiFinalUserReport(
            status = SimpleHealthStatus.AN_TOAN,
            headline = "Mạng nhà ổn định",
            plainSummary = "OK"
        )

        // 1. Stale AN_TOAN report + 1 new stranger MUST become Amber/Red and NEVER display "An toàn"
        val strangerWithSafeReport = ConsumerHeroStateMapper.resolve(
            localNet = connectedWifi,
            healthScore = 82,
            strangerCount = 1,
            finalReport = staleSafeReport
        )
        assertTrue(
            "Stranger present MUST elevate card to Amber or Red",
            strangerWithSafeReport.tone == ConsumerHeroTone.CAUTION_AMBER ||
                strangerWithSafeReport.tone == ConsumerHeroTone.CRITICAL_RED
        )
        assertFalse(
            "Amber/Red card MUST NEVER claim Safe title ('An toàn')",
            strangerWithSafeReport.title.contains("An toàn", ignoreCase = true)
        )

        // 2. Low score (< 80) without report MUST NOT be calm HEALTHY_BLUE
        val lowScoreNoReport = ConsumerHeroStateMapper.resolve(
            localNet = connectedWifi,
            healthScore = 64,
            strangerCount = 0,
            finalReport = null
        )
        assertNotEquals(ConsumerHeroTone.HEALTHY_BLUE, lowScoreNoReport.tone)
        assertNotEquals(ConsumerHeroTone.SAFE_EMERALD, lowScoreNoReport.tone)
        assertFalse(lowScoreNoReport.title.contains("An toàn", ignoreCase = true))

        // 3. Critical low score (< 55) MUST be CRITICAL_RED even without report
        val critScore = ConsumerHeroStateMapper.resolve(
            localNet = connectedWifi,
            healthScore = 42,
            strangerCount = 0,
            finalReport = null
        )
        assertEquals(ConsumerHeroTone.CRITICAL_RED, critScore.tone)

        // 4. Disconnected state uses network-neutral title, and 4G Cellular connected is NOT treated as disconnected
        val disconnected = ConsumerHeroStateMapper.resolve(
            localNet = LocalNetworkSnapshot(isConnected = false),
            healthScore = 90,
            strangerCount = 0,
            finalReport = null
        )
        assertEquals(ConsumerHeroTone.DISCONNECTED_SLATE, disconnected.tone)
        assertFalse(disconnected.title.contains("Chưa kết nối Wi-Fi", ignoreCase = true))

        val cellularConnected = ConsumerHeroStateMapper.resolve(
            localNet = LocalNetworkSnapshot(isConnected = true, transportType = "CELLULAR"),
            healthScore = 92,
            strangerCount = 0,
            finalReport = null
        )
        assertEquals(ConsumerHeroTone.HEALTHY_BLUE, cellularConnected.tone)
        assertTrue(cellularConnected.title.contains("4G") || cellularConnected.title.contains("5G"))
    }

    @Test
    fun consumerDeepLinkRoutesAllNotificationTargetsToValid3TabDestinations() {
        // HOME mappings
        listOf("HOME", "DASHBOARD", "NOC", "AUTOPILOT", "PROPOSALS").forEach { target ->
            val route = ConsumerDeepLinkRouter.resolve(target)
            assertEquals("Target '$target' must route to HOME", ConsumerNavTab.HOME, route.tab)
        }

        // ALERTS / IDS -> HOME + openAlertsSheet
        listOf("ALERTS", "IDS").forEach { target ->
            val route = ConsumerDeepLinkRouter.resolve(target)
            assertEquals("Target '$target' must route to HOME", ConsumerNavTab.HOME, route.tab)
            assertTrue("Target '$target' must open alerts sheet", route.openAlertsSheet)
        }

        // PROTECTION/SHIELD/PLAYBOOKS/DPI -> SETTINGS + focusShield
        listOf("PROTECTION", "SHIELD", "PLAYBOOKS", "DPI").forEach { target ->
            val route = ConsumerDeepLinkRouter.resolve(target)
            assertEquals("Target '$target' must route to SETTINGS", ConsumerNavTab.SETTINGS, route.tab)
            assertTrue("Target '$target' must focus Shield card", route.focusShield)
        }

        // FIREWALL/PACKETS -> SETTINGS + openBlockedRulesSheet + focusShield
        listOf("FIREWALL", "PACKETS").forEach { target ->
            val route = ConsumerDeepLinkRouter.resolve(target)
            assertEquals("Target '$target' must route to SETTINGS", ConsumerNavTab.SETTINGS, route.tab)
            assertTrue("Target '$target' must open blocked rules sheet", route.openBlockedRulesSheet)
            assertTrue("Target '$target' must focus Shield card", route.focusShield)
        }

        // AI_SOC / AI_SIMPLE / AI_ASK routes to HOME + opens AI assistant panel
        listOf("AI_SOC", "AI_SIMPLE", "AI_ASK").forEach { target ->
            val aiRoute = ConsumerDeepLinkRouter.resolve(target)
            assertEquals(ConsumerNavTab.HOME, aiRoute.tab)
            assertTrue(aiRoute.openAiAssistant)
        }

        // DEVICES & SETTINGS & AI_HUB / AI_SETTINGS & BROWSER
        listOf("DEVICES", "LAN", "WIFI", "MESH").forEach { target ->
            assertEquals(ConsumerNavTab.DEVICES, ConsumerDeepLinkRouter.resolve(target).tab)
        }
        listOf("SETTINGS", "WAN_TOOLS", "WAN", "SPEED", "TOOLBOX", "TOOLS", "OTA").forEach { target ->
            assertEquals(ConsumerNavTab.SETTINGS, ConsumerDeepLinkRouter.resolve(target).tab)
        }
        listOf("AI_HUB", "AI_SETTINGS").forEach { target ->
            val route = ConsumerDeepLinkRouter.resolve(target)
            assertEquals(ConsumerNavTab.SETTINGS, route.tab)
            assertTrue("Target '$target' must open AI key sheet", route.openAiKeySheet)
        }
        assertTrue(ConsumerDeepLinkRouter.resolve("MODEM_BROWSER").openModemBrowser)
        assertTrue(ConsumerDeepLinkRouter.resolve("BROWSER").openModemBrowser)
    }

    @Test
    fun portAndIpValidatorsRejectInvalidInputsAndDefaultUnifiTo8443() {
        // D6: UniFi REST HTTPS must default to 8443 consistently everywhere
        assertEquals(8443, RouterInputValidator.defaultPort(RouterConnectorType.UNIFI_REST_HTTPS))
        assertEquals(8443, RouterProfileFormHelper.defaultPortForConnector(RouterConnectorType.UNIFI_REST_HTTPS))
        assertEquals(443, RouterInputValidator.defaultPort(RouterConnectorType.MIKROTIK_REST_HTTPS))
        assertEquals(8728, RouterInputValidator.defaultPort(RouterConnectorType.MIKROTIK_BINARY_API))
        assertEquals(22, RouterInputValidator.defaultPort(RouterConnectorType.SSH_CLI))
        assertEquals(80, RouterInputValidator.defaultPort(RouterConnectorType.WEB_ADMIN))

        // Strict TCP/UDP ports 1..65535
        assertEquals(8443, RouterInputValidator.parseStrictlyValidatedPort("8443"))
        assertEquals(1, RouterInputValidator.parseStrictlyValidatedPort("1"))
        assertEquals(65535, RouterInputValidator.parseStrictlyValidatedPort("65535"))
        assertNull(RouterInputValidator.parseStrictlyValidatedPort("0"))
        assertNull(RouterInputValidator.parseStrictlyValidatedPort("-1"))
        assertNull(RouterInputValidator.parseStrictlyValidatedPort("65536"))
        assertNull(RouterInputValidator.parseStrictlyValidatedPort("ssh"))
        assertNull(RouterInputValidator.parseStrictlyValidatedPort(""))

        // MikroTik IP/CIDR block validation
        assertTrue(RouterInputValidator.isValidIpv4OrCidr("185.220.101.4"))
        assertTrue(RouterInputValidator.isValidIpv4OrCidr("192.168.1.0/24"))
        assertTrue(RouterInputValidator.isValidIpv4OrCidr("10.0.0.5/32"))
        assertFalse("Must reject 0.0.0.0/0 global blackhole", RouterInputValidator.isValidIpv4OrCidr("0.0.0.0/0"))
        assertFalse("Must reject >32 CIDR", RouterInputValidator.isValidIpv4OrCidr("192.168.1.1/33"))
        assertFalse("Must reject invalid octet", RouterInputValidator.isValidIpv4OrCidr("192.168.999.1"))
        assertFalse("Must reject hostname/garbage in MikroTik IP block input", RouterInputValidator.isValidIpv4OrCidr("evil.example.com; /system reboot"))
        assertFalse(RouterInputValidator.isValidIpv4OrCidr(""))
    }

    @Test
    fun aiConfigDraftGuardDoesNotOverwriteDirtyUserEditsOnBackgroundProbe() {
        val initialDraft = AiProviderDraft(
            baseUrl = "https://custom-gateway.local/v1",
            apiKey = "sk-typing-halfway",
            selectedModel = "gpt-5.2"
        )
        val bgProbeConfig = AiProviderConfig(
            baseUrl = "https://9r.nobihome.vn/v1",
            apiKey = "sk-old-key",
            selectedModel = "gemini-2.5-flash",
            lastTestStatus = "Auto-Probe OK (95ms)"
        )

        // Dirty draft on same profile MUST be preserved against background emission
        val (keptDraft, keptDirty) = AiDraftGuard.reconcileProviderDraft(
            currentDraft = initialDraft,
            dirty = true,
            incomingConfig = bgProbeConfig,
            incomingProfileId = "prof-home",
            lastProfileId = "prof-home"
        )
        assertTrue(keptDirty)
        assertEquals("https://custom-gateway.local/v1", keptDraft.baseUrl)
        assertEquals("sk-typing-halfway", keptDraft.apiKey)
        assertEquals("gpt-5.2", keptDraft.selectedModel)

        // Clean draft OR profile switch syncs cleanly from incoming config
        val (syncedClean, cleanDirty) = AiDraftGuard.reconcileProviderDraft(
            currentDraft = initialDraft,
            dirty = false,
            incomingConfig = bgProbeConfig,
            incomingProfileId = "prof-home",
            lastProfileId = "prof-home"
        )
        assertFalse(cleanDirty)
        assertEquals("gemini-2.5-flash", syncedClean.selectedModel)

        val (switchedProfileDraft, switchedDirty) = AiDraftGuard.reconcileProviderDraft(
            currentDraft = initialDraft,
            dirty = true,
            incomingConfig = bgProbeConfig,
            incomingProfileId = "prof-office",
            lastProfileId = "prof-home"
        )
        assertFalse(switchedDirty)
        assertEquals("https://9r.nobihome.vn/v1", switchedProfileDraft.baseUrl)

        // Multi-provider AiHubConfig draft guard
        val editedHub = AiHubConfig(
            slots = listOf(
                AiProviderSlot(
                    id = "slot-claude",
                    displayName = "Claude Work",
                    dialect = AiDialect.ANTHROPIC_NATIVE,
                    baseUrl = "https://api.anthropic.com/v1",
                    apiKey = "sk-ant-wip",
                    model = "claude-sonnet-4-5"
                )
            ),
            activeSlotId = "slot-claude",
            autoFailoverEnabled = true
        )
        val backgroundHub = AiHubConfig(slots = emptyList(), activeSlotId = "", autoFailoverEnabled = false)
        val (keptHub, hubDirty) = AiDraftGuard.reconcileHubDraft(
            currentDraft = editedHub,
            dirty = true,
            incomingConfig = backgroundHub,
            incomingProfileId = "prof-home",
            lastProfileId = "prof-home"
        )
        assertTrue(hubDirty)
        assertEquals("slot-claude", keptHub.activeSlotId)
        assertEquals("sk-ant-wip", keptHub.slots.first().apiKey)
    }

    @Test
    fun aiHubSlotSelectionSurvivesEditsToNonActiveSlotsAndFallsBackWhenDeleted() {
        val primarySlot = AiProviderSlot(
            id = "slot-primary",
            displayName = "NobiHome",
            dialect = AiDialect.OPENAI_COMPAT,
            baseUrl = "https://9r.nobihome.vn/v1",
            apiKey = "sk-primary",
            model = "gemini-2.5-flash"
        )
        val secondarySlot = AiProviderSlot(
            id = "slot-secondary",
            displayName = "Claude",
            dialect = AiDialect.ANTHROPIC_NATIVE,
            baseUrl = "https://api.anthropic.com/v1",
            apiKey = "sk-ant-1",
            model = "claude-sonnet-4-5"
        )
        val editedSecondary = secondarySlot.copy(apiKey = "sk-ant-123456")
        val updatedHub = AiHubConfig(
            slots = listOf(primarySlot, editedSecondary),
            activeSlotId = "slot-primary",
            autoFailoverEnabled = true
        )

        // Editing non-active slot-secondary MUST keep slot-secondary selected
        assertEquals(
            "slot-secondary",
            AiDraftGuard.resolveSelectedSlotId("slot-secondary", updatedHub)
        )

        // Deleting currently selected slot falls back to activeSlotId (or first remaining)
        val afterDelete = updatedHub.copy(slots = listOf(primarySlot))
        assertEquals(
            "slot-primary",
            AiDraftGuard.resolveSelectedSlotId("slot-secondary", afterDelete)
        )
    }

    @Test
    fun retainedWebViewTabReturnPreservesActivePageWhileExplicitNavigationLoads() {
        // Fresh session (no WebView yet) -> LOAD_URL
        assertEquals(
            WebViewSecurityPolicy.RetainedLoadDecision.LOAD_URL,
            WebViewSecurityPolicy.decideRetainedInitialUrlAction(
                initialUrl = "https://192.168.1.1",
                hasWebView = false,
                currentWebUrl = null,
                lastConsumedInitialUrl = "",
                openSeq = 0L,
                lastConsumedOpenSeq = -1L
            )
        )

        // Returning to Browser tab after user navigated inside router -> KEEP_EXISTING
        assertEquals(
            WebViewSecurityPolicy.RetainedLoadDecision.KEEP_EXISTING,
            WebViewSecurityPolicy.decideRetainedInitialUrlAction(
                initialUrl = "https://192.168.1.1",
                hasWebView = true,
                currentWebUrl = "https://192.168.1.1/cgi-bin/wireless.asp",
                lastConsumedInitialUrl = "https://192.168.1.1",
                openSeq = 0L,
                lastConsumedOpenSeq = 0L
            )
        )

        // Explicit new open request from DeviceDetailScreen (even for another URL or bumped openSeq) -> LOAD_URL
        assertEquals(
            WebViewSecurityPolicy.RetainedLoadDecision.LOAD_URL,
            WebViewSecurityPolicy.decideRetainedInitialUrlAction(
                initialUrl = "https://192.168.1.25:8443",
                hasWebView = true,
                currentWebUrl = "https://192.168.1.1/cgi-bin/wireless.asp",
                lastConsumedInitialUrl = "https://192.168.1.1",
                openSeq = 1L,
                lastConsumedOpenSeq = 0L
            )
        )
        assertEquals(
            WebViewSecurityPolicy.RetainedLoadDecision.LOAD_URL,
            WebViewSecurityPolicy.decideRetainedInitialUrlAction(
                initialUrl = "https://192.168.1.1",
                hasWebView = true,
                currentWebUrl = "https://192.168.1.1/cgi-bin/wireless.asp",
                lastConsumedInitialUrl = "https://192.168.1.1",
                openSeq = 2L,
                lastConsumedOpenSeq = 1L
            )
        )
    }

    @Test
    fun shieldActivationHelperUpgradesActiveDnsGuardToFullDpiInsteadOfStopping() {
        assertEquals(
            ConsumerTextFormatter.ShieldActionKind.UPGRADE_MODE,
            ConsumerTextFormatter.resolveShieldActivationAction(
                vpnRunning = true,
                currentMode = VpnInspectionMode.DNS_GUARD,
                requiredMode = VpnInspectionMode.FULL_DPI
            )
        )
        assertEquals(
            ConsumerTextFormatter.ShieldActionKind.START_VPN,
            ConsumerTextFormatter.resolveShieldActivationAction(
                vpnRunning = false,
                currentMode = VpnInspectionMode.DNS_GUARD,
                requiredMode = VpnInspectionMode.FULL_DPI
            )
        )
        assertEquals(
            ConsumerTextFormatter.ShieldActionKind.NONE,
            ConsumerTextFormatter.resolveShieldActivationAction(
                vpnRunning = true,
                currentMode = VpnInspectionMode.FULL_DPI,
                requiredMode = VpnInspectionMode.FULL_DPI
            )
        )
    }

    @Test
    fun tlsPinCacheIsolatesPortsAndEvictsDeletedPinsOnSync() {
        assertEquals("192.168.1.1:443", WebViewSecurityPolicy.extractHostPortKey("https://192.168.1.1/login"))
        assertEquals("192.168.1.1:8443", WebViewSecurityPolicy.extractHostPortKey("https://192.168.1.1:8443/manage"))
        assertEquals("192.168.1.1:443", WebViewSecurityPolicy.normalizePinTargetKey("192.168.1.1"))
        assertEquals("192.168.1.1:8443", WebViewSecurityPolicy.normalizePinTargetKey("192.168.1.1:8443"))

        val fp443 = WebViewSecurityPolicy.sha256FingerprintHex("router-port-443".toByteArray())
        val fp8443 = WebViewSecurityPolicy.sha256FingerprintHex("unifi-port-8443".toByteArray())
        val holder = WebViewSessionHolder()
        holder.syncPersistedPins(
            pins = listOf(LanTlsCertPin("prof-1", "192.168.1.1:443", fp443)),
            tlsShieldEnabled = true
        )

        // Port 443 proceeds; port 8443 on SAME IP MUST prompt TOFU independently
        assertEquals(
            WebViewSecurityPolicy.SslDecision.PROCEED,
            WebViewSecurityPolicy.evaluateSslError(
                errorUrl = "https://192.168.1.1/status",
                committedUrl = "https://192.168.1.1/",
                isUntrustedError = true,
                allowSelfSignedLan = true,
                approvedFingerprints = holder.approvedSslFingerprints,
                certFingerprint = fp443
            )
        )
        assertEquals(
            WebViewSecurityPolicy.SslDecision.PROMPT_TOFU,
            WebViewSecurityPolicy.evaluateSslError(
                errorUrl = "https://192.168.1.1:8443/login",
                committedUrl = "https://192.168.1.1:8443/",
                isUntrustedError = true,
                allowSelfSignedLan = true,
                approvedFingerprints = holder.approvedSslFingerprints,
                certFingerprint = fp8443
            )
        )

        // Pin deleted from Pin Manager -> syncPersistedPins evicts stale key so next hit prompts TOFU
        holder.syncPersistedPins(pins = emptyList(), tlsShieldEnabled = true)
        assertEquals(
            WebViewSecurityPolicy.SslDecision.PROMPT_TOFU,
            WebViewSecurityPolicy.evaluateSslError(
                errorUrl = "https://192.168.1.1/status",
                committedUrl = "https://192.168.1.1/",
                isUntrustedError = true,
                allowSelfSignedLan = true,
                approvedFingerprints = holder.approvedSslFingerprints,
                certFingerprint = fp443
            )
        )

        // Re-adding persisted pin & toggling Shield OFF -> ON re-seeds cleanly
        holder.syncPersistedPins(listOf(LanTlsCertPin("prof-1", "192.168.1.1:443", fp443)), tlsShieldEnabled = false)
        assertTrue(holder.approvedSslFingerprints.isEmpty())
        holder.syncPersistedPins(listOf(LanTlsCertPin("prof-1", "192.168.1.1:443", fp443)), tlsShieldEnabled = true)
        assertEquals(fp443, holder.approvedSslFingerprints["192.168.1.1:443"])
    }

    @Test
    fun webViewSessionHolderResetsPreviousProfileSynchronouslyBeforeAttachAndKeepsLaunchedEffectIdempotent() {
        val holder = WebViewSessionHolder()
        val lifecycleEvents = mutableListOf<String>()
        val fpA = WebViewSecurityPolicy.sha256FingerprintHex("router-a".toByteArray())
        val fpB = WebViewSecurityPolicy.sha256FingerprintHex("router-b".toByteArray())

        // 1. Initial attach under prof-A
        val switchedInitial = holder.prepareSessionForProfileAttach("prof-A") {
            lifecycleEvents += "destroy"
            holder.destroySession()
        }
        assertFalse("Initial blank -> prof-A attach must not trigger destroySession", switchedInitial)
        assertEquals("prof-A", holder.boundProfileId)
        holder.seedPersistedPins(listOf(LanTlsCertPin("prof-A", "192.168.1.1:443", fpA)))
        holder.markInitialUrlConsumed("https://192.168.1.1", 1L)
        assertTrue(lifecycleEvents.isEmpty())

        // 2. Profile switch prof-A -> prof-B: AndroidView(factory) synchronously resets BEFORE new WebView creation
        val switchedB = holder.prepareSessionForProfileAttach("prof-B") {
            lifecycleEvents += "destroy-prev-sync"
            holder.destroySession()
        }
        assertTrue("Profile switch inside attach MUST synchronously destroy previous profile session", switchedB)
        assertEquals(listOf("destroy-prev-sync"), lifecycleEvents)
        assertEquals("prof-B", holder.boundProfileId)
        assertEquals("", holder.lastConsumedInitialUrl)
        assertEquals(-1L, holder.lastConsumedOpenSeq)
        assertTrue("Previous profile TLS pins must be cleared on synchronous reset", holder.approvedSslFingerprints.isEmpty())

        // 3. Newly created prof-B session consumes URL & seeds pins
        holder.markInitialUrlConsumed("https://192.168.88.1", 2L)
        holder.seedPersistedPins(listOf(LanTlsCertPin("prof-B", "192.168.88.1:443", fpB)))

        // 4. Post-composition LaunchedEffect calls onProfileChanged("prof-B") -> MUST be idempotent & keep prof-B alive!
        holder.onProfileChanged("prof-B")
        assertEquals("https://192.168.88.1", holder.lastConsumedInitialUrl)
        assertEquals(2L, holder.lastConsumedOpenSeq)
        assertEquals(fpB, holder.approvedSslFingerprints["192.168.88.1:443"])
    }
}
