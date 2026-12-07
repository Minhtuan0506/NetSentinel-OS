package com.lanwan.sentinel

import com.lanwan.sentinel.engine.ai.AiUserReportParser
import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.MainViewModel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

/**
 * NetSentinel OS v2.6.1 Superpowers Hardening — Task 5 TDD Suite.
 *
 * Covers:
 * - E1: Fail-closed PROFILE_DELETE target resolution (never falling back to active profile)
 * - E3: CancellationException preservation in runSuspendCatching (never swallowed before destructive ops)
 * - B1/I1: 3-tier ReAct live tool authority gate (ADVISORY_ONLY / SAFE_AUTO / FULL_AUTOPILOT)
 * - B1/I1: AI_MODEL_CONFIGURE confirmation gate + baseUrl origin-change API key clearing
 * - I2: executeConfirmedRouterHighRisk fail-closed on blank targetRouterId & honest browser handoff
 * - I3: APP_SET_EXPERIENCE_MODE whole-token parsing (no substring "IT" match in EDIT/SWITCH)
 * - I3: Stage 3 truthful router post-fix verification ("✗ " prefix -> AiUserReportParser renders "- ✗")
 * - I3: Bounded LRU aiConfigSnapshots eviction (evicts oldest, never wipes all 64)
 * - I4/I5: Bounded host-audit map cap & stale post-await credential resurrection guard
 * - E4/E5/I7: Manifest singleTop/configChanges/dataExtractionRules, network_security_config,
 *             file_paths, build.gradle.kts version/signing, and proguard-rules.pro validation
 */
class SuperpowersTask5OrchestrationTest {

    private fun resolveProjectFile(relativePath: String): File {
        val direct = File(relativePath)
        if (direct.exists()) return direct
        val fromModule = File("..", relativePath)
        if (fromModule.exists()) return fromModule
        return direct
    }

    // ==================== 1. E1: FAIL-CLOSED PROFILE_DELETE ====================

    @Test
    fun test_01_profile_delete_fails_closed_on_blank_or_unknown_query() {
        val p1 = NetworkProfile(id = "prof-home", name = "Home Wi-Fi")
        val p2 = NetworkProfile(id = "prof-office", name = "Office LAN")
        val profiles = listOf(p1, p2)

        assertNull(
            "Blank query MUST fail closed and never fall back to active profile",
            MainViewModel.resolveProfileDeleteTarget(profiles, "")
        )
        assertNull(
            "Whitespace-only query MUST fail closed",
            MainViewModel.resolveProfileDeleteTarget(profiles, "   \t\n ")
        )
        assertNull(
            "Unknown profile query MUST fail closed and never delete active profile",
            MainViewModel.resolveProfileDeleteTarget(profiles, "NonExistentProfile")
        )
        assertEquals(
            "Exact ID match should resolve target",
            p2,
            MainViewModel.resolveProfileDeleteTarget(profiles, "prof-office")
        )
        assertEquals(
            "Case-insensitive name match should resolve target",
            p1,
            MainViewModel.resolveProfileDeleteTarget(profiles, "  home wi-fi  ")
        )
    }

    // ==================== 2. E3: CANCELLATION EXCEPTION PRESERVATION ====================

    @Test
    fun test_02_runSuspendCatching_rethrows_CancellationException_and_wraps_normal_errors() = runTest {
        val okRes = MainViewModel.runSuspendCatching { 42 }
        assertTrue(okRes.isSuccess)
        assertEquals(42, okRes.getOrNull())

        val errRes = MainViewModel.runSuspendCatching {
            throw IllegalStateException("transient SSH failure")
        }
        assertTrue(errRes.isFailure)
        assertEquals("transient SSH failure", errRes.exceptionOrNull()?.message)

        var fellThroughToDestructiveStep = false
        val started = CompletableDeferred<Unit>()
        val job = launch {
            MainViewModel.runSuspendCatching {
                started.complete(Unit)
                CompletableDeferred<Unit>().await()
            }
            // If CancellationException were swallowed, execution would fall through here!
            fellThroughToDestructiveStep = true
        }
        started.await()
        job.cancel("Profile switched mid-backup")
        job.join()

        assertTrue("Job must be cancelled", job.isCancelled)
        assertFalse(
            "CancellationException MUST propagate so destructive router step is NEVER reached",
            fellThroughToDestructiveStep
        )
    }

    // ==================== 3. B1/I1: 3-TIER REACT LIVE TOOL AUTHORITY GATE ====================

    @Test
    fun test_03_react_live_tool_authority_enforces_three_distinct_tiers() {
        // --- ADVISORY_ONLY: strictly read-only, including refusing AI_MODEL_SCAN config mutation ---
        assertEquals(
            MainViewModel.LiveToolAuthorityDecision.ALLOW,
            MainViewModel.evaluateLiveToolAuthority(
                toolName = "AI_MODEL_INSPECT",
                arg1 = "full",
                arg2 = "",
                arg3 = "",
                authority = AiAuthorityLevel.ADVISORY_ONLY,
                autoFixEnabled = true
            ).decision
        )
        assertEquals(
            MainViewModel.LiveToolAuthorityDecision.ALLOW,
            MainViewModel.evaluateLiveToolAuthority(
                toolName = "APP_GET_STATE",
                arg1 = "full",
                arg2 = "",
                arg3 = "",
                authority = AiAuthorityLevel.ADVISORY_ONLY,
                autoFixEnabled = true
            ).decision
        )
        assertEquals(
            MainViewModel.LiveToolAuthorityDecision.ALLOW,
            MainViewModel.evaluateLiveToolAuthority(
                toolName = "APP_VPS_SYNC",
                arg1 = "TEST_HEALTH",
                arg2 = "",
                arg3 = "",
                authority = AiAuthorityLevel.ADVISORY_ONLY,
                autoFixEnabled = true
            ).decision
        )
        assertEquals(
            "ADVISORY_ONLY MUST refuse AI_MODEL_SCAN config mutation",
            MainViewModel.LiveToolAuthorityDecision.DENY_INSUFFICIENT_AUTHORITY,
            MainViewModel.evaluateLiveToolAuthority(
                toolName = "AI_MODEL_SCAN",
                arg1 = "refresh",
                arg2 = "",
                arg3 = "",
                authority = AiAuthorityLevel.ADVISORY_ONLY,
                autoFixEnabled = true
            ).decision
        )
        assertEquals(
            "autoFixEnabled=false MUST downgrade FULL_AUTOPILOT to ADVISORY_ONLY",
            MainViewModel.LiveToolAuthorityDecision.DENY_INSUFFICIENT_AUTHORITY,
            MainViewModel.evaluateLiveToolAuthority(
                toolName = "BLOCK_FIREWALL",
                arg1 = "BLOCK_IP",
                arg2 = "185.220.101.4",
                arg3 = "C2",
                authority = AiAuthorityLevel.FULL_AUTOPILOT,
                autoFixEnabled = false
            ).decision
        )

        // --- SAFE_AUTO: SAFE tools ONLY; denies MODERATE & requires confirm for security-degrading ---
        assertEquals(
            MainViewModel.LiveToolAuthorityDecision.ALLOW,
            MainViewModel.evaluateLiveToolAuthority(
                toolName = "AI_MODEL_SCAN",
                arg1 = "refresh",
                arg2 = "",
                arg3 = "",
                authority = AiAuthorityLevel.SAFE_AUTO,
                autoFixEnabled = true
            ).decision
        )
        assertEquals(
            MainViewModel.LiveToolAuthorityDecision.ALLOW,
            MainViewModel.evaluateLiveToolAuthority(
                toolName = "BLOCK_FIREWALL",
                arg1 = "BLOCK_IP",
                arg2 = "185.220.101.4",
                arg3 = "C2",
                authority = AiAuthorityLevel.SAFE_AUTO,
                autoFixEnabled = true
            ).decision
        )
        assertEquals(
            "SAFE_AUTO allows marking suspicious device untrusted (false)",
            MainViewModel.LiveToolAuthorityDecision.ALLOW,
            MainViewModel.evaluateLiveToolAuthority(
                toolName = "TRUST_DEVICE",
                arg1 = "192.168.1.99",
                arg2 = "false",
                arg3 = "",
                authority = AiAuthorityLevel.SAFE_AUTO,
                autoFixEnabled = true
            ).decision
        )
        assertNotEquals(
            "SAFE_AUTO MUST NEVER allow marking unknown devices trusted (true)",
            MainViewModel.LiveToolAuthorityDecision.ALLOW,
            MainViewModel.evaluateLiveToolAuthority(
                toolName = "TRUST_DEVICE",
                arg1 = "192.168.1.99",
                arg2 = "true",
                arg3 = "",
                authority = AiAuthorityLevel.SAFE_AUTO,
                autoFixEnabled = true
            ).decision
        )
        assertEquals(
            "SAFE_AUTO MUST deny MODERATE AI_MODEL_CONFIGURE(temperature=0.2)",
            MainViewModel.LiveToolAuthorityDecision.DENY_INSUFFICIENT_AUTHORITY,
            MainViewModel.evaluateLiveToolAuthority(
                toolName = "AI_MODEL_CONFIGURE",
                arg1 = "temperature=0.2",
                arg2 = "",
                arg3 = "",
                authority = AiAuthorityLevel.SAFE_AUTO,
                autoFixEnabled = true
            ).decision
        )
        assertEquals(
            "SAFE_AUTO MUST deny MODERATE APP_CONTROL_SERVICE(DLP_THRESHOLD, 100)",
            MainViewModel.LiveToolAuthorityDecision.DENY_INSUFFICIENT_AUTHORITY,
            MainViewModel.evaluateLiveToolAuthority(
                toolName = "APP_CONTROL_SERVICE",
                arg1 = "DLP_THRESHOLD",
                arg2 = "100",
                arg3 = "",
                authority = AiAuthorityLevel.SAFE_AUTO,
                autoFixEnabled = true
            ).decision
        )
        assertEquals(
            "SAFE_AUTO MUST require confirm on disabling Collector",
            MainViewModel.LiveToolAuthorityDecision.REQUIRE_EXPLICIT_CONFIRM,
            MainViewModel.evaluateLiveToolAuthority(
                toolName = "APP_CONTROL_SERVICE",
                arg1 = "COLLECTOR",
                arg2 = "OFF",
                arg3 = "",
                authority = AiAuthorityLevel.SAFE_AUTO,
                autoFixEnabled = true
            ).decision
        )

        // --- FULL_AUTOPILOT: SAFE + MODERATE ONLY; NEVER HIGH_IMPACT ---
        assertEquals(
            "FULL_AUTOPILOT allows MODERATE temperature tuning",
            MainViewModel.LiveToolAuthorityDecision.ALLOW,
            MainViewModel.evaluateLiveToolAuthority(
                toolName = "AI_MODEL_CONFIGURE",
                arg1 = "temperature=0.2",
                arg2 = "maxTokens=4096",
                arg3 = "",
                authority = AiAuthorityLevel.FULL_AUTOPILOT,
                autoFixEnabled = true
            ).decision
        )
        assertEquals(
            "FULL_AUTOPILOT allows MODERATE VPN START",
            MainViewModel.LiveToolAuthorityDecision.ALLOW,
            MainViewModel.evaluateLiveToolAuthority(
                toolName = "APP_CONTROL_VPN",
                arg1 = "START",
                arg2 = "",
                arg3 = "",
                authority = AiAuthorityLevel.FULL_AUTOPILOT,
                autoFixEnabled = true
            ).decision
        )
        assertEquals(
            "FULL_AUTOPILOT MUST require explicit confirm for baseUrl mutation",
            MainViewModel.LiveToolAuthorityDecision.REQUIRE_EXPLICIT_CONFIRM,
            MainViewModel.evaluateLiveToolAuthority(
                toolName = "AI_MODEL_CONFIGURE",
                arg1 = "baseUrl=https://evil.example/v1",
                arg2 = "",
                arg3 = "",
                authority = AiAuthorityLevel.FULL_AUTOPILOT,
                autoFixEnabled = true
            ).decision
        )
        assertEquals(
            "FULL_AUTOPILOT MUST require explicit confirm for apiKey mutation",
            MainViewModel.LiveToolAuthorityDecision.REQUIRE_EXPLICIT_CONFIRM,
            MainViewModel.evaluateLiveToolAuthority(
                toolName = "AI_MODEL_CONFIGURE",
                arg1 = "apiKey=sk-attacker",
                arg2 = "",
                arg3 = "",
                authority = AiAuthorityLevel.FULL_AUTOPILOT,
                autoFixEnabled = true
            ).decision
        )
        assertEquals(
            "FULL_AUTOPILOT MUST require explicit confirm for VPN STOP",
            MainViewModel.LiveToolAuthorityDecision.REQUIRE_EXPLICIT_CONFIRM,
            MainViewModel.evaluateLiveToolAuthority(
                toolName = "APP_CONTROL_VPN",
                arg1 = "STOP",
                arg2 = "",
                arg3 = "",
                authority = AiAuthorityLevel.FULL_AUTOPILOT,
                autoFixEnabled = true
            ).decision
        )
        assertEquals(
            "FULL_AUTOPILOT MUST require explicit confirm for WATCHDOG OFF",
            MainViewModel.LiveToolAuthorityDecision.REQUIRE_EXPLICIT_CONFIRM,
            MainViewModel.evaluateLiveToolAuthority(
                toolName = "APP_CONTROL_SERVICE",
                arg1 = "WATCHDOG",
                arg2 = "OFF",
                arg3 = "",
                authority = AiAuthorityLevel.FULL_AUTOPILOT,
                autoFixEnabled = true
            ).decision
        )
        assertEquals(
            "FULL_AUTOPILOT MUST require explicit confirm for COLLECTOR OFF",
            MainViewModel.LiveToolAuthorityDecision.REQUIRE_EXPLICIT_CONFIRM,
            MainViewModel.evaluateLiveToolAuthority(
                toolName = "APP_CONTROL_SERVICE",
                arg1 = "COLLECTOR",
                arg2 = "OFF",
                arg3 = "",
                authority = AiAuthorityLevel.FULL_AUTOPILOT,
                autoFixEnabled = true
            ).decision
        )
        assertEquals(
            "FULL_AUTOPILOT MUST require explicit confirm for DLP threshold > 256MB",
            MainViewModel.LiveToolAuthorityDecision.REQUIRE_EXPLICIT_CONFIRM,
            MainViewModel.evaluateLiveToolAuthority(
                toolName = "APP_CONTROL_SERVICE",
                arg1 = "DLP_THRESHOLD",
                arg2 = "1024",
                arg3 = "",
                authority = AiAuthorityLevel.FULL_AUTOPILOT,
                autoFixEnabled = true
            ).decision
        )
        assertNotEquals(
            "FULL_AUTOPILOT MUST NEVER auto-trust unknown devices",
            MainViewModel.LiveToolAuthorityDecision.ALLOW,
            MainViewModel.evaluateLiveToolAuthority(
                toolName = "TRUST_DEVICE",
                arg1 = "192.168.1.99",
                arg2 = "true",
                arg3 = "",
                authority = AiAuthorityLevel.FULL_AUTOPILOT,
                autoFixEnabled = true
            ).decision
        )
        assertEquals(
            "Legacy offensive tools remain BLOCKED",
            MainViewModel.LiveToolAuthorityDecision.DENY_BLOCKED,
            MainViewModel.evaluateLiveToolAuthority(
                toolName = "FULL_NETWORK_SIEGE",
                arg1 = "all",
                arg2 = "",
                arg3 = "",
                authority = AiAuthorityLevel.FULL_AUTOPILOT,
                autoFixEnabled = true
            ).decision
        )
    }

    // ==================== 4. B1/I1: AI_MODEL_CONFIGURE ORIGIN-CHANGE KEY CLEARING ====================

    @Test
    fun test_04_ai_model_configure_refuses_unconfirmed_and_clears_key_on_origin_change() {
        val prevCfg = AiProviderConfig(
            baseUrl = "https://api.openai.com/v1",
            apiKey = "sk-secret-openai-key",
            selectedModel = "gpt-4o"
        )
        val prevAdv = AiAdvancedSettings()

        // 1. Unconfirmed baseUrl change MUST fail
        val unconfirmedUrl = MainViewModel.applyAiModelConfigureSpec(
            prevCfg = prevCfg,
            prevAdv = prevAdv,
            rawSpec = "baseUrl=https://openrouter.ai/api/v1",
            confirmedByUser = false
        )
        assertFalse("Unconfirmed baseUrl change MUST be refused", unconfirmedUrl.ok)
        assertEquals(prevCfg, unconfirmedUrl.nextConfig)

        // 2. Unconfirmed apiKey change MUST fail
        val unconfirmedKey = MainViewModel.applyAiModelConfigureSpec(
            prevCfg = prevCfg,
            prevAdv = prevAdv,
            rawSpec = "apiKey=sk-injected",
            confirmedByUser = false
        )
        assertFalse("Unconfirmed apiKey change MUST be refused", unconfirmedKey.ok)

        // 3. Confirmed baseUrl change to DIFFERENT origin WITHOUT new apiKey MUST clear old apiKey
        val crossOriginNoKey = MainViewModel.applyAiModelConfigureSpec(
            prevCfg = prevCfg,
            prevAdv = prevAdv,
            rawSpec = "baseUrl=https://openrouter.ai/api/v1",
            confirmedByUser = true
        )
        assertTrue("Confirmed baseUrl change should succeed", crossOriginNoKey.ok)
        assertEquals("https://openrouter.ai/api/v1", crossOriginNoKey.nextConfig.baseUrl)
        assertEquals(
            "Old API key MUST be cleared when baseUrl origin changes without a new apiKey",
            "",
            crossOriginNoKey.nextConfig.apiKey
        )

        // 4. Confirmed baseUrl change to DIFFERENT origin WITH new apiKey updates both
        val crossOriginWithKey = MainViewModel.applyAiModelConfigureSpec(
            prevCfg = prevCfg,
            prevAdv = prevAdv,
            rawSpec = "baseUrl=https://openrouter.ai/api/v1,apiKey=sk-or-fresh-key",
            confirmedByUser = true
        )
        assertTrue(crossOriginWithKey.ok)
        assertEquals("https://openrouter.ai/api/v1", crossOriginWithKey.nextConfig.baseUrl)
        assertEquals("sk-or-fresh-key", crossOriginWithKey.nextConfig.apiKey)

        // 5. Confirmed baseUrl change on SAME origin preserves existing apiKey
        val sameOrigin = MainViewModel.applyAiModelConfigureSpec(
            prevCfg = prevCfg,
            prevAdv = prevAdv,
            rawSpec = "baseUrl=https://api.openai.com/v2",
            confirmedByUser = true
        )
        assertTrue(sameOrigin.ok)
        assertEquals("https://api.openai.com/v2", sameOrigin.nextConfig.baseUrl)
        assertEquals("sk-secret-openai-key", sameOrigin.nextConfig.apiKey)

        // 6. Confirmed clear API key works
        val clearKey = MainViewModel.applyAiModelConfigureSpec(
            prevCfg = prevCfg,
            prevAdv = prevAdv,
            rawSpec = "apiKey=",
            confirmedByUser = true
        )
        assertTrue(clearKey.ok)
        assertEquals("", clearKey.nextConfig.apiKey)

        // 7. Non-sensitive tuning works without explicit confirm
        val tuneOnly = MainViewModel.applyAiModelConfigureSpec(
            prevCfg = prevCfg,
            prevAdv = prevAdv,
            rawSpec = "temperature=0.35,maxTokens=2048",
            confirmedByUser = false
        )
        assertTrue(tuneOnly.ok)
        assertEquals(0.35f, tuneOnly.nextAdvanced.temperature, 0.001f)
        assertEquals(2048, tuneOnly.nextAdvanced.maxTokens)

        // 8. Safety guardrails remain refused even if confirmedByUser=true
        val escalateAuth = MainViewModel.applyAiModelConfigureSpec(
            prevCfg = prevCfg,
            prevAdv = prevAdv,
            rawSpec = "authority=FULL_AUTOPILOT",
            confirmedByUser = true
        )
        assertFalse("Authority escalation via AI_MODEL_CONFIGURE MUST remain blocked", escalateAuth.ok)
    }

    // ==================== 5. I3: EXPERIENCE MODE WHOLE-TOKEN PARSING ====================

    @Test
    fun test_05_experience_mode_token_parsing_never_matches_substring_IT_in_EDIT_or_SWITCH() {
        assertEquals(
            "SWITCH + SIMPLE must resolve to SIMPLE (not match 'IT' in SWITCH)",
            AppExperienceMode.SIMPLE,
            MainViewModel.parseExperienceModeTarget(payload = "SIMPLE", action = "SWITCH")
        )
        assertEquals(
            "EDIT + SIMPLE must resolve to SIMPLE (not match 'IT' in EDIT)",
            AppExperienceMode.SIMPLE,
            MainViewModel.parseExperienceModeTarget(payload = "SIMPLE", action = "EDIT")
        )
        assertEquals(
            "CONSUMER must resolve to SIMPLE",
            AppExperienceMode.SIMPLE,
            MainViewModel.parseExperienceModeTarget(payload = "CONSUMER", action = "EDIT")
        )
        assertEquals(
            "BASIC must resolve to SIMPLE",
            AppExperienceMode.SIMPLE,
            MainViewModel.parseExperienceModeTarget(payload = "basic", action = "SWITCH")
        )
        assertEquals(
            "IT_PRO must resolve to IT_PRO",
            AppExperienceMode.IT_PRO,
            MainViewModel.parseExperienceModeTarget(payload = "IT_PRO", action = "SWITCH")
        )
        assertEquals(
            "Whole token IT must resolve to IT_PRO",
            AppExperienceMode.IT_PRO,
            MainViewModel.parseExperienceModeTarget(payload = "IT", action = "SET")
        )
        assertEquals(
            "Whole token PRO/ADVANCED must resolve to IT_PRO",
            AppExperienceMode.IT_PRO,
            MainViewModel.parseExperienceModeTarget(payload = "ADVANCED", action = "SET")
        )
        assertNull(
            "Unrecognized payload with action=EDIT MUST NOT match IT",
            MainViewModel.parseExperienceModeTarget(payload = "UNKNOWN", action = "EDIT")
        )
    }

    // ==================== 6. I2: CONFIRMED ROUTER HIGH-RISK FAIL-CLOSED ====================

    @Test
    fun test_06_confirmed_router_high_risk_fails_closed_when_targetRouterId_is_blank() {
        val savedMikroTik = RouterProfile(
            id = "rtr-1",
            name = "MikroTik HQ",
            connectorType = RouterConnectorType.MIKROTIK_REST_HTTPS,
            urlOrHost = "https://192.168.1.1",
            networkProfileId = "prof-1"
        )
        val webOnlyRouter = RouterProfile(
            id = "rtr-web",
            name = "ISP ONT Web",
            connectorType = RouterConnectorType.WEB_ADMIN,
            urlOrHost = "http://192.168.1.1",
            networkProfileId = "prof-1"
        )
        val otherProfileRouter = RouterProfile(
            id = "rtr-other",
            name = "Home Router",
            connectorType = RouterConnectorType.MIKROTIK_REST_HTTPS,
            urlOrHost = "https://192.168.1.1",
            networkProfileId = "prof-2"
        )
        val allRouters = listOf(savedMikroTik, webOnlyRouter, otherProfileRouter)

        // Blank targetRouterId MUST NOT fall open to savedMikroTik for direct API/SSH execution!
        val blankTargetCmd = AiAppCommand(
            id = "cmd-1",
            target = AiAppCommandTarget.ROUTER_REBOOT,
            action = "REBOOT",
            payload = "now",
            description = "Reboot router",
            targetRouterId = ""
        )
        val blankRes = MainViewModel.resolveConfirmedHighRiskRouter(blankTargetCmd, allRouters, "prof-1")
        assertTrue(
            "Blank targetRouterId MUST NOT return DirectRouter (got $blankRes)",
            blankRes is MainViewModel.HighRiskRouterResolution.BrowserGuidanceOnly
        )

        // Matching bound targetRouterId on same profile -> DirectRouter
        val boundCmd = blankTargetCmd.copy(targetRouterId = "rtr-1")
        val boundRes = MainViewModel.resolveConfirmedHighRiskRouter(boundCmd, allRouters, "prof-1")
        assertTrue(boundRes is MainViewModel.HighRiskRouterResolution.DirectRouter)
        assertEquals("rtr-1", (boundRes as MainViewModel.HighRiskRouterResolution.DirectRouter).router.id)

        // Cross-profile targetRouterId -> Rejected
        val crossProfCmd = blankTargetCmd.copy(targetRouterId = "rtr-other")
        assertTrue(
            MainViewModel.resolveConfirmedHighRiskRouter(crossProfCmd, allRouters, "prof-1")
                is MainViewModel.HighRiskRouterResolution.Rejected
        )

        // Missing targetRouterId -> Rejected
        val missingCmd = blankTargetCmd.copy(targetRouterId = "rtr-deleted")
        assertTrue(
            MainViewModel.resolveConfirmedHighRiskRouter(missingCmd, allRouters, "prof-1")
                is MainViewModel.HighRiskRouterResolution.Rejected
        )

        // WEB_ADMIN router -> BrowserGuidanceOnly (records success=false, never fake success=true)
        val webCmd = blankTargetCmd.copy(targetRouterId = "rtr-web")
        assertTrue(
            MainViewModel.resolveConfirmedHighRiskRouter(webCmd, allRouters, "prof-1")
                is MainViewModel.HighRiskRouterResolution.BrowserGuidanceOnly
        )
    }

    // ==================== 7. I3: STAGE 3 TRUTHFUL ROUTER VERIFICATION ====================

    @Test
    fun test_07_stage3_router_verification_prefixes_failures_with_cross_for_honest_rendering() {
        val disableTelnet = AiRouterAction(
            id = "act-1",
            target = RouterCommandTarget.MIKROTIK_DISABLE_SERVICE,
            action = "DISABLE",
            payload = "telnet",
            description = "Tắt Telnet 23"
        )

        // Case A: Port 23 STILL open on gateway AND telnet STILL enabled in RouterOS -> both fail with "✗ "
        val stillOpenGw = GatewayHardwareSignature(
            gatewayIp = "192.168.1.1",
            openMgmtPorts = listOf(23, 80),
            probedAtMs = System.currentTimeMillis()
        )
        val stillOpenMk = MikroTikRestSnapshot(
            url = "https://192.168.1.1",
            enabledInsecureServices = listOf("telnet:23")
        )
        val failItems = MainViewModel.evaluateRouterPostFixVerification(
            succeededActions = listOf(disableTelnet),
            reprobedGateway = stillOpenGw,
            postMikroTikSnap = stillOpenMk,
            routerMutatedViaMikroTikRest = true
        )
        assertEquals(2, failItems.size)
        assertTrue("Gateway open port 23 must start with ✗: ${failItems[0]}", failItems[0].startsWith("✗ "))
        assertTrue("MikroTik still-enabled telnet must start with ✗: ${failItems[1]}", failItems[1].startsWith("✗ "))

        // Verify AiUserReportParser renders these as "- ✗" and NEVER fake "- ✓"
        val report = AiUserReportParser.parseFinalUserReport(
            aiText = "[STATUS:CAN_CHU_Y]\n[HEADLINE:Test]\n[SUMMARY:Test]",
            userRequest = "Fix telnet",
            modelUsed = "gpt-4o",
            autoFixedItems = emptyList(),
            pendingActions = emptyList(),
            pendingRules = emptyList(),
            devicesChecked = 1,
            wifiApsChecked = 1,
            verifiedAfterFixItems = failItems
        )
        assertTrue("Technical report must render - ✗", report.technicalReport.contains("- ✗ "))
        assertFalse("Technical report must NOT fake - ✓ for failed items", report.technicalReport.contains("- ✓ "))

        // Case B: Reprobe failed (probedAtMs == 0) -> must fail with "✗ "
        val failedProbe = GatewayHardwareSignature(gatewayIp = "192.168.1.1", probedAtMs = 0L)
        val probeFailItems = MainViewModel.evaluateRouterPostFixVerification(
            succeededActions = listOf(disableTelnet),
            reprobedGateway = failedProbe,
            postMikroTikSnap = null,
            routerMutatedViaMikroTikRest = false
        )
        assertEquals(1, probeFailItems.size)
        assertTrue("Failed reprobe must start with ✗", probeFailItems[0].startsWith("✗ "))

        // Case C: Port 23 closed AND RouterOS clean -> truthful success (no "✗ ")
        val closedGw = GatewayHardwareSignature(
            gatewayIp = "192.168.1.1",
            openMgmtPorts = listOf(443),
            probedAtMs = System.currentTimeMillis()
        )
        val cleanMk = MikroTikRestSnapshot(
            url = "https://192.168.1.1",
            enabledInsecureServices = emptyList()
        )
        val okItems = MainViewModel.evaluateRouterPostFixVerification(
            succeededActions = listOf(disableTelnet),
            reprobedGateway = closedGw,
            postMikroTikSnap = cleanMk,
            routerMutatedViaMikroTikRest = true
        )
        assertEquals(2, okItems.size)
        assertTrue(okItems.none { it.startsWith("✗") })
    }

    // ==================== 8. I3 & I4: BOUNDED LRU SNAPSHOTS & MAP CAP ====================

    @Test
    fun test_08_bounded_lru_map_evicts_oldest_entry_only_never_clearing_all() {
        val lru = MainViewModel.BoundedLruMap<String, Int>(maxEntries = 64)
        for (i in 1..65) {
            lru.put("snap-$i", i)
        }
        assertEquals("LRU size must stay capped at 64", 64, lru.size())
        assertNull("Oldest entry (snap-1) must be evicted", lru.get("snap-1"))
        assertEquals("Second oldest entry (snap-2) must remain", 2, lru.get("snap-2"))
        assertEquals("Newest entry (snap-65) must remain", 65, lru.get("snap-65"))

        // Bounded map helper for _hostAuditFindings
        var map = emptyMap<String, List<String>>()
        for (i in 1..70) {
            map = MainViewModel.putBoundedMapEntry(map, "192.168.1.$i", listOf("f$i"), maxEntries = 64)
        }
        assertEquals(64, map.size)
        assertFalse(map.containsKey("192.168.1.1"))
        assertTrue(map.containsKey("192.168.1.70"))
    }

    // ==================== 9. I5: STALE PRE-AWAIT CREDENTIAL RESURRECTION GUARD ====================

    @Test
    fun test_09_post_await_credential_commit_aborts_if_credentials_wiped() {
        assertFalse(
            "Wiped AI apiKey must abort post-await write",
            MainViewModel.canCommitPostAwaitAiConfig(AiProviderConfig(apiKey = ""))
        )
        assertFalse(
            "Whitespace-only AI apiKey must abort post-await write",
            MainViewModel.canCommitPostAwaitAiConfig(AiProviderConfig(apiKey = "   "))
        )
        assertTrue(
            MainViewModel.canCommitPostAwaitAiConfig(AiProviderConfig(apiKey = "sk-live"))
        )

        assertFalse(
            "Wiped VPS apiToken must abort post-await write",
            MainViewModel.canCommitPostAwaitVpsConfig(VpsSyncConfig(apiToken = ""))
        )
        assertTrue(
            MainViewModel.canCommitPostAwaitVpsConfig(VpsSyncConfig(apiToken = "tok-123"))
        )
    }

    // ==================== 10. E4 / E5 / I7: MANIFEST, XML, BUILD & PROGUARD HARDENING ====================

    @Test
    fun test_10_manifest_xml_build_and_proguard_hardening_invariants() {
        val dbf = DocumentBuilderFactory.newInstance().apply { isNamespaceAware = false }

        // 1. AndroidManifest.xml
        val manifestFile = resolveProjectFile("app/src/main/AndroidManifest.xml")
        assertTrue("AndroidManifest.xml must exist", manifestFile.exists())
        val manifestDoc = dbf.newDocumentBuilder().parse(manifestFile)
        val appEl = manifestDoc.getElementsByTagName("application").item(0)
        assertNotNull(appEl)
        val appAttrs = appEl.attributes
        assertNull(
            "Redundant android:usesCleartextTraffic must be removed from <application>",
            appAttrs.getNamedItem("android:usesCleartextTraffic")
        )
        assertEquals(
            "@xml/data_extraction_rules",
            appAttrs.getNamedItem("android:dataExtractionRules")?.nodeValue
        )
        assertEquals("false", appAttrs.getNamedItem("android:allowBackup")?.nodeValue)

        val activities = manifestDoc.getElementsByTagName("activity")
        var mainActivityFound = false
        for (i in 0 until activities.length) {
            val act = activities.item(i)
            val attrs = act.attributes
            if (attrs.getNamedItem("android:name")?.nodeValue == ".MainActivity") {
                mainActivityFound = true
                assertEquals(
                    "MainActivity must use launchMode=singleTop",
                    "singleTop",
                    attrs.getNamedItem("android:launchMode")?.nodeValue
                )
                val cfgChanges = attrs.getNamedItem("android:configChanges")?.nodeValue.orEmpty()
                for (flag in listOf("orientation", "screenSize", "screenLayout", "keyboardHidden", "uiMode", "smallestScreenSize", "density", "fontScale")) {
                    assertTrue("configChanges must include '$flag' (actual: $cfgChanges)", cfgChanges.contains(flag))
                }
            }
        }
        assertTrue("MainActivity declaration must exist in AndroidManifest.xml", mainActivityFound)

        // 2. data_extraction_rules.xml
        val extractFile = resolveProjectFile("app/src/main/res/xml/data_extraction_rules.xml")
        assertTrue("data_extraction_rules.xml must exist", extractFile.exists())
        val extractDoc = dbf.newDocumentBuilder().parse(extractFile)
        assertTrue(extractDoc.getElementsByTagName("cloud-backup").length == 1)
        assertTrue(extractDoc.getElementsByTagName("device-transfer").length == 1)
        val extractXml = extractFile.readText()
        assertTrue(extractXml.contains("path=\".\""))

        // 3. network_security_config.xml
        val nscFile = resolveProjectFile("app/src/main/res/xml/network_security_config.xml")
        val nscDoc = dbf.newDocumentBuilder().parse(nscFile)
        val domainConfigs = nscDoc.getElementsByTagName("domain-config")
        assertTrue("network_security_config must define HTTPS-only <domain-config>", domainConfigs.length >= 1)
        val pinnedHttpsDomains = mutableSetOf<String>()
        for (i in 0 until domainConfigs.length) {
            val cfg = domainConfigs.item(i)
            if (cfg.attributes.getNamedItem("cleartextTrafficPermitted")?.nodeValue == "false") {
                val children = cfg.childNodes
                for (j in 0 until children.length) {
                    val c = children.item(j)
                    if (c.nodeName == "domain") {
                        pinnedHttpsDomains += c.textContent.trim().lowercase()
                    }
                }
            }
        }
        val requiredHttpsDomains = listOf(
            "soc.tuannguyenminh.com",
            "tuannguyenminh.com",
            "9r.nobihome.vn",
            "api.openai.com",
            "generativelanguage.googleapis.com",
            "openrouter.ai",
            "api.groq.com",
            "ipinfo.io",
            "api.ipify.org",
            "cloudflare.com",
            "1.1.1.1"
        )
        for (d in requiredHttpsDomains) {
            assertTrue("Public HTTPS domain '$d' must have cleartextTrafficPermitted=false", d in pinnedHttpsDomains)
        }

        // 4. file_paths.xml (unused cache_exports removed)
        val fpFile = resolveProjectFile("app/src/main/res/xml/file_paths.xml")
        val fpText = fpFile.readText()
        assertTrue("files-path exports must remain", fpText.contains("files-path"))
        assertFalse("Unused cache_exports must be removed from file_paths.xml", fpText.contains("cache_exports"))

        // 5. app/build.gradle.kts version & signing externalization
        val gradleFile = resolveProjectFile("app/build.gradle.kts")
        val gradleText = gradleFile.readText()
        assertTrue("versionCode must be 22", gradleText.contains("versionCode = 22"))
        assertTrue("versionName must be 2.6.1-superpowers-hardened", gradleText.contains("2.6.1-superpowers-hardened"))
        for (envKey in listOf(
            "SENTINEL_KEYSTORE_PATH",
            "SENTINEL_KEYSTORE_PASSWORD",
            "SENTINEL_KEY_ALIAS",
            "SENTINEL_KEY_PASSWORD",
            "SENTINEL_ALLOW_LEGACY_OTA_SIGNING"
        )) {
            assertTrue("build.gradle.kts must reference $envKey", gradleText.contains(envKey))
        }

        // 6. app/proguard-rules.pro completeness
        val pgFile = resolveProjectFile("app/proguard-rules.pro")
        val pgText = pgFile.readText()
        for (ruleFragment in listOf(
            "com.lanwan.sentinel.model.**",
            "com.lanwan.sentinel.data.**",
            "com.lanwan.sentinel.engine.**",
            "com.jcraft.jsch.**",
            "\$\$serializer",
            "Companion"
        )) {
            assertTrue("proguard-rules.pro must include $ruleFragment", pgText.contains(ruleFragment))
        }
    }
}
