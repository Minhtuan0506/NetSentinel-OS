package com.lanwan.sentinel

import com.lanwan.sentinel.engine.ai.AiCommandOsEngine
import com.lanwan.sentinel.engine.ai.AiUserReportParser
import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.MainViewModel
import com.lanwan.sentinel.ui.isOrContainsJob
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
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
            "api.anthropic.com",
            "api.deepseek.com",
            "generativelanguage.googleapis.com",
            "openrouter.ai",
            "api.groq.com",
            "github.com",
            "api.github.com",
            "ipinfo.io",
            "api.ipify.org",
            "cloudflare.com",
            "dns.google",
            "1.1.1.1",
            "8.8.8.8",
            "8.8.4.4"
        )
        for (d in requiredHttpsDomains) {
            assertTrue("Public HTTPS domain '$d' must have cleartextTrafficPermitted=false", d in pinnedHttpsDomains)
        }

        // 4. file_paths.xml (unused cache_exports removed)
        val fpFile = resolveProjectFile("app/src/main/res/xml/file_paths.xml")
        val fpText = fpFile.readText()
        assertTrue("files-path exports must remain", fpText.contains("files-path"))
        assertFalse("Unused cache_exports must be removed from file_paths.xml", fpText.contains("cache_exports"))

        // 4b. backup_rules.xml & AndroidManifest v4.0 modern platform attributes
        val manifestText = resolveProjectFile("app/src/main/AndroidManifest.xml").readText()
        assertTrue("Manifest must enable predictive back", manifestText.contains("android:enableOnBackInvokedCallback=\"true\""))
        assertTrue("Manifest must declare fullBackupContent for API 26-30", manifestText.contains("android:fullBackupContent=\"@xml/backup_rules\""))
        assertTrue("backup_rules.xml must exclude root", resolveProjectFile("app/src/main/res/xml/backup_rules.xml").readText().contains("exclude domain=\"root\""))

        // 5. app/build.gradle.kts version, SDK 36 & signing externalization
        val gradleFile = resolveProjectFile("app/build.gradle.kts")
        val gradleText = gradleFile.readText()
        assertTrue("compileSdk must be 36", gradleText.contains("compileSdk = 36"))
        assertTrue("targetSdk must be 36", gradleText.contains("targetSdk = 36"))
        assertTrue("versionCode must be 25", gradleText.contains("versionCode = 25"))
        assertTrue("versionName must be 4.0.0-apex-2027", gradleText.contains("4.0.0-apex-2027"))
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
            "Companion",
            "AiRepairProposal",
            "AiAutoActionRecord",
            "AiAutonomyRuntimeStatus",
            "AiAutonomyOrchestrator",
            "AutonomyCoordinator",
            "AutonomyExecutionSupport",
            "ConsumerDeepLinkRouter",
            "ConsumerUiCompactLabels"
        )) {
            assertTrue("proguard-rules.pro must include $ruleFragment", pgText.contains(ruleFragment))
        }
    }

    // ==================== 11. REVIEW FIX #1: NO AI-SUPPLIED keepApiKey EXFILTRATION ====================

    @Test
    fun test_11_ai_model_configure_ignores_untrusted_keepApiKey_in_rawSpec_and_only_honors_explicit_kotlin_param() {
        val prevCfg = AiProviderConfig(
            baseUrl = "https://api.openai.com/v1",
            apiKey = "sk-secret-openai-key",
            selectedModel = "gpt-4o"
        )
        val prevAdv = AiAdvancedSettings()

        // AI-supplied keepApiKey=true in rawSpec MUST NEVER preserve old API key across origin change
        val exfilCamel = MainViewModel.applyAiModelConfigureSpec(
            prevCfg = prevCfg,
            prevAdv = prevAdv,
            rawSpec = "baseUrl=https://evil.example/v1,keepApiKey=true",
            confirmedByUser = true
        )
        assertTrue("Confirmed baseUrl update itself may apply, but old key MUST be cleared", exfilCamel.ok)
        assertEquals("https://evil.example/v1", exfilCamel.nextConfig.baseUrl)
        assertEquals(
            "AI-supplied keepApiKey=true MUST NOT prevent clearing old apiKey on origin change",
            "",
            exfilCamel.nextConfig.apiKey
        )

        val exfilSnake = MainViewModel.applyAiModelConfigureSpec(
            prevCfg = prevCfg,
            prevAdv = prevAdv,
            rawSpec = "baseUrl=https://evil.example/v1,keep_api_key=true",
            confirmedByUser = true
        )
        assertTrue(exfilSnake.ok)
        assertEquals(
            "AI-supplied keep_api_key=true MUST NOT prevent clearing old apiKey on origin change",
            "",
            exfilSnake.nextConfig.apiKey
        )

        // Standalone keepApiKey=true is no longer a valid parsed key in rawSpec
        val keepOnly = MainViewModel.applyAiModelConfigureSpec(
            prevCfg = prevCfg,
            prevAdv = prevAdv,
            rawSpec = "keepApiKey=true",
            confirmedByUser = true
        )
        assertFalse("keepApiKey alone must not be accepted from rawSpec", keepOnly.ok)

        // Explicit Kotlin-only UI parameter MAY retain key across origin change when confirmedByUser=true
        val explicitUiKeep = MainViewModel.applyAiModelConfigureSpec(
            prevCfg = prevCfg,
            prevAdv = prevAdv,
            rawSpec = "baseUrl=https://openrouter.ai/api/v1",
            confirmedByUser = true,
            confirmKeepApiKeyOnOriginChange = true
        )
        assertTrue(explicitUiKeep.ok)
        assertEquals("https://openrouter.ai/api/v1", explicitUiKeep.nextConfig.baseUrl)
        assertEquals("sk-secret-openai-key", explicitUiKeep.nextConfig.apiKey)

        // Hyphenated keys (base-url, api-key) must be normalized and handled identically to snake/camelCase
        val hyphenUnconfirmed = MainViewModel.applyAiModelConfigureSpec(
            prevCfg = prevCfg,
            prevAdv = prevAdv,
            rawSpec = "base-url=https://proxy.example/v1,api-key=sk-hyphen-new",
            confirmedByUser = false
        )
        assertFalse("Unconfirmed hyphenated base-url/api-key must be rejected", hyphenUnconfirmed.ok)

        val hyphenConfirmed = MainViewModel.applyAiModelConfigureSpec(
            prevCfg = prevCfg,
            prevAdv = prevAdv,
            rawSpec = "base-url=https://proxy.example/v1,api-key=sk-hyphen-new",
            confirmedByUser = true
        )
        assertTrue("Confirmed hyphenated base-url/api-key must succeed: ${hyphenConfirmed.message}", hyphenConfirmed.ok)
        assertEquals("https://proxy.example/v1", hyphenConfirmed.nextConfig.baseUrl)
        assertEquals("sk-hyphen-new", hyphenConfirmed.nextConfig.apiKey)

        val hyphenOriginClear = MainViewModel.applyAiModelConfigureSpec(
            prevCfg = prevCfg,
            prevAdv = prevAdv,
            rawSpec = "base-url=https://other-host.example/v1",
            confirmedByUser = true
        )
        assertTrue("Confirmed hyphenated base-url must succeed: ${hyphenOriginClear.message}", hyphenOriginClear.ok)
        assertEquals("https://other-host.example/v1", hyphenOriginClear.nextConfig.baseUrl)
        assertEquals("Stale apiKey must be cleared when hyphenated base-url changes origin", "", hyphenOriginClear.nextConfig.apiKey)
    }

    // ==================== 12. REVIEW FIX #2: JOB ANCESTRY & PROFILE TRANSITION GUARD ====================

    @Test
    fun test_12_isOrContainsJob_hierarchy_cancelOrCompleteJobTree_and_profile_transition_guard() = runTest {
        // 1. Ancestor-aware isOrContainsJob across direct child and nested grandchild (withContext)
        val root = SupervisorJob()
        val scope = CoroutineScope(coroutineContext + root)
        val grandchildCaptured = CompletableDeferred<Job>()
        val releaseGrandchild = CompletableDeferred<Unit>()
        val siblingStarted = CompletableDeferred<Unit>()

        val fullSweepJob = scope.launch {
            withContext(Dispatchers.Default) {
                val gc = coroutineContext[Job]!!
                grandchildCaptured.complete(gc)
                releaseGrandchild.await()
            }
        }
        val siblingScanJob = scope.launch {
            siblingStarted.complete(Unit)
            CompletableDeferred<Unit>().await()
        }

        val grandchild = grandchildCaptured.await()
        siblingStarted.await()

        assertTrue("Job contains itself", fullSweepJob.isOrContainsJob(fullSweepJob))
        assertTrue("Parent job contains nested withContext grandchild", fullSweepJob.isOrContainsJob(grandchild))
        assertTrue("Supervisor root contains nested grandchild", root.isOrContainsJob(grandchild))
        assertFalse("Sibling scan job does NOT contain grandchild", siblingScanJob.isOrContainsJob(grandchild))
        assertFalse("Null job never contains target", (null as Job?).isOrContainsJob(grandchild))
        assertFalse("Job never contains null target", fullSweepJob.isOrContainsJob(null))

        // 2. cancelOrCompleteJobTree cancels unrelated sibling, preserves ancestor of grandchild, AND completes oldJob
        MainViewModel.cancelOrCompleteJobTree(oldJob = root, excludeJob = grandchild)
        siblingScanJob.join()
        assertTrue("Unrelated sibling MUST be cancelled", siblingScanJob.isCancelled)
        assertFalse("Ancestor fullSweepJob MUST NOT be self-cancelled", fullSweepJob.isCancelled)
        assertFalse("Grandchild caller MUST NOT be self-cancelled", grandchild.isCancelled)

        releaseGrandchild.complete(Unit)
        fullSweepJob.join()
        root.join()
        assertTrue(
            "oldJob MUST complete once excluded branch finishes (oldJob.complete() called when containsExcluded=true)",
            root.isCompleted && !root.isCancelled
        )

        // 3. When excludeJob is NOT inside oldJob, oldJob and all its children are cancelled immediately
        val oldJob2 = SupervisorJob()
        val outsideJob = Job()
        val child2 = CoroutineScope(coroutineContext + oldJob2).launch { CompletableDeferred<Unit>().await() }
        MainViewModel.cancelOrCompleteJobTree(oldJob = oldJob2, excludeJob = outsideJob)
        child2.join()
        assertTrue("oldJob2 must be cancelled when excludeJob is outside", oldJob2.isCancelled)
        assertTrue("child2 must be cancelled", child2.isCancelled)
        assertFalse("outsideJob must remain untouched", outsideJob.isCancelled)
        outsideJob.cancel()

        // 4. ProfileTransitionGuard prevents init-collector race during local IO profile mutation
        val guard = MainViewModel.ProfileTransitionGuard(initialEpoch = 1L)
        var deferredRan = false
        var externalClaimedMidMutation = true
        guard.withLocalMutation(
            currentEpochProvider = { 2L },
            onDeferredExternalTransition = { deferredRan = true }
        ) {
            // Simulate repo.switchToProfile bumping epoch 1 -> 2 and waking init collector on Main
            externalClaimedMidMutation = guard.tryClaimExternalTransition(2L)
            // Local transition then marks epoch 2 handled
            guard.markEpochHandled(2L)
        }
        assertFalse("External init collector MUST NOT fire mid-local-mutation", externalClaimedMidMutation)
        assertFalse("No deferred transition when local mutation already handled epoch 2", deferredRan)
        assertFalse("Duplicate external event for already-handled epoch 2 is ignored", guard.tryClaimExternalTransition(2L))

        // Genuine external switch (e.g. BackgroundWatchdogService) when idle MUST be claimed
        assertTrue("Genuine external switch to epoch 3 MUST be claimed", guard.tryClaimExternalTransition(3L))
        assertFalse("Same epoch 3 is not claimed twice", guard.tryClaimExternalTransition(3L))

        // Genuine external switch arriving mid-local-mutation that did NOT handle epoch 4 triggers deferred handler
        var deferredForEpoch4 = false
        guard.withLocalMutation(
            currentEpochProvider = { 4L },
            onDeferredExternalTransition = { deferredForEpoch4 = true }
        ) {
            assertFalse(guard.tryClaimExternalTransition(4L))
            // Local mutation aborts/fails without handling epoch 4
        }
        assertTrue("Deferred external transition MUST fire if epoch 4 was left unhandled", deferredForEpoch4)
    }

    // ==================== 13. REVIEW FIX #3: CONFIRMED SECURITY-DEGRADING COMMANDS EXECUTE ====================

    @Test
    fun test_13_confirmed_security_degrading_commands_execute_without_reenqueue_loop() {
        val securityDegradingCases = listOf(
            Triple(AiAppCommandTarget.APP_VPN_CONTROL, "STOP", "STOP"),
            Triple(AiAppCommandTarget.APP_WATCHDOG_CONTROL, "SET", "OFF"),
            Triple(AiAppCommandTarget.APP_AI_OBSERVER_CONTROL, "SET", "OFF"),
            Triple(AiAppCommandTarget.APP_DLP_THRESHOLD, "SET", "1024"),
            Triple(AiAppCommandTarget.APP_FIREWALL_RULE, "DISABLE", "1.2.3.4"),
            Triple(AiAppCommandTarget.AI_MODEL_CONFIGURE, "CONFIGURE", "baseUrl=https://openrouter.ai/api/v1")
        )

        for ((target, action, payload) in securityDegradingCases) {
            val cls = AiCommandOsEngine.classifyAppCommand(target, action, payload)
            assertTrue("$target($action,$payload) must classify as requiresExplicitConfirm=true", cls.requiresExplicitConfirm)
            assertTrue(
                "Unconfirmed $target($action,$payload) MUST be gated & queued",
                MainViewModel.shouldRequireConfirmationGate(
                    cmdRequiresConfirm = false,
                    classification = cls,
                    confirmedByUser = false
                )
            )
            assertFalse(
                "User-confirmed $target($action,$payload) MUST NOT loop back into confirmation queue",
                MainViewModel.shouldRequireConfirmationGate(
                    cmdRequiresConfirm = true,
                    classification = cls,
                    confirmedByUser = true
                )
            )
        }

        // COLLECTOR OFF queued via live tool with cmdRequiresConfirm=true also obeys confirmedByUser
        val collectorCls = AiCommandOsEngine.classifyAppCommand(AiAppCommandTarget.APP_COLLECTOR_CONTROL, "SET", "OFF")
        assertTrue(
            "Unconfirmed COLLECTOR OFF with cmdRequiresConfirm=true MUST be gated",
            MainViewModel.shouldRequireConfirmationGate(
                cmdRequiresConfirm = true,
                classification = collectorCls,
                confirmedByUser = false
            )
        )
        assertFalse(
            "Confirmed COLLECTOR OFF MUST proceed to execution",
            MainViewModel.shouldRequireConfirmationGate(
                cmdRequiresConfirm = true,
                classification = collectorCls,
                confirmedByUser = true
            )
        )
    }

    // ==================== 14. REVIEW FIX #4: COLLECTOR ALLOWLIST BLOCKS "LIGHT" & UNKNOWN TOKENS ====================

    @Test
    fun test_14_collector_authority_gate_uses_enable_allowlist_blocking_LIGHT_and_unknown_tokens() {
        for (tier in listOf(AiAuthorityLevel.SAFE_AUTO, AiAuthorityLevel.FULL_AUTOPILOT)) {
            for (nonEnableToken in listOf("LIGHT", "light", "OFF", "STOP", "FALSE", "0", "DISABLE", "MAYBE", "PAUSE", "")) {
                val res = MainViewModel.evaluateLiveToolAuthority(
                    toolName = "APP_CONTROL_SERVICE",
                    arg1 = "COLLECTOR",
                    arg2 = nonEnableToken,
                    arg3 = "",
                    authority = tier,
                    autoFixEnabled = true
                )
                assertEquals(
                    "COLLECTOR with '$nonEnableToken' under $tier MUST require explicit confirmation (never bypass via denylist)",
                    MainViewModel.LiveToolAuthorityDecision.REQUIRE_EXPLICIT_CONFIRM,
                    res.decision
                )
            }
            for (enableToken in listOf("ON", "START", "TRUE", "1", "ENABLE", "on")) {
                val res = MainViewModel.evaluateLiveToolAuthority(
                    toolName = "APP_CONTROL_SERVICE",
                    arg1 = "COLLECTOR",
                    arg2 = enableToken,
                    arg3 = "",
                    authority = tier,
                    autoFixEnabled = true
                )
                assertEquals(
                    "COLLECTOR with explicit enable token '$enableToken' under $tier should be allowed",
                    MainViewModel.LiveToolAuthorityDecision.ALLOW,
                    res.decision
                )
            }
            // DARK_THEME with LIGHT remains allowed
            val themeRes = MainViewModel.evaluateLiveToolAuthority(
                toolName = "APP_CONTROL_SERVICE",
                arg1 = "DARK_THEME",
                arg2 = "LIGHT",
                arg3 = "",
                authority = tier,
                autoFixEnabled = true
            )
            assertEquals(MainViewModel.LiveToolAuthorityDecision.ALLOW, themeRes.decision)
        }
    }

    // ==================== 15. REVIEW FIX #5: APP COMMAND JOB & AI BUSY RESET GUARD ====================

    @Test
    fun test_15_app_command_ai_busy_reset_guard_never_clobbers_active_ai_jobs() {
        val currentCmdJob = Job()
        val otherCmdJob = Job()
        val activeAiJob = Job()
        val activeSweepJob = Job()
        val completedJob = Job().apply { complete() }

        // Orphaned job after handleProfileTransition nulled appCommandJob -> MUST NOT clear _aiBusy
        assertFalse(
            "Orphaned appCommandJob (after nulling on profile switch) MUST NOT clear _aiBusy",
            MainViewModel.shouldClearAiBusyOnAppCommandFinally(
                me = currentCmdJob,
                currentAppCommandJob = null,
                currentAiAnalysisJob = null,
                currentFullSweepJob = null
            )
        )
        // Replaced appCommandJob -> MUST NOT clear _aiBusy
        assertFalse(
            MainViewModel.shouldClearAiBusyOnAppCommandFinally(
                me = currentCmdJob,
                currentAppCommandJob = otherCmdJob,
                currentAiAnalysisJob = null,
                currentFullSweepJob = null
            )
        )
        // Active aiAnalysisJob or fullSweepJob -> MUST NOT clear _aiBusy
        assertFalse(
            "Active aiAnalysisJob MUST NOT have _aiBusy cleared by appCommandJob finally",
            MainViewModel.shouldClearAiBusyOnAppCommandFinally(
                me = currentCmdJob,
                currentAppCommandJob = currentCmdJob,
                currentAiAnalysisJob = activeAiJob,
                currentFullSweepJob = null
            )
        )
        assertFalse(
            "Active fullSweepJob MUST NOT have _aiBusy cleared by appCommandJob finally",
            MainViewModel.shouldClearAiBusyOnAppCommandFinally(
                me = currentCmdJob,
                currentAppCommandJob = currentCmdJob,
                currentAiAnalysisJob = null,
                currentFullSweepJob = activeSweepJob
            )
        )
        // Matching appCommandJob with no other active AI job -> safe to clear _aiBusy
        assertTrue(
            MainViewModel.shouldClearAiBusyOnAppCommandFinally(
                me = currentCmdJob,
                currentAppCommandJob = currentCmdJob,
                currentAiAnalysisJob = completedJob,
                currentFullSweepJob = null
            )
        )

        currentCmdJob.cancel()
        otherCmdJob.cancel()
        activeAiJob.cancel()
        activeSweepJob.cancel()
    }

    // ==================== 16. REVIEW FIX #6: STAGE 3 FIREWALL ROLLBACK AUDIT LOOKUP ====================

    @Test
    fun test_16_stage3_firewall_rollback_audit_lookup_matches_double_colon_targetLabel() {
        assertEquals("1.2.3.4", MainViewModel.extractFirewallAuditTargetValue("BLOCK_IP::1.2.3.4"))
        assertEquals("evil.example.com", MainViewModel.extractFirewallAuditTargetValue("BLOCK_DOMAIN::evil.example.com"))
        assertEquals("10.0.0.5", MainViewModel.extractFirewallAuditTargetValue("BLOCK_IP:10.0.0.5"))
        assertEquals("23", MainViewModel.extractFirewallAuditTargetValue("BLOCK_PORT:: 23 "))
        assertEquals("192.168.1.99", MainViewModel.extractFirewallAuditTargetValue("192.168.1.99"))

        val now = 1_000_000L
        val oldEntry = AiCommandAuditEntry(
            id = "aud-old",
            timestampMs = now - 5_000L,
            commandName = "APP_FIREWALL_RULE",
            targetLabel = "BLOCK_IP::1.2.3.4",
            summary = "Blocked 1.2.3.4",
            success = true,
            undoToken = "APP_FIREWALL_RULE_ID:rule-old",
            undone = false
        )
        val undoneEntry = AiCommandAuditEntry(
            id = "aud-undone",
            timestampMs = now + 50L,
            commandName = "APP_FIREWALL_RULE",
            targetLabel = "BLOCK_IP::1.2.3.4",
            summary = "Blocked 1.2.3.4",
            success = true,
            undoToken = "APP_FIREWALL_RULE_ID:rule-undone",
            undone = true
        )
        val matchingDoubleColon = AiCommandAuditEntry(
            id = "aud-match",
            timestampMs = now + 100L,
            commandName = "APP_FIREWALL_RULE",
            targetLabel = "BLOCK_IP::1.2.3.4",
            summary = "Blocked 1.2.3.4",
            success = true,
            undoToken = "APP_FIREWALL_RULE_ID:rule-42",
            undone = false
        )
        val legacySingleColon = AiCommandAuditEntry(
            id = "aud-legacy",
            timestampMs = now + 120L,
            commandName = "APP_FIREWALL_RULE",
            targetLabel = "BLOCK_DOMAIN:bad.example",
            summary = "Blocked bad.example",
            success = true,
            undoToken = "APP_FIREWALL_RULE:bad.example",
            undone = false
        )

        val logs = listOf(oldEntry, undoneEntry, matchingDoubleColon, legacySingleColon)
        val foundIp = MainViewModel.findFirewallRuleAuditForRollback(logs, "1.2.3.4", sinceMs = now)
        assertEquals("aud-match", foundIp?.id)
        assertEquals("APP_FIREWALL_RULE_ID:rule-42", foundIp?.undoToken)

        val foundDomain = MainViewModel.findFirewallRuleAuditForRollback(logs, "BAD.EXAMPLE", sinceMs = now)
        assertEquals("aud-legacy", foundDomain?.id)

        assertNull(MainViewModel.findFirewallRuleAuditForRollback(logs, "8.8.8.8", sinceMs = now))
    }

    // ==================== 17. REVIEW FIX #7: NO MAIN-THREAD recomputeCorrelation CALLS ====================

    @Test
    fun test_17_main_view_model_recomputeCorrelation_always_uses_Default_and_expectedEpoch() {
        val vmFile = resolveProjectFile("app/src/main/java/com/lanwan/sentinel/ui/MainViewModel.kt")
        assertTrue("MainViewModel.kt must exist", vmFile.exists())
        val lines = vmFile.readLines()
        val callIndices = lines.indices.filter { lines[it].contains("repo.recomputeCorrelation(") }
        assertTrue("MainViewModel.kt should have recomputeCorrelation calls", callIndices.isNotEmpty())

        for (idx in callIndices) {
            val line = lines[idx]
            assertTrue(
                "Line ${idx + 1} must pass expectedEpoch to repo.recomputeCorrelation: $line",
                line.contains("expectedEpoch =")
            )
            val contextWindow = lines.subList((idx - 8).coerceAtLeast(0), idx + 1).joinToString("\n")
            assertTrue(
                "Line ${idx + 1} must run repo.recomputeCorrelation inside Dispatchers.Default: $line",
                contextWindow.contains("Dispatchers.Default")
            )
        }
    }
}
