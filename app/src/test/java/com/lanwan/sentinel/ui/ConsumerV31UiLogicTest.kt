package com.lanwan.sentinel.ui

import androidx.compose.ui.graphics.Color
import com.lanwan.sentinel.engine.soc.AutonomyExecutionSupport
import com.lanwan.sentinel.model.AiAutoActionRecord
import com.lanwan.sentinel.model.AiFinalUserReport
import com.lanwan.sentinel.model.BottleneckOrigin
import com.lanwan.sentinel.model.ConsumerNavTab
import com.lanwan.sentinel.model.DeepForensicsReport
import com.lanwan.sentinel.model.LocalNetworkSnapshot
import com.lanwan.sentinel.model.MeshTopologyReport
import com.lanwan.sentinel.model.SimpleHealthStatus
import com.lanwan.sentinel.model.WanTelemetry
import com.lanwan.sentinel.ui.coordinators.AiCommandOsDispatcher
import com.lanwan.sentinel.ui.screens.ConsumerDeepLinkRouter
import com.lanwan.sentinel.ui.screens.ConsumerDeepLinkSignalGate
import com.lanwan.sentinel.ui.screens.ConsumerHeroPalette
import com.lanwan.sentinel.ui.screens.ConsumerHomeQaState
import com.lanwan.sentinel.ui.screens.ConsumerUiCompactLabels
import com.lanwan.sentinel.ui.screens.ItProAutonomyStatusFormatter
import com.lanwan.sentinel.ui.theme.WcagContrast
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class ConsumerV31UiLogicTest {

    private fun resolveAppMainSourceDir(): File {
        val direct = File("app/src/main/java")
        if (direct.isDirectory) return direct
        val inAppModule = File("src/main/java")
        if (inAppModule.isDirectory) return inAppModule
        error("Cannot locate app/src/main/java from cwd=${File(".").absolutePath}")
    }

    @Test
    fun deepLinksAndShortLabelsSupport3TabUnblockAndZeroClipping() {
        // 1. Exact 3-tab deep link targets & sheet/focus triggers
        val firewall = ConsumerDeepLinkRouter.resolve("FIREWALL")
        assertEquals(ConsumerNavTab.SETTINGS, firewall.tab)
        assertTrue(firewall.openBlockedRulesSheet)
        assertTrue(firewall.focusShield)
        assertFalse(firewall.openAlertsSheet)

        val packets = ConsumerDeepLinkRouter.resolve("PACKETS")
        assertEquals(ConsumerNavTab.SETTINGS, packets.tab)
        assertTrue(packets.openBlockedRulesSheet)
        assertTrue(packets.focusShield)

        val alerts = ConsumerDeepLinkRouter.resolve("ALERTS")
        assertEquals(ConsumerNavTab.HOME, alerts.tab)
        assertTrue(alerts.openAlertsSheet)
        assertFalse(alerts.openBlockedRulesSheet)

        val ids = ConsumerDeepLinkRouter.resolve("IDS")
        assertEquals(ConsumerNavTab.HOME, ids.tab)
        assertTrue(ids.openAlertsSheet)

        listOf("PROTECTION", "SHIELD", "PLAYBOOKS", "DPI").forEach { t ->
            val r = ConsumerDeepLinkRouter.resolve(t)
            assertEquals(ConsumerNavTab.SETTINGS, r.tab)
            assertTrue("$t must set focusShield", r.focusShield)
            assertFalse("$t must not force openBlockedRulesSheet", r.openBlockedRulesSheet)
        }

        listOf("AI_HUB", "AI_SETTINGS").forEach { t ->
            val r = ConsumerDeepLinkRouter.resolve(t)
            assertEquals(ConsumerNavTab.SETTINGS, r.tab)
            assertTrue("$t must openAiKeySheet", r.openAiKeySheet)
        }

        listOf("HOME", "DASHBOARD", "NOC", "AUTOPILOT", "PROPOSALS").forEach { t ->
            assertEquals(ConsumerNavTab.HOME, ConsumerDeepLinkRouter.resolve(t).tab)
        }
        listOf("AI_SOC", "AI_SIMPLE", "AI_ASK").forEach { t ->
            val r = ConsumerDeepLinkRouter.resolve(t)
            assertEquals(ConsumerNavTab.HOME, r.tab)
            assertTrue("$t must openAiAssistant", r.openAiAssistant)
        }
        listOf("DEVICES", "LAN", "WIFI", "MESH").forEach { t ->
            assertEquals(ConsumerNavTab.DEVICES, ConsumerDeepLinkRouter.resolve(t).tab)
        }
        listOf("SETTINGS", "WAN_TOOLS", "WAN", "SPEED", "TOOLBOX", "TOOLS", "OTA").forEach { t ->
            assertEquals(ConsumerNavTab.SETTINGS, ConsumerDeepLinkRouter.resolve(t).tab)
        }
        listOf("MODEM_BROWSER", "BROWSER").forEach { t ->
            val r = ConsumerDeepLinkRouter.resolve(t)
            assertEquals(ConsumerNavTab.HOME, r.tab)
            assertTrue("$t must openModemBrowser", r.openModemBrowser)
        }

        // 2. Ruling 5: AiCommandOsDispatcher SIMPLE navigation target alignment
        val expectedAlignedSet = setOf(
            "ALERTS", "FIREWALL", "PROTECTION", "AI_HUB",
            "DEVICES", "SETTINGS", "HOME", "MODEM_BROWSER", "AI_SOC"
        )
        assertEquals("ALERTS", AiCommandOsDispatcher.resolveSimpleAiNavTarget("IDS"))
        assertEquals("FIREWALL", AiCommandOsDispatcher.resolveSimpleAiNavTarget("PACKETS"))
        assertEquals("PROTECTION", AiCommandOsDispatcher.resolveSimpleAiNavTarget("PLAYBOOKS"))
        assertEquals("AI_HUB", AiCommandOsDispatcher.resolveSimpleAiNavTarget("AI_SETTINGS"))
        assertEquals("DEVICES", AiCommandOsDispatcher.resolveSimpleAiNavTarget("MESH"))
        assertEquals("SETTINGS", AiCommandOsDispatcher.resolveSimpleAiNavTarget("OTA"))
        assertEquals("HOME", AiCommandOsDispatcher.resolveSimpleAiNavTarget("PROPOSALS"))
        assertEquals("MODEM_BROWSER", AiCommandOsDispatcher.resolveSimpleAiNavTarget("BROWSER"))
        assertEquals("AI_SOC", AiCommandOsDispatcher.resolveSimpleAiNavTarget("AI_ASK"))
        expectedAlignedSet.forEach { canonical ->
            assertEquals(canonical, AiCommandOsDispatcher.resolveSimpleAiNavTarget(canonical))
        }

        // 3. Compact labels hard character budgets (zero clipping)
        val connectedWifi = LocalNetworkSnapshot(isConnected = true, transportType = "WI-FI", rssiDbm = -54)
        val disconnected = LocalNetworkSnapshot(isConnected = false)
        val cellular = LocalNetworkSnapshot(isConnected = true, transportType = "CELLULAR")
        val weakWifi = LocalNetworkSnapshot(isConnected = true, transportType = "WI-FI", rssiDbm = -84)

        val wifiLabels = listOf(
            ConsumerUiCompactLabels.wifiBadge(connectedWifi, null, null, busy = true),
            ConsumerUiCompactLabels.wifiBadge(disconnected, null, null, busy = false),
            ConsumerUiCompactLabels.wifiBadge(cellular, null, null, busy = false),
            ConsumerUiCompactLabels.wifiBadge(
                connectedWifi,
                MeshTopologyReport(isMeshDetected = true, nodeCount = 3),
                null,
                busy = false
            ),
            ConsumerUiCompactLabels.wifiBadge(
                connectedWifi,
                null,
                DeepForensicsReport(wifiCongestionScore = 75),
                busy = false
            ),
            ConsumerUiCompactLabels.wifiBadge(weakWifi, null, null, busy = false),
            ConsumerUiCompactLabels.wifiBadge(connectedWifi, null, null, busy = false)
        )
        assertEquals(
            listOf("Đang đo...", "Chưa bật", "4G / 5G", "Mesh 3 cục", "Hơi nhiễu", "Sóng yếu", "Khỏe"),
            wifiLabels
        )
        wifiLabels.forEach { label ->
            assertTrue("wifiBadge '$label' exceeds 12 chars", label.length <= 12)
        }

        val devLabels = listOf(
            ConsumerUiCompactLabels.devicesBadge(onlineCount = 8, strangerCount = 0),
            ConsumerUiCompactLabels.devicesBadge(onlineCount = 8, strangerCount = 2),
            ConsumerUiCompactLabels.devicesBadge(onlineCount = 1234, strangerCount = 0)
        )
        assertEquals("8 máy", devLabels[0])
        assertEquals("2 máy lạ!", devLabels[1])
        devLabels.forEach { label ->
            assertTrue("devicesBadge '$label' exceeds 12 chars", label.length <= 12)
        }

        val speedLabels = listOf(
            ConsumerUiCompactLabels.speedBadge(WanTelemetry(), connectedWifi, null, busy = true),
            ConsumerUiCompactLabels.speedBadge(WanTelemetry(downloadMbps = 250.0), connectedWifi, null, busy = false),
            ConsumerUiCompactLabels.speedBadge(WanTelemetry(downloadMbps = 1250.0), connectedWifi, null, busy = false),
            ConsumerUiCompactLabels.speedBadge(WanTelemetry(), disconnected, null, busy = false),
            ConsumerUiCompactLabels.speedBadge(
                WanTelemetry(),
                connectedWifi,
                DeepForensicsReport(bottleneckOrigin = BottleneckOrigin.WAN_OFFLINE),
                busy = false
            ),
            ConsumerUiCompactLabels.speedBadge(
                WanTelemetry(),
                connectedWifi,
                DeepForensicsReport(bottleneckOrigin = BottleneckOrigin.HEALTHY),
                busy = false
            ),
            ConsumerUiCompactLabels.speedBadge(WanTelemetry(), connectedWifi, null, busy = false)
        )
        assertEquals(
            listOf("Đang đo...", "250 Mbps", "1250M", "Chưa nối", "Mất mạng", "Ổn định", "Đo tốc độ"),
            speedLabels
        )
        speedLabels.forEach { label ->
            assertTrue("speedBadge '$label' exceeds 12 chars", label.length <= 12)
        }

        // 4. Device card 2-button budget (<= 14 chars each)
        val untrustedBtns = ConsumerUiCompactLabels.devicePrimaryButtons(isTrusted = false)
        val trustedBtns = ConsumerUiCompactLabels.devicePrimaryButtons(isTrusted = true)
        assertEquals("Tin cậy" to "AI kiểm tra", untrustedBtns)
        assertEquals("Đổi tên" to "AI kiểm tra", trustedBtns)
        listOf(untrustedBtns.first, untrustedBtns.second, trustedBtns.first, trustedBtns.second).forEach { btn ->
            assertTrue("Device button '$btn' exceeds 14 chars", btn.length <= 14)
        }

        // 5. Jargon sanitizer strips technical acronyms cleanly
        val rawJargon = "Đã chạy Playbooks với Full DPI, kiểm tra DPI trên VPS qua Model AI và SNMP/CIDR."
        val cleanCopy = ConsumerUiCompactLabels.sanitizeConsumerCopy(rawJargon)
        assertFalse(cleanCopy.contains("Playbook", ignoreCase = true))
        assertFalse(cleanCopy.contains("DPI", ignoreCase = true))
        assertFalse(cleanCopy.contains("VPS", ignoreCase = true))
        assertFalse(cleanCopy.contains("Model AI", ignoreCase = true))
        assertFalse(cleanCopy.contains("SNMP", ignoreCase = true))
        assertFalse(cleanCopy.contains("CIDR", ignoreCase = true))
        assertTrue(cleanCopy.contains("Tự động bảo vệ"))
        assertTrue(cleanCopy.contains("Bảo vệ toàn diện"))
        assertTrue(cleanCopy.contains("Lá chắn"))
        assertTrue(cleanCopy.contains("Máy chủ"))
        assertTrue(cleanCopy.contains("Trí tuệ AI"))
    }

    @Test
    fun interactiveQaCardDismissalAndReappearanceOnNewUserQuestion() {
        assertFalse(ConsumerHomeQaState.shouldShowInteractiveQaCard(null, 0L))
        assertFalse(
            ConsumerHomeQaState.shouldShowInteractiveQaCard(
                AiFinalUserReport(generatedAtMs = 1000L, headline = "", plainSummary = ""),
                0L
            )
        )

        val firstAnswer = AiFinalUserReport(
            generatedAtMs = 1_700_000_001_000L,
            status = SimpleHealthStatus.AN_TOAN,
            headline = "Mạng nhà ổn định",
            plainSummary = "Không có thiết bị lạ."
        )
        assertTrue(ConsumerHomeQaState.shouldShowInteractiveQaCard(firstAnswer, 0L))

        // User taps "Đóng" -> dismissedTimestampMs recorded as firstAnswer.generatedAtMs
        val dismissedAt = firstAnswer.generatedAtMs
        assertFalse(ConsumerHomeQaState.shouldShowInteractiveQaCard(firstAnswer, dismissedAt))

        // User asks a new question -> newer generatedAtMs reappears cleanly
        val secondAnswer = firstAnswer.copy(
            generatedAtMs = dismissedAt + 5_000L,
            headline = "Đã kiểm tra TV phòng khách"
        )
        assertTrue(ConsumerHomeQaState.shouldShowInteractiveQaCard(secondAnswer, dismissedAt))
    }

    @Test
    fun allMainSourcesHaveZeroRawCollectAsStateAndFocusedFileLineBudgets() {
        val mainJavaDir = resolveAppMainSourceDir()
        val ktFiles = mainJavaDir.walkTopDown().filter { it.isFile && it.extension == "kt" }.toList()
        assertTrue("Expected Kotlin source files under $mainJavaDir", ktFiles.isNotEmpty())

        val rawCollectRegex = Regex("""\.collectAsState\(""")
        val violations = mutableListOf<String>()
        ktFiles.forEach { file ->
            file.readLines().forEachIndexed { idx, line ->
                if (rawCollectRegex.containsMatchIn(line)) {
                    violations += "${file.name}:${idx + 1}"
                }
            }
        }
        assertTrue("Found raw .collectAsState( usages: $violations", violations.isEmpty())

        val screensDir = File(mainJavaDir, "com/lanwan/sentinel/ui/screens")
        val budgets = mapOf(
            File(screensDir, "ConsumerSimpleScreens.kt") to 650,
            File(screensDir, "ConsumerHomeScreen.kt") to 700,
            File(screensDir, "ConsumerDevicesAndSettingsScreens.kt") to 700,
            File(screensDir, "ConsumerSheets.kt") to 650,
            File(mainJavaDir, "com/lanwan/sentinel/ui/MainViewModel.kt") to 950
        )
        budgets.forEach { (file, maxLines) ->
            assertTrue("Required file missing: ${file.absolutePath}", file.isFile)
            val count = file.readLines().size
            assertTrue(
                "${file.name} has $count lines, must be strictly < $maxLines",
                count < maxLines
            )
        }

        // Verify no legacy 4th tab ConsumerProtectionScreen remains
        val simpleSrc = File(screensDir, "ConsumerSimpleScreens.kt").readText()
        assertFalse(
            "Obsolete ConsumerProtectionScreen must be removed",
            simpleSrc.contains("fun ConsumerProtectionScreen")
        )
    }

    @Test
    fun oneShotDeepLinkSignalsFireOnceAndStayConsumedAcrossRemounts() {
        var aiQaSignal = 1
        var alertsSignal = 1
        var blockedRulesSignal = 1
        var aiKeySignal = 1
        var focusShieldSignal = 1

        // 1. Initial mount consumes each pending signal once and resets it to 0
        var aiQaOpens = 0
        var alertsOpens = 0
        var blockedOpens = 0
        var aiKeyOpens = 0
        var focusShieldRuns = 0

        if (ConsumerDeepLinkSignalGate.consumeIfPending(aiQaSignal) { aiQaSignal = 0 }) aiQaOpens++
        if (ConsumerDeepLinkSignalGate.consumeIfPending(alertsSignal) { alertsSignal = 0 }) alertsOpens++
        if (ConsumerDeepLinkSignalGate.consumeIfPending(blockedRulesSignal) { blockedRulesSignal = 0 }) blockedOpens++
        if (ConsumerDeepLinkSignalGate.consumeIfPending(aiKeySignal) { aiKeySignal = 0 }) aiKeyOpens++
        if (ConsumerDeepLinkSignalGate.consumeIfPending(focusShieldSignal) { focusShieldSignal = 0 }) focusShieldRuns++

        assertEquals(1, aiQaOpens)
        assertEquals(1, alertsOpens)
        assertEquals(1, blockedOpens)
        assertEquals(1, aiKeyOpens)
        assertEquals(1, focusShieldRuns)
        assertEquals(0, aiQaSignal)
        assertEquals(0, alertsSignal)
        assertEquals(0, blockedRulesSignal)
        assertEquals(0, aiKeySignal)
        assertEquals(0, focusShieldSignal)

        // 2. Simulated tab switch / screen rotation remount MUST NOT re-trigger any action
        if (ConsumerDeepLinkSignalGate.consumeIfPending(aiQaSignal) { aiQaSignal = 0 }) aiQaOpens++
        if (ConsumerDeepLinkSignalGate.consumeIfPending(alertsSignal) { alertsSignal = 0 }) alertsOpens++
        if (ConsumerDeepLinkSignalGate.consumeIfPending(blockedRulesSignal) { blockedRulesSignal = 0 }) blockedOpens++
        if (ConsumerDeepLinkSignalGate.consumeIfPending(aiKeySignal) { aiKeySignal = 0 }) aiKeyOpens++
        if (ConsumerDeepLinkSignalGate.consumeIfPending(focusShieldSignal) { focusShieldSignal = 0 }) focusShieldRuns++

        assertEquals(1, aiQaOpens)
        assertEquals(1, alertsOpens)
        assertEquals(1, blockedOpens)
        assertEquals(1, aiKeyOpens)
        assertEquals(1, focusShieldRuns)

        // 3. New deep link increments signal again -> fires once more and resets to 0
        alertsSignal++
        if (ConsumerDeepLinkSignalGate.consumeIfPending(alertsSignal) { alertsSignal = 0 }) alertsOpens++
        assertEquals(2, alertsOpens)
        assertEquals(0, alertsSignal)
    }

    @Test
    fun finalFixWaveConsumerUiAndContrastRegressionsCoverC1I9I10I11() {
        val mainJavaDir = resolveAppMainSourceDir()
        val screensDir = File(mainJavaDir, "com/lanwan/sentinel/ui/screens")

        // C1: Unsupported tokens (APP_CMD:..., blank, missing arg) NEVER show Undo; all real tokens allowed
        listOf("", "   ", "APP_CMD:APP_DLP_THRESHOLD", "APP_FIREWALL_RULE_ID:", "UNKNOWN_TOKEN:123").forEach { badTok ->
            assertFalse("Token '$badTok' must not be undoable", AutonomyExecutionSupport.isUndoableToken(badTok))
            assertFalse(
                "IT Pro formatter must reject '$badTok'",
                ItProAutonomyStatusFormatter.isUndoableAction(AiAutoActionRecord(id = "a", profileId = "p1", titleVi = "Test", undoToken = badTok))
            )
        }
        listOf(
            "APP_FIREWALL_RULE_ID:rule-1",
            "APP_FIREWALL_RULE:evil.example",
            "PACK_ENABLE:MALWARE_C2",
            "PLAYBOOK_RUN:pbrun-1",
            "AI_MODEL_SELECT:gpt-4o-mini",
            "ROUTER_ROLLBACK:rtr-1",
            "DISABLE_SECURITY_SHIELD:ALL",
            "APP_DLP_THRESHOLD:100",
            "APP_AUTO_PROFILE_SWITCH:OFF",
            "APP_SLA_TARGET:REMOVE:1.1.1.1",
            "PLAYBOOK_MANAGE:DISABLE:pb-1"
        ).forEach { goodTok ->
            assertTrue("Token '$goodTok' must be undoable", AutonomyExecutionSupport.isUndoableToken(goodTok))
            assertTrue(
                "IT Pro formatter must allow '$goodTok'",
                ItProAutonomyStatusFormatter.isUndoableAction(AiAutoActionRecord(id = "a", profileId = "p1", titleVi = "Test", undoToken = goodTok))
            )
        }
        val sheetsSrc = File(screensDir, "ConsumerSheets.kt").readText()
        assertTrue(
            "ConsumerSheets must gate Hoàn tác using AutonomyExecutionSupport.isUndoableToken",
            sheetsSrc.contains("AutonomyExecutionSupport.isUndoableToken(action.undoToken)")
        )

        // I9: Stale Q&A session action buttons show explicit stale copy and disable in ConsumerHomeScreen
        assertEquals("Chạy lệnh", ConsumerHomeQaState.actionButtonLabel("Chạy lệnh", identityValid = true))
        assertEquals("Phiên cũ — quét lại để chạy", ConsumerHomeQaState.actionButtonLabel("Chạy lệnh", identityValid = false))
        val homeSrc = File(screensDir, "ConsumerHomeScreen.kt").readText()
        assertTrue(homeSrc.contains("isActionValid = { vm.isValidCurrentExecutionIdentity(it) }"))
        assertTrue(homeSrc.contains("isCommandValid = { vm.isValidCurrentExecutionIdentity(it) }"))

        // I10: Zero double dot in pillLabel AND WCAG 2.1 AA (>= 4.5:1) on CAUTION_AMBER & SAFE_EMERALD hero stops
        listOf(
            ConsumerHeroPalette.statusPillText(isChecking = true, autonomyEnabled = true),
            ConsumerHeroPalette.statusPillText(isChecking = false, autonomyEnabled = false),
            ConsumerHeroPalette.statusPillText(isChecking = false, autonomyEnabled = true)
        ).forEach { label ->
            assertFalse("Hero pill '$label' must not have leading bullet", label.startsWith("●") || label.startsWith("○"))
        }
        ConsumerHeroPalette.cautionStops.forEach { stop ->
            val ratio = WcagContrast.contrastRatio(Color.White, stop)
            assertTrue("CAUTION_AMBER stop $stop contrast $ratio < 4.5", ratio >= 4.5)
        }
        ConsumerHeroPalette.safeStops.forEach { stop ->
            val ratio = WcagContrast.contrastRatio(Color.White, stop)
            assertTrue("SAFE_EMERALD stop $stop contrast $ratio < 4.5", ratio >= 4.5)
        }

        // I11: Multi-slot clearConsumerAiKeys, 48dp Model Picker touch target, and fullSweepBusy guard in Detail Sheet
        assertTrue(sheetsSrc.contains("vm.clearConsumerAiKeys("))
        assertTrue(sheetsSrc.contains("defaultMinSize(minHeight = 48.dp)"))
        assertTrue(sheetsSrc.contains("enabled = !fullSweepBusy"))
        val devSettingsSrc = File(screensDir, "ConsumerDevicesAndSettingsScreens.kt").readText()
        assertTrue(devSettingsSrc.contains("fullSweepBusy = fullSweepBusy"))
    }
}
