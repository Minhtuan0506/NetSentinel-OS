package com.lanwan.sentinel.data

import com.lanwan.sentinel.model.*
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.junit.Assert.*
import org.junit.Test
import java.nio.file.Files
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec

class AutonomyV31ModelsAndStorageTest {

    private class FakeVaultKeyProvider : VaultKeyProvider {
        val keys = ConcurrentHashMap<String, SecretKey>()

        private fun genAes256(): SecretKey {
            val raw = ByteArray(32).also { SecureRandom().nextBytes(it) }
            return SecretKeySpec(raw, "AES")
        }

        override fun getKey(alias: String): SecretKey? = keys[alias]

        override fun getOrCreateKey(alias: String, forceRecreate: Boolean): SecretKey {
            if (forceRecreate) {
                val fresh = genAes256()
                keys[alias] = fresh
                return fresh
            }
            return keys.computeIfAbsent(alias) { genAes256() }
        }

        override fun deleteKey(alias: String) {
            keys.remove(alias)
        }
    }

    private class InMemoryFastPrefs(
        private var current: FastPrefsSnapshot = FastPrefsSnapshot(),
        private var hasSaved: Boolean = false
    ) : SentinelFastPrefs {
        @Synchronized
        override fun hasSavedValues(): Boolean = hasSaved

        @Synchronized
        override fun read(): FastPrefsSnapshot = current

        @Synchronized
        override fun write(snapshot: FastPrefsSnapshot) {
            current = snapshot
            hasSaved = true
        }
    }

    private val testJson = Json {
        prettyPrint = false
        ignoreUnknownKeys = true
        encodeDefaults = true
        coerceInputValues = true
    }

    private fun newRepo(
        stateDir: java.io.File,
        vaultDir: java.io.File,
        store: SentinelStateStore,
        kp: FakeVaultKeyProvider = FakeVaultKeyProvider()
    ): SentinelRepository = SentinelRepository(
        stateDir = stateDir,
        vault = CredentialVault(vaultDirProvider = { vaultDir }, keyProvider = kp),
        stateStore = store,
        fastPrefs = InMemoryFastPrefs()
    ).also { it.awaitHydratedSync() }

    @Test
    fun consumerNavTabHasExactlyThreeMinimalTabs() {
        assertEquals(3, ConsumerNavTab.entries.size)
        assertEquals(
            listOf(ConsumerNavTab.HOME, ConsumerNavTab.DEVICES, ConsumerNavTab.SETTINGS),
            ConsumerNavTab.entries
        )
        assertEquals("Trang chủ", ConsumerNavTab.HOME.labelVi)
        assertEquals("Thiết bị", ConsumerNavTab.DEVICES.labelVi)
        assertEquals("Cài đặt", ConsumerNavTab.SETTINGS.labelVi)

        // Default AiAutoObserverConfig enables autonomous protection out of the box in v3.1
        val observerDefaults = AiAutoObserverConfig()
        assertTrue(observerDefaults.enabled)
        assertTrue(observerDefaults.aiAutoFixSafeEnabled)
        assertTrue(observerDefaults.autonomousStartupSweepEnabled)
        assertFalse(observerDefaults.userCustomizedAutonomy)
        assertEquals(10, observerDefaults.cooldownMinutes)
        assertTrue(observerDefaults.notifyOnHighRisk)

        // Interactive chat authority default remains SAFE_AUTO
        assertEquals(AiAuthorityLevel.SAFE_AUTO, AiAdvancedSettings().authorityLevel)
    }

    @Test
    fun bootstrapV31PreservesExplicitOptOutAndPromotesDefaultOnce() {
        // 1. Existing v3.0.0 store with enabled=false (not opted out: SAFE_AUTO + aiAutoFixSafeEnabled=true)
        //    -> promotes ONCE to enabled=true, watchdogDesiredEnabled=true, stamps autonomy_v31_bootstrapped="1"
        run {
            val stateDir = Files.createTempDirectory("ns_v31_boot_promote_").toFile()
            val vaultDir = Files.createTempDirectory("ns_v31_boot_promote_v_").toFile()
            try {
                val kp = FakeVaultKeyProvider()
                val store = InMemorySentinelStateStore()
                val legacyProfile = NetworkProfile(id = "prof-v30", name = "Home v3.0", networkKey = "wifi|home")
                store.saveSnapshot(
                    SentinelStateSnapshot(
                        globalPrefs = SentinelGlobalPrefsSnapshot(
                            aiAutoObserver = AiAutoObserverConfig(
                                enabled = false,
                                aiAutoFixSafeEnabled = true,
                                autonomousStartupSweepEnabled = false
                            ),
                            aiAdvancedSettings = AiAdvancedSettings(authorityLevel = AiAuthorityLevel.SAFE_AUTO),
                            activeProfileId = legacyProfile.id
                        ),
                        profiles = listOf(legacyProfile),
                        kvMeta = emptyMap()
                    )
                )

                val repo1 = newRepo(stateDir, vaultDir, store, kp)
                assertTrue("Untouched v3.0.0 user must be promoted to enabled=true once", repo1.aiAutoObserver.value.enabled)
                assertTrue(repo1.aiAutoObserver.value.aiAutoFixSafeEnabled)
                assertTrue(repo1.aiAutoObserver.value.autonomousStartupSweepEnabled)
                assertTrue(repo1.watchdogDesiredEnabled.value)
                assertEquals("1", store.getMeta(SentinelRepository.KEY_AUTONOMY_V31_BOOTSTRAPPED))

                // 2. Subsequent manual opt-out persists permanently across reloads (never re-promoted)
                repo1.updateAiAutoObserver(
                    repo1.aiAutoObserver.value.copy(enabled = false, userCustomizedAutonomy = true)
                )
                repo1.setWatchdogDesiredEnabled(false)
                repo1.flushPersistenceSync()

                val repo2 = newRepo(stateDir, vaultDir, store, kp)
                assertFalse("Manual opt-out after v3.1 bootstrap must persist across reload", repo2.aiAutoObserver.value.enabled)
                assertTrue(repo2.aiAutoObserver.value.userCustomizedAutonomy)
                assertFalse(repo2.watchdogDesiredEnabled.value)
            } finally {
                stateDir.deleteRecursively()
                vaultDir.deleteRecursively()
            }
        }

        // 3. Existing v3.0.0 store with authorityLevel == ADVISORY_ONLY preserves opt-out
        run {
            val stateDir = Files.createTempDirectory("ns_v31_boot_adv_").toFile()
            val vaultDir = Files.createTempDirectory("ns_v31_boot_adv_v_").toFile()
            try {
                val store = InMemorySentinelStateStore()
                val prof = NetworkProfile(id = "prof-adv", name = "Advisory Net")
                store.saveSnapshot(
                    SentinelStateSnapshot(
                        globalPrefs = SentinelGlobalPrefsSnapshot(
                            aiAutoObserver = AiAutoObserverConfig(enabled = false, aiAutoFixSafeEnabled = true),
                            aiAdvancedSettings = AiAdvancedSettings(authorityLevel = AiAuthorityLevel.ADVISORY_ONLY),
                            activeProfileId = prof.id
                        ),
                        profiles = listOf(prof),
                        kvMeta = emptyMap()
                    )
                )
                val repo = newRepo(stateDir, vaultDir, store)
                assertFalse("ADVISORY_ONLY v3.0 user must stay enabled=false", repo.aiAutoObserver.value.enabled)
                assertFalse("ADVISORY_ONLY v3.0 user must keep watchdogDesiredEnabled=false", repo.watchdogDesiredEnabled.value)
                assertEquals("1", store.getMeta(SentinelRepository.KEY_AUTONOMY_V31_BOOTSTRAPPED))
            } finally {
                stateDir.deleteRecursively()
                vaultDir.deleteRecursively()
            }
        }

        // 4. Existing v3.0.0 store with aiAutoFixSafeEnabled == false preserves opt-out
        run {
            val stateDir = Files.createTempDirectory("ns_v31_boot_fixoff_").toFile()
            val vaultDir = Files.createTempDirectory("ns_v31_boot_fixoff_v_").toFile()
            try {
                val store = InMemorySentinelStateStore()
                store.saveSnapshot(
                    SentinelStateSnapshot(
                        globalPrefs = SentinelGlobalPrefsSnapshot(
                            aiAutoObserver = AiAutoObserverConfig(enabled = false, aiAutoFixSafeEnabled = false),
                            aiAdvancedSettings = AiAdvancedSettings(authorityLevel = AiAuthorityLevel.SAFE_AUTO)
                        ),
                        profiles = emptyList(),
                        kvMeta = emptyMap()
                    )
                )
                val repo = newRepo(stateDir, vaultDir, store)
                assertFalse("aiAutoFixSafeEnabled=false v3.0 user must stay enabled=false", repo.aiAutoObserver.value.enabled)
                assertFalse(repo.watchdogDesiredEnabled.value)
                assertEquals("1", store.getMeta(SentinelRepository.KEY_AUTONOMY_V31_BOOTSTRAPPED))
            } finally {
                stateDir.deleteRecursively()
                vaultDir.deleteRecursively()
            }
        }

        // 5. Fresh install (no prior profiles or prefs) stamps bootstrap flag with default ON
        run {
            val stateDir = Files.createTempDirectory("ns_v31_boot_fresh_").toFile()
            val vaultDir = Files.createTempDirectory("ns_v31_boot_fresh_v_").toFile()
            try {
                val store = InMemorySentinelStateStore()
                val repo = newRepo(stateDir, vaultDir, store)
                assertTrue(repo.aiAutoObserver.value.enabled)
                assertTrue(repo.watchdogDesiredEnabled.value)
                assertEquals("1", store.getMeta(SentinelRepository.KEY_AUTONOMY_V31_BOOTSTRAPPED))
            } finally {
                stateDir.deleteRecursively()
                vaultDir.deleteRecursively()
            }
        }
    }

    @Test
    fun highImpactProposalsAreSessionBoundAndStrippedBeforePersistence() {
        val stateDir = Files.createTempDirectory("ns_v31_hi_").toFile()
        val vaultDir = Files.createTempDirectory("ns_v31_hi_v_").toFile()
        try {
            val kp = FakeVaultKeyProvider()
            val store = InMemorySentinelStateStore()
            val repo1 = newRepo(stateDir, vaultDir, store, kp)
            val prof = repo1.createNewProfile("High Impact Net", bindCurrentNetwork = false)
            val epoch1 = repo1.currentProfileEpoch()

            // Mismatched sessionId or profileEpoch on HIGH_IMPACT proposal must be rejected fail-closed
            assertFalse(
                repo1.upsertAiProposal(
                    AiRepairProposal(
                        id = "prop-bad-session",
                        dedupKey = "ROUTER_REBOOT:gw",
                        profileId = prof.id,
                        kind = AiProposalKind.HIGH_RISK_ROUTER_ACTION,
                        severity = AlertSeverity.HIGH,
                        titleVi = "Khởi động lại modem",
                        reasonVi = "Modem treo",
                        actionLabelVi = "Khởi động lại",
                        isHighImpact = true,
                        requiresBiometric = true,
                        sessionId = "wrong-session-id",
                        profileEpoch = epoch1
                    )
                )
            )
            assertFalse(
                repo1.upsertAiProposal(
                    AiRepairProposal(
                        id = "prop-bad-epoch",
                        dedupKey = "ROUTER_REBOOT:gw2",
                        profileId = prof.id,
                        kind = AiProposalKind.HIGH_RISK_APP_COMMAND,
                        severity = AlertSeverity.HIGH,
                        titleVi = "Xóa mật khẩu",
                        reasonVi = "Yêu cầu xác nhận",
                        actionLabelVi = "Thực hiện",
                        isHighImpact = true,
                        sessionId = repo1.sessionId,
                        profileEpoch = epoch1 + 99L
                    )
                )
            )

            val highImpactProposal = AiRepairProposal(
                id = "prop-hi-1",
                dedupKey = "CAMERA_ISO:192.168.1.50",
                profileId = prof.id,
                kind = AiProposalKind.HIGH_RISK_ROUTER_ACTION,
                severity = AlertSeverity.HIGH,
                titleVi = "Cô lập Camera ra Internet",
                reasonVi = "Camera đang mở cổng ra ngoài",
                impactVi = "Camera sẽ không xem được từ xa qua đám mây",
                actionLabelVi = "Cô lập Camera",
                isHighImpact = true,
                requiresBiometric = true,
                targetDeviceIp = "192.168.1.50",
                routerAction = AiRouterAction(
                    id = "ra-cam-iso",
                    target = RouterCommandTarget.MIKROTIK_ISOLATE_WAN,
                    action = "ISOLATE_WAN",
                    payload = "192.168.1.50",
                    description = "Chặn WAN cho camera",
                    riskLevel = CommandRiskLevel.HIGH_IMPACT,
                    safetyReason = "Mất truy cập cloud"
                ),
                sessionId = repo1.sessionId,
                profileEpoch = epoch1
            )
            val safeProposal = AiRepairProposal(
                id = "prop-vpn-1",
                dedupKey = "VPN_SHIELD:FULL_DPI",
                profileId = prof.id,
                kind = AiProposalKind.ENABLE_VPN_SHIELD,
                severity = AlertSeverity.WARNING,
                titleVi = "Bật Lá chắn bảo vệ toàn diện",
                reasonVi = "AI đã thêm quy tắc chặn tên miền độc hại",
                actionLabelVi = "Bật Lá chắn",
                isHighImpact = false,
                targetMode = VpnInspectionMode.FULL_DPI
            )

            assertTrue(repo1.upsertAiProposal(highImpactProposal))
            assertTrue(repo1.upsertAiProposal(safeProposal))
            assertEquals(2, repo1.aiProposals.value.size)
            assertEquals(2, repo1.autonomyRuntimeStatus.value.pendingProposalCount)

            repo1.flushPersistenceSync()

            // Store snapshot MUST NOT contain any isHighImpact proposal
            val snap = store.loadSnapshot()
            val storedProposals = snap.aiProposalsByProfile[prof.id].orEmpty()
            assertEquals(1, storedProposals.size)
            assertEquals("${prof.id}::prop-vpn-1", storedProposals.first().id)
            assertTrue(storedProposals.none { it.isHighImpact })
            assertTrue(snap.profiles.first { it.id == prof.id }.aiProposals.none { it.isHighImpact })

            // Verify SentinelSqliteStore row builders strip isHighImpact, enforce owning profileId, and scope PK id
            assertNull(SentinelSqliteStore.buildProposalRowRecord(prof.id, highImpactProposal))
            val safeRow = SentinelSqliteStore.buildProposalRowRecord("owner-prof-id", safeProposal.copy(profileId = "stale-prof"))
            assertNotNull(safeRow)
            assertEquals("owner-prof-id", safeRow!!.profileId)
            assertEquals("owner-prof-id::prop-vpn-1", safeRow.id)
            assertTrue(safeRow.payloadJson.contains("\"profileId\":\"owner-prof-id\""))

            // Even if a rogue store tries to return a persisted HIGH_IMPACT proposal on load, InMemory/Repo strips it
            store.saveSnapshot(
                snap.copy(
                    aiProposalsByProfile = mapOf(prof.id to listOf(highImpactProposal, safeProposal)),
                    profiles = snap.profiles.map { p ->
                        if (p.id == prof.id) p.copy(aiProposals = listOf(highImpactProposal, safeProposal)) else p
                    }
                )
            )
            assertTrue(
                "Store saveSnapshot/loadSnapshot must strip isHighImpact proposals",
                store.loadSnapshot().aiProposalsByProfile[prof.id].orEmpty().none { it.isHighImpact }
            )

            // Cold-start second repository on same store -> only non-high-impact proposal survives
            val repo2 = newRepo(stateDir, vaultDir, store, kp)
            assertEquals(1, repo2.aiProposals.value.size)
            assertEquals("${prof.id}::prop-vpn-1", repo2.aiProposals.value.first().id)
            assertTrue(repo2.aiProposals.value.none { it.isHighImpact })
        } finally {
            stateDir.deleteRecursively()
            vaultDir.deleteRecursively()
        }
    }

    @Test
    fun proposalsDeduplicateRespect24hDismissalEscalateOnCriticalAndAutoReconcile() {
        val stateDir = Files.createTempDirectory("ns_v31_prop_").toFile()
        val vaultDir = Files.createTempDirectory("ns_v31_prop_v_").toFile()
        try {
            val store = InMemorySentinelStateStore()
            val repo = newRepo(stateDir, vaultDir, store)
            val prof = repo.createNewProfile("Proposal Rules Net", bindCurrentNetwork = false)
            val epoch = repo.currentProfileEpoch()
            val t0 = 1_760_000_000_000L

            // Reject blank dedupKey or wrong expectedEpoch
            assertFalse(
                repo.upsertAiProposal(
                    AiRepairProposal(
                        id = "p-blank",
                        dedupKey = "   ",
                        profileId = prof.id,
                        kind = AiProposalKind.OPEN_MODEM_BROWSER,
                        titleVi = "Mở modem",
                        reasonVi = "Kiểm tra",
                        actionLabelVi = "Mở"
                    )
                )
            )
            assertFalse(
                repo.upsertAiProposal(
                    AiRepairProposal(
                        id = "p-wrong-ep",
                        dedupKey = "MODEM:1",
                        profileId = prof.id,
                        kind = AiProposalKind.OPEN_MODEM_BROWSER,
                        titleVi = "Mở modem",
                        reasonVi = "Kiểm tra",
                        actionLabelVi = "Mở"
                    ),
                    expectedEpoch = epoch + 10L
                )
            )

            // 1. Dedup replaces same dedupKey and sorts PENDING by severity DESC then createdAtMs DESC
            assertTrue(
                repo.upsertAiProposal(
                    AiRepairProposal(
                        id = "p-stranger-1",
                        dedupKey = "STRANGER:192.168.1.77",
                        profileId = prof.id,
                        kind = AiProposalKind.QUARANTINE_STRANGER,
                        severity = AlertSeverity.WARNING,
                        titleVi = "Thiết bị lạ mới kết nối",
                        reasonVi = "192.168.1.77 chưa được tin cậy",
                        actionLabelVi = "Chặn ngay",
                        secondaryLabelVi = "Là máy nhà mình",
                        targetDeviceIp = "192.168.1.77",
                        createdAtMs = t0
                    ),
                    nowMs = t0
                )
            )
            assertTrue(
                repo.upsertAiProposal(
                    AiRepairProposal(
                        id = "p-stranger-1-updated",
                        dedupKey = "STRANGER:192.168.1.77",
                        profileId = prof.id,
                        kind = AiProposalKind.QUARANTINE_STRANGER,
                        severity = AlertSeverity.WARNING,
                        titleVi = "Thiết bị lạ cập nhật",
                        reasonVi = "Cập nhật lý do",
                        actionLabelVi = "Chặn ngay",
                        secondaryLabelVi = "Là máy nhà mình",
                        targetDeviceIp = "192.168.1.77",
                        createdAtMs = t0 + 500L
                    ),
                    nowMs = t0 + 500L
                )
            )
            assertEquals(1, repo.aiProposals.value.size)
            assertEquals("${prof.id}::p-stranger-1-updated", repo.aiProposals.value.first().id)

            // 2. Dismiss suppresses WARNING for <24h, escalates immediately on CRITICAL, and expires after >=24h
            assertTrue(repo.dismissAiProposal("p-stranger-1-updated", nowMs = t0 + 1_000L))
            assertTrue(repo.aiProposals.value.isEmpty())

            assertFalse(
                "Dismissed WARNING must stay suppressed within 24h",
                repo.upsertAiProposal(
                    AiRepairProposal(
                        id = "p-stranger-2",
                        dedupKey = "STRANGER:192.168.1.77",
                        profileId = prof.id,
                        kind = AiProposalKind.QUARANTINE_STRANGER,
                        severity = AlertSeverity.HIGH,
                        titleVi = "Thiết bị lạ",
                        reasonVi = "Vẫn chưa tin cậy",
                        actionLabelVi = "Chặn ngay",
                        targetDeviceIp = "192.168.1.77",
                        createdAtMs = t0 + 3_600_000L
                    ),
                    nowMs = t0 + 3_600_000L
                )
            )
            assertTrue(
                "CRITICAL severity must bypass 24h dismissal suppression",
                repo.upsertAiProposal(
                    AiRepairProposal(
                        id = "p-stranger-crit",
                        dedupKey = "STRANGER:192.168.1.77",
                        profileId = prof.id,
                        kind = AiProposalKind.QUARANTINE_STRANGER,
                        severity = AlertSeverity.CRITICAL,
                        titleVi = "Thiết bị lạ tấn công ARP",
                        reasonVi = "Mức độ khẩn cấp",
                        actionLabelVi = "Chặn ngay",
                        targetDeviceIp = "192.168.1.77",
                        createdAtMs = t0 + 7_200_000L
                    ),
                    nowMs = t0 + 7_200_000L
                )
            )
            assertEquals(1, repo.aiProposals.value.size)

            // Dismiss again and verify re-propose succeeds once 24h passes
            assertTrue(repo.dismissAiProposal("p-stranger-crit", nowMs = t0 + 7_200_000L))
            assertTrue(
                "After 24h dismissal window expires, WARNING proposal can be surfaced again",
                repo.upsertAiProposal(
                    AiRepairProposal(
                        id = "p-stranger-after-24h",
                        dedupKey = "STRANGER:192.168.1.77",
                        profileId = prof.id,
                        kind = AiProposalKind.QUARANTINE_STRANGER,
                        severity = AlertSeverity.WARNING,
                        titleVi = "Thiết bị lạ sau 24h",
                        reasonVi = "Vẫn hiện diện",
                        actionLabelVi = "Chặn ngay",
                        targetDeviceIp = "192.168.1.77",
                        createdAtMs = t0 + 7_200_000L + 24L * 3_600_000L
                    ),
                    nowMs = t0 + 7_200_000L + 24L * 3_600_000L
                )
            )

            // Severity ordering check: CRITICAL before HIGH before WARNING before INFO
            assertTrue(
                repo.upsertAiProposal(
                    AiRepairProposal(
                        id = "p-info",
                        dedupKey = "INFO:1",
                        profileId = prof.id,
                        kind = AiProposalKind.OPEN_MODEM_BROWSER,
                        severity = AlertSeverity.INFO,
                        titleVi = "Mở modem",
                        reasonVi = "Kiểm tra",
                        actionLabelVi = "Mở",
                        createdAtMs = t0 + 99_999_999L
                    ),
                    nowMs = t0 + 99_999_999L
                )
            )
            assertTrue(
                repo.upsertAiProposal(
                    AiRepairProposal(
                        id = "p-vpn",
                        dedupKey = "VPN_SHIELD:FULL_DPI",
                        profileId = prof.id,
                        kind = AiProposalKind.ENABLE_VPN_SHIELD,
                        severity = AlertSeverity.HIGH,
                        titleVi = "Bật Lá chắn",
                        reasonVi = "VPN đang tắt",
                        actionLabelVi = "Bật ngay",
                        targetMode = VpnInspectionMode.FULL_DPI,
                        createdAtMs = t0 + 100_000_000L
                    ),
                    nowMs = t0 + 100_000_000L
                )
            )
            assertEquals(
                listOf("${prof.id}::p-vpn", "${prof.id}::p-stranger-after-24h", "${prof.id}::p-info"),
                repo.aiProposals.value.map { it.id }
            )

            // 3. Auto-reconciliation triggers on setVpnRunning / setVpnMode / setDeviceTrusted / addFirewallRule
            repo.setVpnMode(VpnInspectionMode.DNS_GUARD)
            repo.setVpnRunning(true)
            assertTrue("ENABLE_VPN_SHIELD targeting FULL_DPI stays pending under DNS_GUARD", repo.aiProposals.value.any { it.id == "${prof.id}::p-vpn" })
            repo.setVpnMode(VpnInspectionMode.FULL_DPI)
            assertFalse("ENABLE_VPN_SHIELD auto-expires when VPN runs in matching targetMode", repo.aiProposals.value.any { it.id == "${prof.id}::p-vpn" })

            // Device trusted expires QUARANTINE_STRANGER
            repo.upsertDevices(listOf(NetworkDevice(ip = "192.168.1.77", mac = "AA:BB:CC:DD:EE:77", isTrusted = false)))
            repo.setDeviceTrusted("192.168.1.77", true)
            assertFalse("QUARANTINE_STRANGER auto-expires when device is marked trusted", repo.aiProposals.value.any { it.id == "${prof.id}::p-stranger-after-24h" })

            // BLOCK_IP rule also expires QUARANTINE_STRANGER
            assertTrue(
                repo.upsertAiProposal(
                    AiRepairProposal(
                        id = "p-stranger-block",
                        dedupKey = "STRANGER:192.168.1.88",
                        profileId = prof.id,
                        kind = AiProposalKind.QUARANTINE_STRANGER,
                        severity = AlertSeverity.HIGH,
                        titleVi = "Thiết bị lạ .88",
                        reasonVi = "Chưa tin cậy",
                        actionLabelVi = "Chặn ngay",
                        targetDeviceIp = "192.168.1.88"
                    )
                )
            )
            assertTrue(repo.addFirewallRule(RuleType.BLOCK_IP, "192.168.1.88", "Block stranger"))
            assertFalse("QUARANTINE_STRANGER auto-expires when enabled BLOCK_IP rule matches", repo.aiProposals.value.any { it.id == "${prof.id}::p-stranger-block" })

            // SUGGESTED_FIREWALL_RULE expires when matching rule is added
            assertTrue(
                repo.upsertAiProposal(
                    AiRepairProposal(
                        id = "p-rule-sug",
                        dedupKey = "RULE:evil-phish.vn",
                        profileId = prof.id,
                        kind = AiProposalKind.SUGGESTED_FIREWALL_RULE,
                        severity = AlertSeverity.HIGH,
                        titleVi = "Chặn tên miền độc hại",
                        reasonVi = "Phát hiện lừa đảo",
                        actionLabelVi = "Chặn",
                        suggestedRule = AiSuggestedRule(RuleType.BLOCK_DOMAIN, "evil-phish.vn", "Phishing")
                    )
                )
            )
            assertTrue(repo.addFirewallRule(RuleType.BLOCK_DOMAIN, "evil-phish.vn", "Phishing"))
            assertFalse("SUGGESTED_FIREWALL_RULE auto-expires when matching enabled rule exists", repo.aiProposals.value.any { it.id == "${prof.id}::p-rule-sug" })

            // 20-cap verification on proposals
            for (i in 1..25) {
                assertTrue(
                    repo.upsertAiProposal(
                        AiRepairProposal(
                            id = "cap-prop-$i",
                            dedupKey = "CAP:$i",
                            profileId = prof.id,
                            kind = AiProposalKind.OPEN_MODEM_BROWSER,
                            titleVi = "Prop $i",
                            reasonVi = "Reason $i",
                            actionLabelVi = "OK",
                            createdAtMs = t0 + 200_000_000L + i
                        ),
                        nowMs = t0 + 200_000_000L + i
                    )
                )
            }
            assertEquals(20, repo.aiProposals.value.size)
        } finally {
            stateDir.deleteRecursively()
            vaultDir.deleteRecursively()
        }
    }

    @Test
    fun autonomyActionsAndProposalsIsolatePerProfileAndCleanOnDeleteOrReset() {
        val stateDir = Files.createTempDirectory("ns_v31_iso_").toFile()
        val vaultDir = Files.createTempDirectory("ns_v31_iso_v_").toFile()
        try {
            val kp = FakeVaultKeyProvider()
            val store = InMemorySentinelStateStore()
            val repo = newRepo(stateDir, vaultDir, store, kp)

            val profA = repo.createNewProfile("Home A", bindCurrentNetwork = false)
            val epochA = repo.currentProfileEpoch()
            val now = System.currentTimeMillis()

            // Record 55 actions in Profile A -> capped at 50 newest
            for (i in 1..55) {
                repo.recordAiAutoAction(
                    AiAutoActionRecord(
                        id = "act-a-$i",
                        profileId = profA.id,
                        timestampMs = now - (60 - i) * 1000L,
                        source = "AI_OFFLINE",
                        titleVi = "Hành động A #$i",
                        undoToken = "APP_FIREWALL_RULE_ID:r-$i"
                    ),
                    expectedEpoch = epochA
                )
            }
            assertEquals(50, repo.aiAutoActions.value.size)
            assertEquals("${profA.id}::act-a-55", repo.aiAutoActions.value.first().id)
            assertEquals(50, repo.autonomyRuntimeStatus.value.autoFixedCount24h)

            assertTrue(repo.markAiAutoActionUndone("act-a-55", expectedEpoch = epochA))
            assertTrue(repo.aiAutoActions.value.first { it.id == "${profA.id}::act-a-55" }.undone)
            assertEquals(49, repo.autonomyRuntimeStatus.value.autoFixedCount24h)

            repo.updateActiveProfileAutonomyMeta(
                cycleMs = 1_760_100_000_000L,
                mode = "OFFLINE_BRAIN",
                summaryVi = "Mạng A ổn định",
                fingerprint = "fp-A",
                expectedEpoch = epochA
            )
            assertTrue(
                repo.upsertAiProposal(
                    AiRepairProposal(
                        id = "prop-a-safe",
                        dedupKey = "VPN_SHIELD:FULL_DPI",
                        profileId = profA.id,
                        kind = AiProposalKind.ENABLE_VPN_SHIELD,
                        titleVi = "Bật bảo vệ A",
                        reasonVi = "VPN tắt",
                        actionLabelVi = "Bật"
                    ),
                    expectedEpoch = epochA
                )
            )
            assertTrue(
                repo.upsertAiProposal(
                    AiRepairProposal(
                        id = "prop-a-hi",
                        dedupKey = "REBOOT:A",
                        profileId = profA.id,
                        kind = AiProposalKind.HIGH_RISK_ROUTER_ACTION,
                        titleVi = "Khởi động lại A",
                        reasonVi = "Treo",
                        actionLabelVi = "Khởi động lại",
                        isHighImpact = true,
                        sessionId = repo.sessionId,
                        profileEpoch = epochA
                    ),
                    expectedEpoch = epochA
                )
            )

            // Create Profile B -> MUST start completely clean with 0 leakage from Profile A
            val profB = repo.createNewProfile("Office B", bindCurrentNetwork = false)
            assertTrue(repo.aiAutoActions.value.isEmpty())
            assertTrue(repo.aiProposals.value.isEmpty())
            assertEquals(0L, repo.activeProfile()?.lastAutonomousCycleMs)
            assertEquals("", repo.activeProfile()?.lastObservedFingerprint)
            assertEquals(0, repo.autonomyRuntimeStatus.value.autoFixedCount24h)
            assertEquals(0, repo.autonomyRuntimeStatus.value.pendingProposalCount)

            // Stale epochA calls must be rejected while Profile B is active
            repo.recordAiAutoAction(
                AiAutoActionRecord(id = "stale-a", profileId = profA.id, titleVi = "Stale"),
                expectedEpoch = epochA
            )
            assertTrue(repo.aiAutoActions.value.isEmpty())

            // Record action and metadata in Profile B
            repo.recordAiAutoAction(
                AiAutoActionRecord(id = "act-b-1", profileId = profB.id, titleVi = "Hành động B #1")
            )
            repo.updateActiveProfileAutonomyMeta(
                cycleMs = 1_760_200_000_000L,
                mode = "CLOUD_HUB",
                summaryVi = "Mạng B đang kiểm tra",
                fingerprint = "fp-B"
            )
            repo.flushPersistenceSync()

            // Switch back to Profile A -> Profile A's actions, metadata, and non-HIGH_IMPACT proposals return; stale HIGH_IMPACT stripped!
            assertNotNull(repo.switchToProfile(profA.id))
            assertEquals(50, repo.aiAutoActions.value.size)
            assertEquals(1, repo.aiProposals.value.size)
            assertEquals("${profA.id}::prop-a-safe", repo.aiProposals.value.first().id)
            assertTrue("Stale isHighImpact proposal must be stripped on profile switch", repo.aiProposals.value.none { it.isHighImpact })
            assertEquals(1_760_100_000_000L, repo.activeProfile()?.lastAutonomousCycleMs)
            assertEquals("fp-A", repo.activeProfile()?.lastObservedFingerprint)
            assertEquals("OFFLINE_BRAIN", repo.activeProfile()?.lastAutonomousMode)

            // resetCurrentNetworkData clears active Profile A's actions, proposals, and autonomy metadata without touching Profile B
            repo.resetCurrentNetworkData()
            repo.flushPersistenceSync()
            assertTrue(repo.aiAutoActions.value.isEmpty())
            assertTrue(repo.aiProposals.value.isEmpty())
            assertEquals(0L, repo.activeProfile()?.lastAutonomousCycleMs)
            assertEquals("", repo.activeProfile()?.lastObservedFingerprint)

            assertNotNull(repo.switchToProfile(profB.id))
            assertEquals(1, repo.aiAutoActions.value.size)
            assertEquals("${profB.id}::act-b-1", repo.aiAutoActions.value.first().id)

            // deleteProfile removes Profile B's data from store cleanly
            assertTrue(repo.deleteProfile(profB.id))
            repo.flushPersistenceSync()
            val afterDel = store.loadSnapshot()
            assertFalse(afterDel.aiAutoActionsByProfile.containsKey(profB.id))
            assertFalse(afterDel.aiProposalsByProfile.containsKey(profB.id))
            assertTrue(afterDel.profiles.none { it.id == profB.id })
        } finally {
            stateDir.deleteRecursively()
            vaultDir.deleteRecursively()
        }
    }

    @Test
    fun sqliteSchemaV2DefinesForeignKeyCascadeTablesAndUpgradesIdempotently() {
        assertEquals(2, SentinelSchemaSql.DATABASE_VERSION)
        assertTrue(SentinelSchemaSql.TABLE_NAMES.contains("ai_auto_actions"))
        assertTrue(SentinelSchemaSql.TABLE_NAMES.contains("ai_proposals"))
        assertEquals(14, SentinelSchemaSql.TABLE_NAMES.size)

        val actionsDdl = SentinelSchemaSql.CREATE_AI_AUTO_ACTIONS_TABLE
        assertTrue(actionsDdl.contains("CREATE TABLE IF NOT EXISTS ai_auto_actions"))
        assertTrue(actionsDdl.contains("id TEXT PRIMARY KEY"))
        assertTrue(actionsDdl.contains("profile_id TEXT NOT NULL"))
        assertTrue(actionsDdl.contains("timestamp_ms INTEGER NOT NULL"))
        assertTrue(actionsDdl.contains("payload_json TEXT NOT NULL"))
        assertTrue(actionsDdl.contains("FOREIGN KEY(profile_id) REFERENCES profiles(id) ON DELETE CASCADE"))

        val proposalsDdl = SentinelSchemaSql.CREATE_AI_PROPOSALS_TABLE
        assertTrue(proposalsDdl.contains("CREATE TABLE IF NOT EXISTS ai_proposals"))
        assertTrue(proposalsDdl.contains("id TEXT PRIMARY KEY"))
        assertTrue(proposalsDdl.contains("profile_id TEXT NOT NULL"))
        assertTrue(proposalsDdl.contains("dedup_key TEXT NOT NULL"))
        assertTrue(proposalsDdl.contains("created_at_ms INTEGER NOT NULL"))
        assertTrue(proposalsDdl.contains("payload_json TEXT NOT NULL"))
        assertTrue(proposalsDdl.contains("FOREIGN KEY(profile_id) REFERENCES profiles(id) ON DELETE CASCADE"))

        assertTrue(SentinelSchemaSql.ALL_CREATE_TABLE_STATEMENTS.any { it.contains("ai_auto_actions") })
        assertTrue(SentinelSchemaSql.ALL_CREATE_TABLE_STATEMENTS.any { it.contains("ai_proposals") })
        assertTrue(SentinelSchemaSql.ALL_CREATE_TABLE_STATEMENTS.all { it.contains("IF NOT EXISTS") })

        assertTrue(SentinelSchemaSql.ALL_CREATE_INDEX_STATEMENTS.any {
            it.contains("CREATE INDEX IF NOT EXISTS idx_ai_auto_actions_prof_ts ON ai_auto_actions(profile_id, timestamp_ms DESC)")
        })
        assertTrue(SentinelSchemaSql.ALL_CREATE_INDEX_STATEMENTS.any {
            it.contains("CREATE INDEX IF NOT EXISTS idx_ai_proposals_prof_ts ON ai_proposals(profile_id, created_at_ms DESC)")
        })

        // Verify v3.0.0 serialized JSON without v3.1 fields decodes losslessly
        val v30Extras = testJson.decodeFromString<ProfileExtrasPayload>("""{"customBookmarks":["http://192.168.1.1"]}""")
        assertEquals(0L, v30Extras.lastAutonomousCycleMs)
        assertEquals("", v30Extras.lastAutonomousMode)
        assertEquals("", v30Extras.lastAutonomousSummaryVi)
        assertEquals("", v30Extras.lastObservedFingerprint)

        val v30Profile = testJson.decodeFromString<NetworkProfile>("""{"id":"p1","name":"Legacy v3.0"}""")
        assertEquals(0L, v30Profile.lastAutonomousCycleMs)
        assertTrue(v30Profile.aiAutoActions.isEmpty())
        assertTrue(v30Profile.aiProposals.isEmpty())

        val v30Prefs = testJson.decodeFromString<SentinelGlobalPrefsSnapshot>("""{"darkTheme":true}""")
        assertTrue(v30Prefs.watchdogDesiredEnabled)

        // Verify InMemorySentinelStateStore enforces FK, caps (50 actions, 20 proposals) and StoreRowCounts parity
        val store = InMemorySentinelStateStore()
        val prof = NetworkProfile(id = "prof-cap", name = "Cap Net")
        val actions60 = (1..60).map { i ->
            AiAutoActionRecord(id = "a-$i", profileId = "mismatched-prof", timestampMs = 1000L + i, titleVi = "A$i")
        }
        val proposals25 = (1..25).map { i ->
            AiRepairProposal(
                id = "p-$i",
                dedupKey = "K:$i",
                profileId = "mismatched-prof",
                kind = AiProposalKind.OPEN_MODEM_BROWSER,
                titleVi = "P$i",
                reasonVi = "R$i",
                actionLabelVi = "OK",
                createdAtMs = 2000L + i
            )
        } + AiRepairProposal(
            id = "p-hi",
            dedupKey = "HI:1",
            profileId = prof.id,
            kind = AiProposalKind.HIGH_RISK_ROUTER_ACTION,
            titleVi = "HI",
            reasonVi = "HI",
            actionLabelVi = "HI",
            isHighImpact = true
        )

        val counts = store.saveSnapshot(
            SentinelStateSnapshot(
                profiles = listOf(prof),
                aiAutoActionsByProfile = mapOf(prof.id to actions60),
                aiProposalsByProfile = mapOf(prof.id to proposals25)
            )
        )
        assertEquals(50, counts.aiAutoActions)
        assertEquals(20, counts.aiProposals)
        val loaded = store.loadSnapshot()
        assertEquals(50, loaded.aiAutoActionsByProfile[prof.id]?.size)
        assertEquals(20, loaded.aiProposalsByProfile[prof.id]?.size)
        assertTrue(loaded.aiAutoActionsByProfile[prof.id].orEmpty().all { it.profileId == prof.id })
        assertTrue(loaded.aiProposalsByProfile[prof.id].orEmpty().all { it.profileId == prof.id && !it.isHighImpact })

        // Test SentinelSqliteStore row builder helper for actions too
        val actRow = SentinelSqliteStore.buildAutoActionRowRecord("prof-fk-owner", actions60.first())
        assertEquals("prof-fk-owner", actRow.profileId)
        assertEquals("prof-fk-owner::a-1", actRow.id)
        assertTrue(actRow.payloadJson.contains("\"profileId\":\"prof-fk-owner\""))
    }

    @Test
    fun deterministicSameIdAcrossProfilesIsScopedAndNeverCollides() {
        val stateDir = Files.createTempDirectory("ns_v31_pk_").toFile()
        val vaultDir = Files.createTempDirectory("ns_v31_pk_v_").toFile()
        try {
            val kp = FakeVaultKeyProvider()
            val store = InMemorySentinelStateStore()
            val repo1 = newRepo(stateDir, vaultDir, store, kp)

            val profA = repo1.createNewProfile("Profile A", bindCurrentNetwork = false)
            val sharedActionId = "det-auto-shared"
            val sharedProposalId = "det-prop-shared"
            repo1.recordAiAutoAction(
                AiAutoActionRecord(id = sharedActionId, profileId = profA.id, titleVi = "Action A")
            )
            assertTrue(
                repo1.upsertAiProposal(
                    AiRepairProposal(
                        id = sharedProposalId,
                        dedupKey = "DET:SHARED",
                        profileId = profA.id,
                        kind = AiProposalKind.OPEN_MODEM_BROWSER,
                        titleVi = "Proposal A",
                        reasonVi = "Reason A",
                        actionLabelVi = "Open A"
                    )
                )
            )

            val profB = repo1.createNewProfile("Profile B", bindCurrentNetwork = false)
            repo1.recordAiAutoAction(
                AiAutoActionRecord(id = sharedActionId, profileId = profB.id, titleVi = "Action B")
            )
            assertTrue(
                repo1.upsertAiProposal(
                    AiRepairProposal(
                        id = sharedProposalId,
                        dedupKey = "DET:SHARED",
                        profileId = profB.id,
                        kind = AiProposalKind.OPEN_MODEM_BROWSER,
                        titleVi = "Proposal B",
                        reasonVi = "Reason B",
                        actionLabelVi = "Open B"
                    )
                )
            )
            repo1.flushPersistenceSync()

            // Both profiles survive in store without PK collision
            val snap = store.loadSnapshot()
            val aActs = snap.aiAutoActionsByProfile[profA.id].orEmpty()
            val bActs = snap.aiAutoActionsByProfile[profB.id].orEmpty()
            val aProps = snap.aiProposalsByProfile[profA.id].orEmpty()
            val bProps = snap.aiProposalsByProfile[profB.id].orEmpty()
            assertEquals(1, aActs.size)
            assertEquals(1, bActs.size)
            assertEquals(1, aProps.size)
            assertEquals(1, bProps.size)
            assertEquals("${profA.id}::$sharedActionId", aActs.first().id)
            assertEquals("${profB.id}::$sharedActionId", bActs.first().id)
            assertNotEquals(aActs.first().id, bActs.first().id)
            assertEquals("${profA.id}::$sharedProposalId", aProps.first().id)
            assertEquals("${profB.id}::$sharedProposalId", bProps.first().id)
            assertNotEquals(aProps.first().id, bProps.first().id)

            // SentinelSqliteStore row builders enforce distinct SQLite PKs even for identical raw caller IDs
            val sqlActA = SentinelSqliteStore.buildAutoActionRowRecord(
                profA.id,
                AiAutoActionRecord(id = sharedActionId, profileId = profA.id, titleVi = "A")
            )
            val sqlActB = SentinelSqliteStore.buildAutoActionRowRecord(
                profB.id,
                AiAutoActionRecord(id = sharedActionId, profileId = profB.id, titleVi = "B")
            )
            assertNotEquals(sqlActA.id, sqlActB.id)
            assertEquals("${profA.id}::$sharedActionId", sqlActA.id)
            assertEquals("${profB.id}::$sharedActionId", sqlActB.id)

            val sqlPropA = SentinelSqliteStore.buildProposalRowRecord(
                profA.id,
                AiRepairProposal(
                    id = sharedProposalId,
                    dedupKey = "K",
                    profileId = profA.id,
                    kind = AiProposalKind.OPEN_MODEM_BROWSER,
                    titleVi = "A",
                    reasonVi = "A",
                    actionLabelVi = "A"
                )
            )
            val sqlPropB = SentinelSqliteStore.buildProposalRowRecord(
                profB.id,
                AiRepairProposal(
                    id = sharedProposalId,
                    dedupKey = "K",
                    profileId = profB.id,
                    kind = AiProposalKind.OPEN_MODEM_BROWSER,
                    titleVi = "B",
                    reasonVi = "B",
                    actionLabelVi = "B"
                )
            )
            assertNotNull(sqlPropA)
            assertNotNull(sqlPropB)
            assertNotEquals(sqlPropA!!.id, sqlPropB!!.id)
            assertEquals("${profA.id}::$sharedProposalId", sqlPropA.id)
            assertEquals("${profB.id}::$sharedProposalId", sqlPropB.id)

            // Reload and confirm lookup/markUndone/dismiss/resolve match cleanly with raw or scoped IDs
            val repo2 = newRepo(stateDir, vaultDir, store, kp)
            assertEquals(profB.id, repo2.activeProfileId.value)
            assertTrue(repo2.markAiAutoActionUndone(sharedActionId))
            assertTrue(repo2.aiAutoActions.value.first().undone)
            assertTrue(repo2.dismissAiProposal(sharedProposalId))
            assertTrue(repo2.aiProposals.value.isEmpty())

            // Profile A remains completely untouched and lookup by full scoped ID works too
            assertNotNull(repo2.switchToProfile(profA.id))
            assertEquals(1, repo2.aiAutoActions.value.size)
            assertFalse(repo2.aiAutoActions.value.first().undone)
            assertEquals("Action A", repo2.aiAutoActions.value.first().titleVi)
            assertEquals(1, repo2.aiProposals.value.size)
            assertEquals("Proposal A", repo2.aiProposals.value.first().titleVi)
            assertTrue(repo2.resolveAiProposal("${profA.id}::$sharedProposalId"))
            assertTrue(repo2.aiProposals.value.isEmpty())
        } finally {
            stateDir.deleteRecursively()
            vaultDir.deleteRecursively()
        }
    }

    @Test
    fun upsertAiProposalRejectsMismatchedProfileWhenActiveBlankAndBindsProfileIdUnconditionally() {
        val stateDir = Files.createTempDirectory("ns_v31_prof_bind_").toFile()
        val vaultDir = Files.createTempDirectory("ns_v31_prof_bind_v_").toFile()
        try {
            val store = InMemorySentinelStateStore()
            val repo = newRepo(stateDir, vaultDir, store)
            assertEquals("", repo.activeProfileId.value)
            val epoch0 = repo.currentProfileEpoch()

            // 1. Blank activeProfileId: isHighImpact with non-blank profileId MUST be rejected fail-closed
            assertFalse(
                "Blank activeProfileId must reject high-impact proposal carrying non-blank profileId",
                repo.upsertAiProposal(
                    AiRepairProposal(
                        id = "hi-blank-active",
                        dedupKey = "HI:BLANK",
                        profileId = "stale-prof",
                        kind = AiProposalKind.HIGH_RISK_ROUTER_ACTION,
                        titleVi = "Khởi động lại",
                        reasonVi = "Test",
                        actionLabelVi = "OK",
                        isHighImpact = true,
                        sessionId = repo.sessionId,
                        profileEpoch = epoch0
                    )
                )
            )
            assertTrue(repo.aiProposals.value.isEmpty())

            // 2. Non-blank activeProfileId:
            val prof = repo.createNewProfile("Bound Net", bindCurrentNetwork = false)
            val epoch1 = repo.currentProfileEpoch()

            // 2a. isHighImpact with mismatched profileId MUST be rejected
            assertFalse(
                repo.upsertAiProposal(
                    AiRepairProposal(
                        id = "hi-mismatch",
                        dedupKey = "HI:MISMATCH",
                        profileId = "other-prof",
                        kind = AiProposalKind.HIGH_RISK_APP_COMMAND,
                        titleVi = "Xóa dữ liệu",
                        reasonVi = "Test",
                        actionLabelVi = "OK",
                        isHighImpact = true,
                        sessionId = repo.sessionId,
                        profileEpoch = epoch1
                    )
                )
            )

            // 2b. Non-high-impact proposal with mismatched profileId MUST bind unconditionally to active pid in live flow
            assertTrue(
                repo.upsertAiProposal(
                    AiRepairProposal(
                        id = "non-hi-mismatch",
                        dedupKey = "SAFE:MISMATCH",
                        profileId = "stale-other-prof",
                        kind = AiProposalKind.ENABLE_VPN_SHIELD,
                        titleVi = "Bật bảo vệ",
                        reasonVi = "Test",
                        actionLabelVi = "Bật",
                        isHighImpact = false
                    )
                )
            )
            assertEquals(1, repo.aiProposals.value.size)
            assertEquals(prof.id, repo.aiProposals.value.first().profileId)
            assertEquals("${prof.id}::non-hi-mismatch", repo.aiProposals.value.first().id)
        } finally {
            stateDir.deleteRecursively()
            vaultDir.deleteRecursively()
        }
    }
}
