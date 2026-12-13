package com.lanwan.sentinel.data

import com.lanwan.sentinel.model.*
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.security.SecureRandom
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec

class SentinelV3StorageVaultTest {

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

    @Test
    fun legacyJsonMigratesLosslesslyToStateStoreAndRenamesSource() {
        val tmpDir = Files.createTempDirectory("ns_v3_mig_ok_").toFile()
        val vaultDir = Files.createTempDirectory("ns_v3_vault_ok_").toFile()
        try {
            val prof1 = NetworkProfile(
                id = "prof-home",
                name = "Home Fiber",
                transportType = "WI-FI",
                networkKey = "wifi|homefiber|192.168.1.0/24|192.168.1.1",
                ssid = "HomeFiber",
                bssid = "AA:BB:CC:11:22:33",
                subnetCidr = "192.168.1.0/24",
                gatewayIp = "192.168.1.1",
                gatewayMac = "D4:CA:6D:11:22:33",
                devices = listOf(
                    NetworkDevice(ip = "192.168.1.1", mac = "D4:CA:6D:11:22:33", vendor = "MikroTik", isGateway = true, isTrusted = true),
                    NetworkDevice(ip = "192.168.1.25", mac = "00:11:22:33:44:55", vendor = "Sony", category = DeviceCategory.SMART_TV_MEDIA)
                ),
                alerts = listOf(
                    SecurityAlert(
                        id = "al-1",
                        timestampMs = 1_760_000_000_000L,
                        severity = AlertSeverity.HIGH,
                        category = AlertCategory.ROGUE_DEVICE,
                        title = "TV lạ mới vào mạng",
                        detail = "192.168.1.25",
                        sourceIp = "192.168.1.25",
                        profileId = "prof-home"
                    )
                ),
                aiMessages = listOf(
                    AiMessage(id = "msg-1", timestampMs = 1_760_000_001_000L, role = "user", content = "Kiểm tra mạng nhà")
                ),
                configBackups = listOf(
                    ConfigBackupRecord(id = "cfg-1", deviceIp = "192.168.1.1", deviceName = "CoreGW", source = "SSH /export", createdAtMs = 1_760_000_002_000L, content = "/ip firewall filter print")
                ),
                localFirewallRules = listOf(
                    FirewallRule(id = "loc-1", type = RuleType.BLOCK_IP, value = "192.168.1.25", description = "Chặn TV", profileId = "prof-home")
                ),
                customSlaTargets = listOf(
                    PingTargetStats(label = "NAS", host = "192.168.1.50", avgRttMs = 1.8)
                )
            )
            val prof2 = NetworkProfile(
                id = "prof-office",
                name = "Office Corp",
                transportType = "WI-FI",
                networkKey = "wifi|corp|10.20.0.0/24|10.20.0.1",
                ssid = "Corp_5G",
                gatewayIp = "10.20.0.1",
                devices = listOf(
                    NetworkDevice(ip = "10.20.0.10", mac = "AA:CC:EE:00:11:22", vendor = "Ubiquiti", category = DeviceCategory.SWITCH_AP)
                ),
                alerts = listOf(
                    SecurityAlert(
                        id = "al-2",
                        timestampMs = 1_760_000_005_000L,
                        severity = AlertSeverity.CRITICAL,
                        category = AlertCategory.ARP_SPOOF,
                        title = "Nghi ARP Spoof",
                        detail = "Gateway MAC đổi",
                        profileId = "prof-office"
                    ),
                    SecurityAlert(
                        id = "al-3",
                        timestampMs = 1_760_000_006_000L,
                        severity = AlertSeverity.WARNING,
                        category = AlertCategory.VULNERABILITY,
                        title = "Telnet mở",
                        detail = "Port 23",
                        profileId = "prof-office"
                    )
                ),
                configBackups = listOf(
                    ConfigBackupRecord(id = "cfg-2", deviceIp = "10.20.0.1", deviceName = "UniFi-GW", source = "Manual", createdAtMs = 1_760_000_007_000L, content = "config v2")
                ),
                aiMessages = listOf(
                    AiMessage(id = "msg-2", timestampMs = 1_760_000_008_000L, role = "assistant", content = "Đã kiểm tra văn phòng")
                )
            )
            val legacyJsonObj = LegacyPersistedStateV2(
                rules = listOf(
                    FirewallRule(id = "glob-1", type = RuleType.BLOCK_DOMAIN, value = "*.evil-c2.example", description = "Global C2")
                ),
                sites = listOf(
                    CompanySiteProfile(id = "site-1", name = "HQ", expectedSsid = "Corp_5G", expectedGatewayIp = "10.20.0.1")
                ),
                activeSiteId = "site-1",
                dlpThresholdMb = 42,
                darkTheme = true,
                flagSecureEnabled = false,
                biometricLockEnabled = true,
                networkProfiles = listOf(prof1, prof2),
                activeProfileId = "prof-home",
                autoProfileSwitchEnabled = true,
                appMode = AppExperienceMode.IT_PRO,
                vpnMode = VpnInspectionMode.DNS_GUARD
            )

            val legacyFile = File(tmpDir, "sentinel_state_v2.json")
            legacyFile.writeText(testJson.encodeToString(legacyJsonObj), Charsets.UTF_8)

            val store = InMemorySentinelStateStore()
            val result = LegacyJsonMigrator.migrateIfNeeded(legacyFile, store)
            assertTrue("Expected Migrated result, got $result", result is LegacyJsonMigrator.MigrationResult.Migrated)

            assertFalse("Original sentinel_state_v2.json must be renamed away after commit", legacyFile.exists())
            val migratedFile = File(tmpDir, "sentinel_state_v2.json.migrated")
            assertTrue("Renamed sentinel_state_v2.json.migrated must exist", migratedFile.exists())

            val counts = store.rowCounts()
            assertEquals(2, counts.profiles)
            assertEquals(3, counts.devices)
            assertEquals(3, counts.alerts)
            assertEquals(2, counts.firewallRules)
            assertEquals(2, counts.configBackups)
            assertEquals(2, counts.aiMessages)
            assertEquals(1, counts.slaSamples)

            val loaded = store.loadSnapshot()
            assertEquals("prof-home", loaded.globalPrefs.activeProfileId)
            assertEquals("site-1", loaded.globalPrefs.activeSiteId)
            assertEquals(1, loaded.globalPrefs.sites.size)
            assertEquals(42, loaded.globalPrefs.dlpThresholdMb)
            assertTrue(loaded.globalPrefs.darkTheme)
            assertFalse(loaded.globalPrefs.flagSecureEnabled)
            assertTrue(loaded.globalPrefs.biometricLockEnabled)
            assertEquals(AppExperienceMode.IT_PRO, loaded.globalPrefs.appMode)
            assertEquals(VpnInspectionMode.DNS_GUARD, loaded.globalPrefs.vpnMode)
            assertEquals(VpnInspectionMode.DNS_GUARD, loaded.globalPrefs.lastActiveVpnMode)

            // Also verify SentinelRepository hydrates cleanly from store without losing legacy values
            val repo = SentinelRepository(
                stateDir = tmpDir,
                vault = CredentialVault(vaultDirProvider = { vaultDir }, keyProvider = FakeVaultKeyProvider()),
                stateStore = store,
                fastPrefs = InMemoryFastPrefs()
            )
            repo.awaitHydratedSync()
            assertTrue(repo.isHydrated.value)
            assertEquals(2, repo.networkProfiles.value.size)
            assertEquals("prof-home", repo.activeProfileId.value)
            assertEquals(2, repo.devices.value.size)
            assertEquals(1, repo.alerts.value.size)
            assertEquals(2, repo.rules.value.size)
            assertEquals(AppExperienceMode.IT_PRO, repo.appMode.value)
            assertEquals(VpnInspectionMode.DNS_GUARD, repo.lastActiveVpnMode.value)
            assertEquals(5, repo.playbooks.value.size)
            assertEquals(2, repo.playbooks.value.count { it.enabled })
            assertEquals(3, repo.playbooks.value.count { !it.enabled })
        } finally {
            tmpDir.deleteRecursively()
            vaultDir.deleteRecursively()
        }
    }

    @Test
    fun corruptLegacyJsonRecoversSafelyWithoutCrashingOrDeletingFile() {
        val tmpDir = Files.createTempDirectory("ns_v3_corrupt_").toFile()
        val vaultDir = Files.createTempDirectory("ns_v3_vault_corrupt_").toFile()
        try {
            val legacyFile = File(tmpDir, "sentinel_state_v2.json")
            val corruptPayload = """{"darkTheme":true,"networkProfiles":[{"id":"prof-1","name":"Truncated"""
            legacyFile.writeText(corruptPayload, Charsets.UTF_8)

            val store = InMemorySentinelStateStore()
            val res = LegacyJsonMigrator.migrateIfNeeded(legacyFile, store)
            assertTrue("Corrupt JSON must return CorruptOrFailed gracefully: $res", res is LegacyJsonMigrator.MigrationResult.CorruptOrFailed)
            assertTrue("Corrupt file MUST remain intact for forensics", legacyFile.exists())
            assertEquals("Corrupt file bytes must not be modified or truncated", corruptPayload, legacyFile.readText(Charsets.UTF_8))
            assertFalse("Corrupt file must NOT be renamed to .migrated", File(tmpDir, "sentinel_state_v2.json.migrated").exists())

            val repo = SentinelRepository(
                stateDir = tmpDir,
                vault = CredentialVault(vaultDirProvider = { vaultDir }, keyProvider = FakeVaultKeyProvider()),
                stateStore = store,
                fastPrefs = InMemoryFastPrefs()
            )
            // Synchronous frame-0 default before hydration finishes
            assertTrue("flagSecureEnabled must default to true synchronously on frame 0", repo.flagSecureEnabled.value)
            assertFalse("autoBlockFleetIocs must default to false", repo.autoBlockFleetIocs.value)

            repo.awaitHydratedSync()
            assertTrue(repo.isHydrated.value)
            assertTrue("flagSecureEnabled must stay true after corrupt JSON recovery", repo.flagSecureEnabled.value)
            assertTrue("Corrupt file must still exist after repo boot", legacyFile.exists())
            assertFalse("Corrupt file must still NOT be renamed to .migrated", File(tmpDir, "sentinel_state_v2.json.migrated").exists())

            // Offline boot after corrupt legacy JSON must seed fallback default profile + 2-ON/3-OFF playbooks + warning marker
            assertEquals(1, repo.networkProfiles.value.size)
            assertEquals(SentinelRepository.DEFAULT_RECOVERY_PROFILE_ID, repo.activeProfileId.value)
            assertEquals(5, repo.playbooks.value.size)
            assertEquals(2, repo.playbooks.value.count { it.enabled })
            assertEquals(3, repo.playbooks.value.count { !it.enabled })
            assertTrue("Fallback rules must stay active on offline boot", repo.rules.value.isNotEmpty())
            assertNotNull("Corrupt migration warning must be surfaced in StateFlow", repo.legacyMigrationWarning.value)
            assertTrue("Recovery alert must be visible in active profile", repo.alerts.value.any { it.id == "alert-legacy-corrupt-recovery" })

            repo.flushPersistenceSync()
            val persistedSnap = store.loadSnapshot()
            assertNotNull(
                "Corrupt warning marker must persist in kv_meta",
                persistedSnap.kvMeta[SentinelRepository.META_LEGACY_V2_CORRUPT_WARNING]
            )
            assertNull(
                "Corrupt recovery must NOT set legacy_v2_migrated=true",
                store.getMeta(LegacyJsonMigrator.META_LEGACY_V2_MIGRATED)
            )

            // Rebooting on the same store retains fallback default profile, warning, and untouched corrupt file
            val repoReboot = SentinelRepository(
                stateDir = tmpDir,
                vault = CredentialVault(vaultDirProvider = { vaultDir }, keyProvider = FakeVaultKeyProvider()),
                stateStore = store,
                fastPrefs = InMemoryFastPrefs()
            )
            repoReboot.awaitHydratedSync()
            assertEquals(SentinelRepository.DEFAULT_RECOVERY_PROFILE_ID, repoReboot.activeProfileId.value)
            assertNotNull(repoReboot.legacyMigrationWarning.value)
            assertEquals(corruptPayload, legacyFile.readText(Charsets.UTF_8))

            // Creating/activating another profile works cleanly after corrupt recovery
            val recovered = repoReboot.createNewProfile("Mạng khôi phục", bindCurrentNetwork = false)
            assertEquals(recovered.id, repoReboot.activeProfileId.value)
            assertEquals(5, repoReboot.playbooks.value.size)
            assertTrue(repoReboot.rules.value.isNotEmpty())
        } finally {
            tmpDir.deleteRecursively()
            vaultDir.deleteRecursively()
        }
    }

    @Test
    fun aiHubConfigMigratesLegacySingleProviderLosslessly() {
        val vaultDir = Files.createTempDirectory("ns_v3_aihub_").toFile()
        try {
            val kp = FakeVaultKeyProvider()
            val vault = CredentialVault(vaultDirProvider = { vaultDir }, keyProvider = kp)

            val legacy = AiProviderConfig(
                baseUrl = "https://custom-llm.internal.vn/v1",
                apiKey = "sk-legacy-secret-999",
                selectedModel = "deepseek-r1-70b",
                availableModels = listOf("deepseek-r1-70b", "gpt-4o"),
                lastTestedMs = 1_760_000_000_000L,
                lastTestStatus = "OK"
            )
            assertTrue(vault.saveAiProvider(legacy))

            // 1. Direct pure helper check
            val helperMigrated = AiHubMigrationHelper.migrateFromLegacy(legacy)
            assertTrue(helperMigrated.slots.isNotEmpty())
            assertEquals(helperMigrated.slots[0].id, helperMigrated.activeSlotId)
            assertEquals("https://custom-llm.internal.vn/v1", helperMigrated.slots[0].baseUrl)
            assertEquals("sk-legacy-secret-999", helperMigrated.slots[0].apiKey)
            assertEquals("deepseek-r1-70b", helperMigrated.slots[0].model)
            assertTrue(helperMigrated.autoFailoverEnabled)

            val slotUrls = helperMigrated.slots.map { it.baseUrl.lowercase() }
            assertTrue("Must include NobiHome preset", slotUrls.any { it.contains("nobihome.vn") })
            assertTrue("Must include Gemini preset", slotUrls.any { it.contains("generativelanguage.googleapis.com") })
            assertTrue("Must include OpenAI preset", slotUrls.any { it.contains("api.openai.com") })
            assertTrue("Must include Anthropic Claude preset", slotUrls.any { it.contains("api.anthropic.com") } &&
                helperMigrated.slots.any { it.dialect == AiDialect.ANTHROPIC_NATIVE })
            assertTrue("Must include OpenRouter preset", slotUrls.any { it.contains("openrouter.ai") })
            assertTrue("Must include Groq preset", slotUrls.any { it.contains("api.groq.com") })

            // Redaction check in toString()
            assertFalse("AiProviderSlot.toString must redact apiKey", helperMigrated.slots[0].toString().contains("sk-legacy-secret-999"))
            assertFalse("AiHubConfig.toString must redact apiKey", helperMigrated.toString().contains("sk-legacy-secret-999"))

            // 2. Vault auto-migration from ai-provider.enc -> ai-hub.enc + mirror back on save
            val loadedHub = vault.loadAiHubConfig()
            assertEquals("https://custom-llm.internal.vn/v1", loadedHub.slots[0].baseUrl)
            assertEquals("sk-legacy-secret-999", loadedHub.slots[0].apiKey)
            assertEquals("deepseek-r1-70b", loadedHub.slots[0].model)

            val anthropicSlot = loadedHub.slots.first { it.dialect == AiDialect.ANTHROPIC_NATIVE }
            val updatedHub = loadedHub.copy(
                activeSlotId = anthropicSlot.id,
                slots = loadedHub.slots.map {
                    if (it.id == anthropicSlot.id) it.copy(apiKey = "sk-ant-secret-777", model = "claude-sonnet-4-20250514") else it
                }
            )
            assertTrue(vault.saveAiHubConfig(updatedHub))

            val reloadedHub = vault.loadAiHubConfig()
            assertEquals(anthropicSlot.id, reloadedHub.activeSlotId)
            assertEquals("sk-ant-secret-777", reloadedHub.slots.first { it.id == anthropicSlot.id }.apiKey)

            // Backward-compatible mirror into ai-provider.enc
            val mirroredLegacy = vault.loadAiProvider()
            assertEquals(anthropicSlot.baseUrl, mirroredLegacy.baseUrl)
            assertEquals("sk-ant-secret-777", mirroredLegacy.apiKey)
            assertEquals("claude-sonnet-4-20250514", mirroredLegacy.selectedModel)
        } finally {
            vaultDir.deleteRecursively()
        }
    }

    @Test
    fun sshAndTlsPinsIsolateByProfileIdForSameGatewayIp() {
        val vaultDir = Files.createTempDirectory("ns_v3_pins_").toFile()
        try {
            val kp = FakeVaultKeyProvider()
            val vault = CredentialVault(vaultDirProvider = { vaultDir }, keyProvider = kp)

            val sshPinA = SshKnownHostPin(
                networkProfileId = "profileA",
                targetKey = "192.168.1.1:22",
                keyType = "ssh-ed25519",
                sha256Fingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                firstSeenMs = 1_000L,
                lastVerifiedMs = 2_000L
            )
            val sshPinB = SshKnownHostPin(
                networkProfileId = "profileB",
                targetKey = "192.168.1.1:22",
                keyType = "ssh-ed25519",
                sha256Fingerprint = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
                firstSeenMs = 3_000L,
                lastVerifiedMs = 4_000L
            )
            val tlsPinA = LanTlsCertPin(
                networkProfileId = "profileA",
                targetKey = "192.168.1.1:443",
                sha256Fingerprint = "a".repeat(64),
                subjectCn = "router-home.local",
                issuerCn = "router-home.local",
                firstSeenMs = 1_000L
            )
            val tlsPinB = LanTlsCertPin(
                networkProfileId = "profileB",
                targetKey = "192.168.1.1:443",
                sha256Fingerprint = "b".repeat(64),
                subjectCn = "router-office.local",
                issuerCn = "router-office.local",
                firstSeenMs = 3_000L
            )

            vault.saveSshHostPin(sshPinA)
            vault.saveSshHostPin(sshPinB)
            vault.saveLanTlsPin(tlsPinA)
            vault.saveLanTlsPin(tlsPinB)

            // Re-instantiate vault against same dir & key provider to prove encrypted persistence round-trip
            val vaultReloaded = CredentialVault(vaultDirProvider = { vaultDir }, keyProvider = kp)
            assertEquals(sshPinA, vaultReloaded.getSshHostPin("profileA", "192.168.1.1:22"))
            assertEquals(sshPinB, vaultReloaded.getSshHostPin("profileB", "192.168.1.1:22"))
            assertNull(vaultReloaded.getSshHostPin("profileC", "192.168.1.1:22"))

            assertEquals(tlsPinA, vaultReloaded.getLanTlsPin("profileA", "192.168.1.1:443"))
            assertEquals(tlsPinB, vaultReloaded.getLanTlsPin("profileB", "192.168.1.1:443"))
            assertNull(vaultReloaded.getLanTlsPin("profileC", "192.168.1.1:443"))

            val (listSshA, listTlsA) = vaultReloaded.listPinsForProfile("profileA")
            assertEquals(listOf(sshPinA), listSshA)
            assertEquals(listOf(tlsPinA), listTlsA)

            // Clearing profileA MUST leave profileB pins untouched
            vaultReloaded.clearSshHostPin("profileA", "192.168.1.1:22")
            vaultReloaded.clearLanTlsPin("profileA", "192.168.1.1:443")
            assertNull(vaultReloaded.getSshHostPin("profileA", "192.168.1.1:22"))
            assertNull(vaultReloaded.getLanTlsPin("profileA", "192.168.1.1:443"))
            assertEquals(sshPinB, vaultReloaded.getSshHostPin("profileB", "192.168.1.1:22"))
            assertEquals(tlsPinB, vaultReloaded.getLanTlsPin("profileB", "192.168.1.1:443"))
        } finally {
            vaultDir.deleteRecursively()
        }
    }

    @Test
    fun reconcileVpsRulesUpdatesAndDeletesOnlyVpsOriginNeverLocal() {
        val stateDir = Files.createTempDirectory("ns_v3_vps_").toFile()
        val vaultDir = Files.createTempDirectory("ns_v3_vps_vault_").toFile()
        try {
            val store = InMemorySentinelStateStore()
            val repo = SentinelRepository(
                stateDir = stateDir,
                vault = CredentialVault(vaultDirProvider = { vaultDir }, keyProvider = FakeVaultKeyProvider()),
                stateStore = store,
                fastPrefs = InMemoryFastPrefs()
            )
            repo.awaitHydratedSync()
            repo.createNewProfile("Test Site", bindCurrentNetwork = false)

            assertTrue(repo.addFirewallRule(RuleType.BLOCK_IP, "198.51.100.44", "Local manual rule"))
            assertTrue(repo.addFirewallRule(RuleType.ALLOW_DOMAIN, "safe.company.vn", "Local whitelist"))

            // Initial VPS sync with 2 rules
            val vps1 = FirewallRule(
                id = "vps-pol-1",
                type = RuleType.BLOCK_DOMAIN,
                value = "*.c2-alpha.example",
                enabled = true,
                description = "VPS C2 alpha",
                origin = "VPS",
                remotePolicyId = "pol-1"
            )
            val vps2 = FirewallRule(
                id = "vps-pol-2",
                type = RuleType.BLOCK_IP,
                value = "203.0.113.0/24",
                enabled = true,
                description = "VPS scanner net",
                origin = "VPS",
                remotePolicyId = "pol-2"
            )
            repo.reconcileVpsRules(listOf(vps1, vps2))

            assertTrue(repo.rules.value.any { it.value == "*.c2-alpha.example" && it.origin == "VPS" })
            assertTrue(repo.rules.value.any { it.value == "203.0.113.0/24" && it.origin == "VPS" })
            assertTrue(repo.rules.value.any { it.value == "198.51.100.44" && it.origin == "LOCAL" })
            assertTrue(repo.rules.value.any { it.value == "safe.company.vn" && it.origin == "LOCAL" })

            // Toggle vps-pol-1 -> disabled, delete vps-pol-2, add vps-pol-3 (ALLOW_IP)
            val vps1Toggled = vps1.copy(enabled = false, description = "VPS C2 alpha paused")
            val vps3 = FirewallRule(
                id = "vps-pol-3",
                type = RuleType.ALLOW_IP,
                value = "1.1.1.1",
                enabled = true,
                description = "Cloudflare DNS allow",
                origin = "VPS",
                remotePolicyId = "pol-3"
            )
            repo.reconcileVpsRules(listOf(vps1Toggled, vps3))

            val after = repo.rules.value
            val pol1Now = after.firstOrNull { it.remotePolicyId == "pol-1" }
            assertNotNull(pol1Now)
            assertFalse("Toggled VPS rule must reflect enabled=false", pol1Now!!.enabled)
            assertNull("Removed VPS policy pol-2 must be deleted", after.firstOrNull { it.remotePolicyId == "pol-2" })
            assertNotNull("New VPS ALLOW_IP policy pol-3 must be added", after.firstOrNull { it.remotePolicyId == "pol-3" })

            // Local rules MUST remain completely untouched
            assertTrue(after.any { it.value == "198.51.100.44" && it.origin == "LOCAL" && it.enabled })
            assertTrue(after.any { it.value == "safe.company.vn" && it.origin == "LOCAL" && it.enabled })
            assertTrue("Default rules must remain LOCAL", after.any { it.id == "rule-telnet-23" && it.origin == "LOCAL" })

            // Enforce 500-rule cap (MAX_CUSTOM_RULES = 500) without dropping LOCAL rules
            val localCountBefore = after.count { it.origin != "VPS" }
            val overflowVps = (1..520).map { i ->
                FirewallRule(
                    id = "vps-bulk-$i",
                    type = RuleType.BLOCK_IP,
                    value = "45.${(i / 250) + 1}.${(i % 250) + 1}.10",
                    enabled = true,
                    description = "Bulk $i",
                    origin = "VPS",
                    remotePolicyId = "bulk-$i"
                )
            }
            repo.reconcileVpsRules(overflowVps)
            assertEquals(SentinelRepository.MAX_CUSTOM_RULES, 500)
            assertEquals(500, repo.rules.value.size)
            assertEquals("ALL local rules must survive 500-rule cap!", localCountBefore, repo.rules.value.count { it.origin != "VPS" })
        } finally {
            stateDir.deleteRecursively()
            vaultDir.deleteRecursively()
        }
    }

    @Test
    fun fastRuleHitAccumulatorBatchesWithoutContention() {
        val stateDir = Files.createTempDirectory("ns_v3_hits_").toFile()
        val vaultDir = Files.createTempDirectory("ns_v3_hits_vault_").toFile()
        try {
            val repo = SentinelRepository(
                stateDir = stateDir,
                vault = CredentialVault(vaultDirProvider = { vaultDir }, keyProvider = FakeVaultKeyProvider()),
                stateStore = InMemorySentinelStateStore(),
                fastPrefs = InMemoryFastPrefs()
            )
            repo.awaitHydratedSync()
            val targetRuleId = repo.rules.value.first().id

            val threads = 8
            val perThread = 250 // 8 * 250 = 2,000 hits
            val pool = Executors.newFixedThreadPool(threads)
            val startGate = CountDownLatch(1)
            try {
                val futures = (0 until threads).map {
                    pool.submit(Callable {
                        startGate.await(3, TimeUnit.SECONDS)
                        repeat(perThread) {
                            repo.incrementRuleHitFast(targetRuleId)
                        }
                    })
                }
                startGate.countDown()
                futures.forEach { it.get(10, TimeUnit.SECONDS) }
            } finally {
                pool.shutdownNow()
            }

            repo.flushRuleHitsNow()
            val updated = repo.rules.value.first { it.id == targetRuleId }
            assertEquals("All 2,000 concurrent incrementRuleHitFast calls must converge cleanly", 2000L, updated.hitCount)

            // Verify legacy incrementRuleHit delegates cleanly too
            repo.incrementRuleHit(targetRuleId)
            repo.flushRuleHitsNow()
            assertEquals(2001L, repo.rules.value.first { it.id == targetRuleId }.hitCount)

            // Verify lock-free recordPacketFast + recordPacket delegation + urgent flush
            repo.clearPackets()
            repeat(5) { i ->
                repo.recordPacketFast(
                    PacketRecord(
                        id = repo.nextPacketId(),
                        srcIp = "10.215.0.1",
                        srcPort = 40000 + i,
                        dstIp = "1.1.1.1",
                        dstPort = 443,
                        sizeBytes = 128,
                        ja4Fingerprint = "t13d1516h2_8daaf6152771_b0da82dd1658"
                    )
                )
            }
            repo.recordPacket(
                PacketRecord(
                    id = repo.nextPacketId(),
                    srcIp = "10.215.0.1",
                    srcPort = 40099,
                    dstIp = "185.220.1.1",
                    dstPort = 23,
                    sizeBytes = 64,
                    action = PacketAction.BLOCKED,
                    risk = RiskLevel.HIGH
                )
            )
            assertEquals(6L, repo.totalPacketsInspected.value)
            assertEquals(1L, repo.totalPacketsBlocked.value)
            assertEquals(6, repo.packets.value.size)
        } finally {
            stateDir.deleteRecursively()
            vaultDir.deleteRecursively()
        }
    }

    @Test
    fun perProfileV3StateRoundTripsThroughStateStoreAndFastPrefs() {
        val stateDir = Files.createTempDirectory("ns_v3_rt_").toFile()
        val vaultDir = Files.createTempDirectory("ns_v3_rt_vault_").toFile()
        try {
            val store = InMemorySentinelStateStore()
            val fastPrefs = FileFastPrefs(File(stateDir, "sentinel_fast_prefs.properties"))
            val kp = FakeVaultKeyProvider()

            val repo1 = SentinelRepository(
                stateDir = stateDir,
                vault = CredentialVault(vaultDirProvider = { vaultDir }, keyProvider = kp),
                stateStore = store,
                fastPrefs = fastPrefs
            )
            repo1.awaitHydratedSync()
            val prof = repo1.createNewProfile("Site Alpha", bindCurrentNetwork = false)
            repo1.setFlagSecure(false)
            repo1.setVpnMode(VpnInspectionMode.DNS_GUARD)
            repo1.setAutoBlockFleetIocs(true)
            repo1.setShieldPackEnabled(ShieldPackId.MALWARE_C2, true)
            repo1.setPlaybookEnabled("pb-rogue-off-hours", true)
            repo1.updateDomainStats(
                listOf(DomainTrafficStat(domain = "api.example.com", queryCount = 5L, bytesOut = 1024L, bytesIn = 4096L))
            )
            repo1.updateProfileBaseline(
                ProfileBaseline(
                    profileId = prof.id,
                    wanGatewayRtt = RunningStat(count = 12L, mean = 3.2, m2 = 1.4, ewma = 3.1),
                    updatedAtMs = 1_760_000_010_000L
                )
            )
            repo1.recordPlaybookRun(
                PlaybookRunRecord(
                    id = "run-1",
                    playbookId = "pb-rogue-off-hours",
                    profileId = prof.id,
                    timestampMs = 1_760_000_020_000L,
                    triggerSummary = "Rogue MAC off hours",
                    actionTaken = "TEMP_DPI_QUARANTINE_TTL"
                )
            )
            repo1.flushPersistenceSync()

            // Cold-start second repository: frame-0 fast prefs readable synchronously before hydration!
            val repo2 = SentinelRepository(
                stateDir = stateDir,
                vault = CredentialVault(vaultDirProvider = { vaultDir }, keyProvider = kp),
                stateStore = store,
                fastPrefs = fastPrefs
            )
            assertFalse("flagSecureEnabled=false must be available synchronously on frame 0", repo2.flagSecureEnabled.value)
            assertEquals(VpnInspectionMode.DNS_GUARD, repo2.lastActiveVpnMode.value)
            assertTrue(repo2.autoBlockFleetIocs.value)

            repo2.awaitHydratedSync()
            assertEquals(prof.id, repo2.activeProfileId.value)
            assertEquals(setOf(ShieldPackId.MALWARE_C2), repo2.activeShieldPacks.value)
            assertTrue(repo2.playbooks.value.first { it.id == "pb-rogue-off-hours" }.enabled)
            assertEquals(1, repo2.playbookRuns.value.size)
            assertEquals(12L, repo2.profileBaseline.value?.wanGatewayRtt?.count)
            assertEquals(1, repo2.domainStats.value.size)
        } finally {
            stateDir.deleteRecursively()
            vaultDir.deleteRecursively()
        }
    }

    @Test
    fun schemaSqlHasAll12TablesWalPragmasAndFailClosedSafetyModels() {
        assertEquals(
            setOf(
                "profiles", "devices", "alerts", "firewall_rules",
                "config_backups", "ai_messages", "sla_samples", "baselines",
                "playbooks", "playbook_runs", "domain_stats",
                "ai_auto_actions", "ai_proposals", "kv_meta"
            ),
            SentinelSchemaSql.TABLE_NAMES
        )
        assertTrue(SentinelSchemaSql.PRAGMA_JOURNAL_MODE_WAL.contains("WAL", ignoreCase = true))
        assertTrue(SentinelSchemaSql.PRAGMA_SYNCHRONOUS_NORMAL.contains("NORMAL", ignoreCase = true))
        assertTrue(SentinelSchemaSql.PRAGMA_FOREIGN_KEYS_ON.contains("ON", ignoreCase = true))

        // PlaybookActionType MUST ONLY represent safe/moderate reversible actions
        assertEquals(
            setOf(
                PlaybookActionType.TEMP_DPI_QUARANTINE_TTL,
                PlaybookActionType.TIMED_PCAP_60S,
                PlaybookActionType.TARGETED_DEEP_AUDIT,
                PlaybookActionType.SHIELD_PACK_ENABLE,
                PlaybookActionType.NOTIFY_HIGH_PRIORITY
            ),
            PlaybookActionType.entries.toSet()
        )
        assertEquals(3, ConsumerNavTab.entries.size)
        assertEquals(
            listOf(ConsumerNavTab.HOME, ConsumerNavTab.DEVICES, ConsumerNavTab.SETTINGS),
            ConsumerNavTab.entries
        )
    }

    @Test
    fun preHydrationUpdateLocalNetworkAndFastPrefPreserveMigratedProfilesAndPrefs() {
        val stateDir = Files.createTempDirectory("ns_v3_prehyd_").toFile()
        val vaultDir = Files.createTempDirectory("ns_v3_prehyd_vault_").toFile()
        try {
            val profHome = NetworkProfile(
                id = "prof-home",
                name = "Home Fiber",
                transportType = "WI-FI",
                networkKey = "wifi|homefiber|192.168.1.0/24|192.168.1.1",
                ssid = "HomeFiber",
                bssid = "AA:BB:CC:11:22:33",
                subnetCidr = "192.168.1.0/24",
                gatewayIp = "192.168.1.1",
                devices = listOf(
                    NetworkDevice(ip = "192.168.1.99", mac = "00:11:22:33:44:55", vendor = "Synology")
                ),
                localFirewallRules = listOf(
                    FirewallRule(id = "loc-home", type = RuleType.BLOCK_IP, value = "192.168.1.99", description = "Local NAS rule", profileId = "prof-home")
                )
            )
            val profOffice = NetworkProfile(
                id = "prof-office",
                name = "Office",
                transportType = "WI-FI",
                networkKey = "wifi|office|10.50.0.0/24|10.50.0.1",
                ssid = "Office_5G",
                gatewayIp = "10.50.0.1"
            )
            val legacyState = LegacyPersistedStateV2(
                rules = listOf(
                    FirewallRule(id = "glob-1", type = RuleType.BLOCK_DOMAIN, value = "*.bad-c2.example", description = "Global C2")
                ),
                sites = listOf(
                    CompanySiteProfile(id = "site-hq", name = "HQ", expectedSsid = "Office_5G", expectedGatewayIp = "10.50.0.1")
                ),
                activeSiteId = "site-hq",
                dlpThresholdMb = 77,
                darkTheme = false,
                flagSecureEnabled = false,
                networkProfiles = listOf(profHome, profOffice),
                activeProfileId = "prof-home",
                autoProfileSwitchEnabled = true,
                appMode = AppExperienceMode.IT_PRO,
                vpnMode = VpnInspectionMode.DNS_GUARD
            )
            val legacyFile = File(stateDir, "sentinel_state_v2.json")
            legacyFile.writeText(testJson.encodeToString(legacyState), Charsets.UTF_8)

            val backingStore = InMemorySentinelStateStore()
            val fastPrefsFile = File(stateDir, "sentinel_fast_prefs.properties")
            val fastPrefs = FileFastPrefs(fastPrefsFile)
            val kp = FakeVaultKeyProvider()

            // Gate hydration inside loadSnapshot() so caller races pre-hydration after migration ran
            val hydrationInFlightLatch = CountDownLatch(1)
            val releaseHydrationLatch = CountDownLatch(1)
            val gatedStore = object : SentinelStateStore by backingStore {
                override fun loadSnapshot(): SentinelStateSnapshot {
                    hydrationInFlightLatch.countDown()
                    releaseHydrationLatch.await(5, TimeUnit.SECONDS)
                    return backingStore.loadSnapshot()
                }
            }

            val repo = SentinelRepository(
                stateDir = stateDir,
                vault = CredentialVault(vaultDirProvider = { vaultDir }, keyProvider = kp),
                stateStore = gatedStore,
                fastPrefs = fastPrefs
            )
            assertTrue("Hydration background coroutine must start promptly", hydrationInFlightLatch.await(5, TimeUnit.SECONDS))

            // 1. Pre-hydration fast-pref toggle creates sentinel_fast_prefs.properties mid-hydration
            repo.setDarkTheme(true)
            assertTrue("sentinel_fast_prefs.properties now exists mid-hydration", fastPrefsFile.exists())
            assertTrue(repo.darkTheme.value)

            // 2. Concurrent updateLocalNetwork() before hydration finishes must wait rather than overwrite DB!
            val executor = Executors.newSingleThreadExecutor()
            try {
                val snap = LocalNetworkSnapshot(
                    isConnected = true,
                    transportType = "WI-FI",
                    wifiSsid = "HomeFiber",
                    wifiBssid = "AA:BB:CC:11:22:33",
                    subnetCidr = "192.168.1.0/24",
                    gatewayIp = "192.168.1.1",
                    localIp = "192.168.1.40"
                )
                val networkUpdateFuture = executor.submit(Callable { repo.updateLocalNetwork(snap) })
                Thread.sleep(80)
                assertFalse("Pre-hydration updateLocalNetwork must block until hydration finishes", networkUpdateFuture.isDone)
                assertEquals(0, backingStore.loadSnapshot().profiles.count { it.id != "prof-home" && it.id != "prof-office" })

                releaseHydrationLatch.countDown()
                networkUpdateFuture.get(5, TimeUnit.SECONDS)
                repo.awaitHydratedSync()
                repo.flushPersistenceSync()
            } finally {
                executor.shutdownNow()
            }

            // Verify ZERO data loss across migrated profiles, rules, devices, sites & non-dirty prefs
            assertEquals(2, repo.networkProfiles.value.size)
            assertEquals("prof-home", repo.activeProfileId.value)
            assertTrue(repo.devices.value.any { it.ip == "192.168.1.99" })
            assertTrue(repo.rules.value.any { it.id == "glob-1" })
            assertTrue(repo.rules.value.any { it.id == "loc-home" })
            assertTrue(repo.sites.value.any { it.id == "site-hq" })
            assertEquals(77, repo.dlpThresholdMb.value)

            // Non-dirty migrated prefs MUST be restored even though setDarkTheme created sentinel_fast_prefs mid-hydration!
            assertFalse("Non-dirty flagSecureEnabled=false must survive pre-hydration darkTheme write", repo.flagSecureEnabled.value)
            assertEquals(AppExperienceMode.IT_PRO, repo.appMode.value)
            assertEquals(VpnInspectionMode.DNS_GUARD, repo.vpnMode.value)
            // Dirty pre-hydration user choice MUST stick AND persist to SQLite!
            assertTrue("Dirty pre-hydration darkTheme=true must be preserved", repo.darkTheme.value)

            val savedSnap = backingStore.loadSnapshot()
            assertEquals(2, savedSnap.profiles.size)
            assertTrue(savedSnap.globalPrefs.darkTheme)
            assertFalse(savedSnap.globalPrefs.flagSecureEnabled)
            assertEquals(AppExperienceMode.IT_PRO, savedSnap.globalPrefs.appMode)
            assertEquals(1, savedSnap.globalPrefs.sites.size)

            // Boot 2 (hadFastPrefsAtInit == true): pre-hydration setDarkTheme(false) must STILL persist back to SQLite!
            val boot2InFlight = CountDownLatch(1)
            val boot2Release = CountDownLatch(1)
            val boot2Store = object : SentinelStateStore by backingStore {
                override fun loadSnapshot(): SentinelStateSnapshot {
                    boot2InFlight.countDown()
                    boot2Release.await(5, TimeUnit.SECONDS)
                    return backingStore.loadSnapshot()
                }
            }
            val repo2 = SentinelRepository(
                stateDir = stateDir,
                vault = CredentialVault(vaultDirProvider = { vaultDir }, keyProvider = kp),
                stateStore = boot2Store,
                fastPrefs = FileFastPrefs(fastPrefsFile)
            )
            assertTrue(boot2InFlight.await(5, TimeUnit.SECONDS))
            repo2.setDarkTheme(false)
            boot2Release.countDown()
            repo2.awaitHydratedSync()
            repo2.flushPersistenceSync()
            assertFalse(repo2.darkTheme.value)
            assertFalse("Boot 2 dirty fast pref must persist back to SQLite after hydration", backingStore.loadSnapshot().globalPrefs.darkTheme)
            assertEquals(2, backingStore.rowCounts().profiles)
        } finally {
            stateDir.deleteRecursively()
            vaultDir.deleteRecursively()
        }
    }

    @Test
    fun updateAiConfigPersistsAiHubEncAcrossReload() {
        val stateDir = Files.createTempDirectory("ns_v3_aicfg_").toFile()
        val vaultDir = Files.createTempDirectory("ns_v3_aicfg_vault_").toFile()
        try {
            val kp = FakeVaultKeyProvider()
            val store = InMemorySentinelStateStore()
            val vault1 = CredentialVault(vaultDirProvider = { vaultDir }, keyProvider = kp)
            // Pre-populate legacy ai-provider.enc so repo1's loadAiHubConfig() auto-creates ai-hub.enc
            assertTrue(
                vault1.saveAiProvider(
                    AiProviderConfig(
                        baseUrl = "https://api.openai.com/v1",
                        apiKey = "sk-initial-key",
                        selectedModel = "gpt-4o-mini"
                    )
                )
            )
            val repo1 = SentinelRepository(
                stateDir = stateDir,
                vault = vault1,
                stateStore = store,
                fastPrefs = InMemoryFastPrefs()
            )
            repo1.awaitHydratedSync()
            assertTrue("ai-hub.enc should exist after first v3 load", File(vaultDir, CredentialVault.FILE_AI_HUB).exists())

            val updatedCfg = AiProviderConfig(
                baseUrl = "https://openrouter.ai/api/v1",
                apiKey = "sk-or-updated-999",
                selectedModel = "anthropic/claude-3.7-sonnet",
                availableModels = listOf("anthropic/claude-3.7-sonnet", "openai/gpt-4o"),
                lastTestedMs = 1_760_123_456_000L,
                lastTestStatus = "OK"
            )
            assertTrue(repo1.updateAiConfig(updatedCfg))

            // Reload fresh vault & repository to verify ai-hub.enc AND ai-provider.enc both persisted the update
            val vault2 = CredentialVault(vaultDirProvider = { vaultDir }, keyProvider = kp)
            val reloadedHub = vault2.loadAiHubConfig()
            val activeSlot = reloadedHub.slots.first { it.id == reloadedHub.activeSlotId }
            assertEquals("https://openrouter.ai/api/v1", activeSlot.baseUrl)
            assertEquals("sk-or-updated-999", activeSlot.apiKey)
            assertEquals("anthropic/claude-3.7-sonnet", activeSlot.model)

            val reloadedLegacy = vault2.loadAiProvider()
            assertEquals("sk-or-updated-999", reloadedLegacy.apiKey)
            assertEquals("OK", reloadedLegacy.lastTestStatus)
            assertEquals(2, reloadedLegacy.availableModels.size)

            val repo2 = SentinelRepository(
                stateDir = stateDir,
                vault = vault2,
                stateStore = store,
                fastPrefs = InMemoryFastPrefs()
            )
            repo2.awaitHydratedSync()
            val slotFromRepo2 = repo2.aiHubConfig.value.slots.first { it.id == repo2.aiHubConfig.value.activeSlotId }
            assertEquals("sk-or-updated-999", slotFromRepo2.apiKey)
            assertEquals("anthropic/claude-3.7-sonnet", slotFromRepo2.model)
        } finally {
            stateDir.deleteRecursively()
            vaultDir.deleteRecursively()
        }
    }

    @Test
    fun loadAiHubConfigResultPropagatesLegacyDecryptErrorAndBlocksShadowing() {
        val vaultDir = Files.createTempDirectory("ns_v3_lockerr_").toFile()
        try {
            val kp = FakeVaultKeyProvider()
            val vault = CredentialVault(vaultDirProvider = { vaultDir }, keyProvider = kp)
            assertTrue(
                vault.saveAiProvider(
                    AiProviderConfig(
                        baseUrl = "https://api.openai.com/v1",
                        apiKey = "sk-protected-secret",
                        selectedModel = "gpt-4o"
                    )
                )
            )
            val aiHubFile = File(vaultDir, CredentialVault.FILE_AI_HUB)
            assertFalse("ai-hub.enc must not exist yet", aiHubFile.exists())

            // Corrupt ai-provider.enc AES-GCM tag (or delete key) so decryption fails with DecryptError
            val aiFile = File(vaultDir, CredentialVault.FILE_AI)
            val tampered = aiFile.readBytes().also { bytes ->
                bytes[bytes.lastIndex] = (bytes[bytes.lastIndex].toInt() xor 0xFF).toByte()
            }
            aiFile.writeBytes(tampered)

            val hubRes = vault.loadAiHubConfigResult()
            assertTrue("Expected DecryptError propagated from ai-provider.enc, got $hubRes", hubRes is VaultLoadResult.DecryptError)
            assertTrue("ai-provider.enc must be marked locked", vault.isFileLocked(CredentialVault.FILE_AI))

            // Attempting to save empty defaults into ai-hub.enc MUST fail instead of shadowing locked ai-provider.enc
            val shadowSaved = vault.saveAiHubConfig(AiHubMigrationHelper.migrateFromLegacy(null))
            assertFalse("saveAiHubConfig must refuse creating ai-hub.enc while ai-provider.enc is locked", shadowSaved)
            assertFalse("ai-hub.enc must NOT be created while ai-provider.enc is DecryptError", aiHubFile.exists())
        } finally {
            vaultDir.deleteRecursively()
        }
    }

    @Test
    fun packetRingClearAndProfileSwitchDoNotLeakStaleFlushedPackets() {
        val stateDir = Files.createTempDirectory("ns_v3_pkt_").toFile()
        val vaultDir = Files.createTempDirectory("ns_v3_pkt_vault_").toFile()
        try {
            val repo = SentinelRepository(
                stateDir = stateDir,
                vault = CredentialVault(vaultDirProvider = { vaultDir }, keyProvider = FakeVaultKeyProvider()),
                stateStore = InMemorySentinelStateStore(),
                fastPrefs = InMemoryFastPrefs()
            )
            repo.awaitHydratedSync()
            val p1 = repo.createNewProfile("Net A", bindCurrentNetwork = false)
            val p2 = repo.createNewProfile("Net B", bindCurrentNetwork = false)
            assertNotNull(repo.switchToProfile(p1.id))
            val epoch1 = repo.currentProfileEpoch()

            // First normal packet emits immediately; second schedules delayed flushPendingPackets
            repo.recordPacketFast(
                PacketRecord(id = repo.nextPacketId(), srcIp = "10.0.0.1", srcPort = 41001, dstIp = "1.1.1.1", dstPort = 443, sizeBytes = 100),
                expectedEpoch = epoch1
            )
            repo.recordPacketFast(
                PacketRecord(id = repo.nextPacketId(), srcIp = "10.0.0.1", srcPort = 41002, dstIp = "8.8.8.8", dstPort = 443, sizeBytes = 200),
                expectedEpoch = epoch1
            )

            // Clear & switch to p2 before the 250ms delayed timer fires
            repo.clearPackets()
            assertTrue(repo.packets.value.isEmpty())
            repo.flushPendingPackets(expectedEpoch = epoch1, expectedClearSeq = 0L)
            assertTrue("Stale flush with old clearSeq must not repopulate cleared packets", repo.packets.value.isEmpty())

            // Re-enqueue pending buffered packet on p1, then switch to p2 before timer expires
            val epBeforeSwitch = repo.currentProfileEpoch()
            repo.recordPacketFast(
                PacketRecord(id = repo.nextPacketId(), srcIp = "10.0.0.2", srcPort = 41003, dstIp = "9.9.9.9", dstPort = 443, sizeBytes = 64),
                expectedEpoch = epBeforeSwitch
            )
            repo.recordPacketFast(
                PacketRecord(id = repo.nextPacketId(), srcIp = "10.0.0.2", srcPort = 41004, dstIp = "9.9.9.10", dstPort = 443, sizeBytes = 64),
                expectedEpoch = epBeforeSwitch
            )
            assertNotNull(repo.switchToProfile(p2.id))
            assertTrue("Switching profile must empty _packets immediately", repo.packets.value.isEmpty())

            // Attempt late packet from p1 and wait past 250ms timer
            repo.recordPacketFast(
                PacketRecord(id = repo.nextPacketId(), srcIp = "10.0.0.99", srcPort = 41005, dstIp = "4.4.4.4", dstPort = 443, sizeBytes = 50, action = PacketAction.BLOCKED),
                expectedEpoch = epBeforeSwitch
            )
            Thread.sleep(360)
            repo.flushPendingPackets(expectedEpoch = epBeforeSwitch)
            assertTrue("Old profile packets/flush MUST NOT leak into new profile", repo.packets.value.isEmpty())
            assertEquals(0L, repo.totalPacketsInspected.value)

            // Concurrent producer + clearPackets stress check maintains coherent ring/_packets state
            val epoch2 = repo.currentProfileEpoch()
            val pool = Executors.newFixedThreadPool(4)
            val gate = CountDownLatch(1)
            val errors = AtomicInteger(0)
            try {
                val tasks = (0 until 3).map { worker ->
                    pool.submit {
                        gate.await(3, TimeUnit.SECONDS)
                        repeat(150) { idx ->
                            val urgent = (idx % 10 == 0)
                            repo.recordPacketFast(
                                PacketRecord(
                                    id = repo.nextPacketId(),
                                    srcIp = "10.20.0.$worker",
                                    srcPort = 50000 + idx,
                                    dstIp = "1.1.1.1",
                                    dstPort = 443,
                                    sizeBytes = 128,
                                    action = if (urgent) PacketAction.BLOCKED else PacketAction.ALLOWED
                                ),
                                expectedEpoch = epoch2
                            )
                        }
                    }
                } + listOf(
                    pool.submit {
                        gate.await(3, TimeUnit.SECONDS)
                        repeat(25) {
                            repo.clearPackets()
                            Thread.sleep(2)
                        }
                    }
                )
                gate.countDown()
                tasks.forEach {
                    runCatching { it.get(10, TimeUnit.SECONDS) }.onFailure { errors.incrementAndGet() }
                }
            } finally {
                pool.shutdownNow()
            }
            assertEquals(0, errors.get())
            repo.clearPackets()
            Thread.sleep(320)
            assertTrue("Final clear after concurrent stress must stay empty", repo.packets.value.isEmpty())
        } finally {
            stateDir.deleteRecursively()
            vaultDir.deleteRecursively()
        }
    }

    @Test
    fun domainStatsPersistThroughStateStoreAndVpnStopWithoutOtherMutations() {
        val stateDir = Files.createTempDirectory("ns_v3_dom_").toFile()
        val vaultDir = Files.createTempDirectory("ns_v3_dom_vault_").toFile()
        try {
            val backingStore = InMemorySentinelStateStore()
            val saveDomainStatsCalls = AtomicInteger(0)
            val trackingStore = object : SentinelStateStore by backingStore {
                override fun saveDomainStats(profileId: String, stats: List<DomainTrafficStat>) {
                    saveDomainStatsCalls.incrementAndGet()
                    backingStore.saveDomainStats(profileId, stats)
                }
            }
            val kp = FakeVaultKeyProvider()
            val repo1 = SentinelRepository(
                stateDir = stateDir,
                vault = CredentialVault(vaultDirProvider = { vaultDir }, keyProvider = kp),
                stateStore = trackingStore,
                fastPrefs = InMemoryFastPrefs()
            )
            repo1.awaitHydratedSync()
            val prof = repo1.createNewProfile("Domain Persist Net", bindCurrentNetwork = false)
            repo1.flushPersistenceSync()
            repo1.setVpnRunning(true)

            // First call should schedule saveDomainStats() directly through stateStore without needing updateProfileBaseline()
            repo1.updateDomainStats(
                listOf(DomainTrafficStat(domain = "first.example.com", queryCount = 3L, bytesOut = 512L, bytesIn = 1024L))
            )
            val waitDeadline = System.currentTimeMillis() + 2_000L
            while (saveDomainStatsCalls.get() == 0 && System.currentTimeMillis() < waitDeadline) {
                Thread.sleep(15L)
            }
            assertTrue("updateDomainStats must persist via stateStore.saveDomainStats", saveDomainStatsCalls.get() >= 1)

            // Rapid second call within throttle window followed by setVpnRunning(false) MUST persist updated stats
            repo1.updateDomainStats(
                listOf(
                    DomainTrafficStat(domain = "first.example.com", queryCount = 3L, bytesOut = 512L, bytesIn = 1024L),
                    DomainTrafficStat(domain = "second.example.com", queryCount = 9L, bytesOut = 4096L, bytesIn = 8192L)
                )
            )
            repo1.setVpnRunning(false)
            // Poll briefly for async persistExecutor triggered by setVpnRunning(false)
            val stopDeadline = System.currentTimeMillis() + 2_000L
            while (
                backingStore.loadSnapshot().domainStatsByProfile[prof.id].orEmpty().none { it.domain == "second.example.com" } &&
                System.currentTimeMillis() < stopDeadline
            ) {
                Thread.sleep(15L)
            }

            val repo2 = SentinelRepository(
                stateDir = stateDir,
                vault = CredentialVault(vaultDirProvider = { vaultDir }, keyProvider = kp),
                stateStore = trackingStore,
                fastPrefs = InMemoryFastPrefs()
            )
            repo2.awaitHydratedSync()
            assertEquals(prof.id, repo2.activeProfileId.value)
            assertEquals(2, repo2.domainStats.value.size)
            assertTrue(repo2.domainStats.value.any { it.domain == "second.example.com" && it.queryCount == 9L })
        } finally {
            stateDir.deleteRecursively()
            vaultDir.deleteRecursively()
        }
    }

    @Test
    fun deleteProfileAndResetCurrentNetworkDataClearScopedSshAndTlsPins() {
        val stateDir = Files.createTempDirectory("ns_v3_pin_clean_").toFile()
        val vaultDir = Files.createTempDirectory("ns_v3_pin_clean_vault_").toFile()
        try {
            val kp = FakeVaultKeyProvider()
            val vault = CredentialVault(vaultDirProvider = { vaultDir }, keyProvider = kp)
            val repo = SentinelRepository(
                stateDir = stateDir,
                vault = vault,
                stateStore = InMemorySentinelStateStore(),
                fastPrefs = InMemoryFastPrefs()
            )
            repo.awaitHydratedSync()
            val profA = repo.createNewProfile("Site A", bindCurrentNetwork = false)
            val profB = repo.createNewProfile("Site B", bindCurrentNetwork = false)

            vault.saveSshHostPin(SshKnownHostPin(profA.id, "192.168.1.1:22", "ssh-ed25519", "SHA256:AAA", 100L, 100L))
            vault.saveLanTlsPin(LanTlsCertPin(profA.id, "192.168.1.1:443", "a".repeat(64), "gw-a", "gw-a", 100L))
            vault.saveSshHostPin(SshKnownHostPin(profB.id, "192.168.1.1:22", "ssh-ed25519", "SHA256:BBB", 200L, 200L))
            vault.saveLanTlsPin(LanTlsCertPin(profB.id, "192.168.1.1:443", "b".repeat(64), "gw-b", "gw-b", 200L))

            // 1. Deleting profA clears ALL SSH & TLS pins for profA while keeping profB untouched
            assertTrue(repo.deleteProfile(profA.id))
            val (sshAAfterDel, tlsAAfterDel) = vault.listPinsForProfile(profA.id)
            assertTrue("deleteProfile must clear SSH pins for deleted profile", sshAAfterDel.isEmpty())
            assertTrue("deleteProfile must clear TLS pins for deleted profile", tlsAAfterDel.isEmpty())
            val (sshBAfterDel, tlsBAfterDel) = vault.listPinsForProfile(profB.id)
            assertEquals(1, sshBAfterDel.size)
            assertEquals(1, tlsBAfterDel.size)

            // 2. resetCurrentNetworkData clears ALL SSH & TLS pins for active profB
            assertNotNull(repo.switchToProfile(profB.id))
            repo.resetCurrentNetworkData()
            val (sshBAfterReset, tlsBAfterReset) = vault.listPinsForProfile(profB.id)
            assertTrue("resetCurrentNetworkData must clear SSH pins for active profile", sshBAfterReset.isEmpty())
            assertTrue("resetCurrentNetworkData must clear TLS pins for active profile", tlsBAfterReset.isEmpty())
        } finally {
            stateDir.deleteRecursively()
            vaultDir.deleteRecursively()
        }
    }

    @Test
    fun reconcileVpsRulesHandlesMultipleBlankIdRulesAndLocalIdCollisions() {
        val stateDir = Files.createTempDirectory("ns_v3_vps_blank_").toFile()
        val vaultDir = Files.createTempDirectory("ns_v3_vps_blank_vault_").toFile()
        try {
            val repo = SentinelRepository(
                stateDir = stateDir,
                vault = CredentialVault(vaultDirProvider = { vaultDir }, keyProvider = FakeVaultKeyProvider()),
                stateStore = InMemorySentinelStateStore(),
                fastPrefs = InMemoryFastPrefs()
            )
            repo.awaitHydratedSync()
            repo.createNewProfile("VPS Blank ID", bindCurrentNetwork = false)

            // Pre-seed a LOCAL rule whose ID intentionally collides with the naive "vps-..." candidate
            assertTrue(
                repo.addFirewallRule(
                    RuleType.BLOCK_IP,
                    "10.10.10.10",
                    "Local colliding ID"
                )
            )
            // Also verify multiple blank-id / blank-remotePolicyId remote rules don't collapse to "vps-"
            val blankRules = listOf(
                FirewallRule(id = "", remotePolicyId = "", type = RuleType.BLOCK_IP, value = "198.51.100.10", enabled = true),
                FirewallRule(id = "", remotePolicyId = "", type = RuleType.BLOCK_DOMAIN, value = "c2-one.evil.example", enabled = true),
                FirewallRule(id = "", remotePolicyId = "", type = RuleType.BLOCK_PORT, value = "4444", enabled = true),
                FirewallRule(id = "rule-telnet-23", remotePolicyId = "pol-clash", type = RuleType.BLOCK_IP, value = "203.0.113.77", enabled = true)
            )
            repo.reconcileVpsRules(blankRules)

            val vpsRules = repo.rules.value.filter { it.origin == "VPS" }
            assertEquals("All 4 distinct blank-ID/colliding VPS rules must survive", 4, vpsRules.size)
            assertEquals("All VPS rules must have unique IDs", 4, vpsRules.map { it.id }.distinct().size)
            assertEquals("All VPS rules must have unique remotePolicyIds", 4, vpsRules.map { it.remotePolicyId }.distinct().size)
            assertTrue(vpsRules.none { it.id == "vps-" || it.id == "rule-telnet-23" })
            assertTrue(vpsRules.any { it.value == "198.51.100.10" })
            assertTrue(vpsRules.any { it.value == "c2-one.evil.example" })
            assertTrue(vpsRules.any { it.value == "4444" })
            assertTrue(vpsRules.any { it.value == "203.0.113.77" })
        } finally {
            stateDir.deleteRecursively()
            vaultDir.deleteRecursively()
        }
    }

    @Test
    fun baselineSaveWithMismatchedProfileIdEnforcesOwningProfileKey() {
        val stateDir = Files.createTempDirectory("ns_v3_bl_fk_").toFile()
        val vaultDir = Files.createTempDirectory("ns_v3_bl_fk_vault_").toFile()
        try {
            val backingStore = InMemorySentinelStateStore()
            val fkCheckingStore = object : SentinelStateStore by backingStore {
                override fun saveSnapshot(snapshot: SentinelStateSnapshot): StoreRowCounts {
                    val profIds = snapshot.profiles.map { it.id }.toSet()
                    for ((profKey, bl) in snapshot.baselinesByProfile) {
                        assertTrue("FK violation: baselinesByProfile key $profKey missing from profiles", profKey in profIds)
                        assertEquals("FK violation: baseline.profileId (${bl.profileId}) must match owning prof.id ($profKey)", profKey, bl.profileId)
                    }
                    return backingStore.saveSnapshot(snapshot)
                }
            }
            val repo = SentinelRepository(
                stateDir = stateDir,
                vault = CredentialVault(vaultDirProvider = { vaultDir }, keyProvider = FakeVaultKeyProvider()),
                stateStore = fkCheckingStore,
                fastPrefs = InMemoryFastPrefs()
            )
            repo.awaitHydratedSync()
            val prof = repo.createNewProfile("FK Baseline Net", bindCurrentNetwork = false)

            repo.updateProfileBaseline(
                ProfileBaseline(
                    profileId = "wrong-stale-profile-id",
                    wanGatewayRtt = RunningStat(count = 15L, mean = 4.0),
                    updatedAtMs = 1_760_000_099_000L
                )
            )
            repo.flushPersistenceSync()
            val reloaded = backingStore.loadSnapshot().baselinesByProfile[prof.id]
            assertNotNull(reloaded)
            assertEquals(prof.id, reloaded!!.profileId)

            // Verify SentinelSqliteStore row builder binds prof.id (never mismatched baseline.profileId)
            val rowRec = SentinelSqliteStore.buildBaselineRowRecord(
                profileId = "prof-actual-fk",
                baseline = ProfileBaseline(profileId = "stale-mismatch", updatedAtMs = 1_760_000_123_000L)
            )
            assertEquals("prof-actual-fk", rowRec.profileId)
            assertTrue(rowRec.payloadJson.contains("\"profileId\":\"prof-actual-fk\""))
        } finally {
            stateDir.deleteRecursively()
            vaultDir.deleteRecursively()
        }
    }
}
