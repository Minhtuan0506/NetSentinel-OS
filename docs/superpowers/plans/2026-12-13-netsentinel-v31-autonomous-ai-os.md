# NetSentinel OS v3.1.0 — Deep Autonomous AI OS & Ultra-Minimal Consumer UI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` (recommended) or `superpowers:executing-plans` to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Transform NetSentinel OS into a 24/7 self-starting, self-healing Autonomous AI OS (working both online via Multi-Provider AI Hub and offline without an API key, with 1-tap Undo and Fail-Closed 1-tap Repair Proposals) paired with a glitch-free, ultra-minimal 3-Tab Consumer UI (`Trang chủ` • `Thiết bị` • `Cài đặt`) while preserving full 5-tab IT Pro mode.

**Architecture:** Introduce a pure-Kotlin `AiAutonomyOrchestrator` (5-stage `Sense → Decide → Act → Verify → Propose` loop coordinated by one per-profile `Mutex`) shared across foreground startup, network-switch reconcile, and `BackgroundWatchdogService` (subsuming its standalone Playbook block). Persist per-profile `ai_auto_actions` and non-`HIGH_IMPACT` `ai_proposals` in SQLite WAL schema v2 (`onUpgrade` lossless from v1), keep `HIGH_IMPACT` proposals strictly session-bound, rebuild Consumer screens on `Scaffold(bottomBar)` across 3 focused files, and ship as `v3.1.0-autonomous-ai-os` (`versionCode = 24`).

**Tech Stack:** Kotlin 2.x, Jetpack Compose + Material 3, Android `SQLiteOpenHelper` WAL (zero Room/KSP), Kotlinx Serialization, Coroutines, `SSLServerSocket` real-TLS JVM tests, Python `unittest` (VPS metadata check), R8 release shrinking.

**Spec:** [2026-12-13-netsentinel-v31-autonomous-ai-os-design.md](file:///d:/APKKKKKKKKK/Lan_Wan/docs/superpowers/specs/2026-12-13-netsentinel-v31-autonomous-ai-os-design.md)

## Global Constraints

- Version target: `versionCode = 24`, `versionName = "3.1.0-autonomous-ai-os"`, same OTA signer SHA-256 `6f8586bb84555b1f7cc1ee852d3ac4fdb468f5a8d38b5f347a910729490e276b` via `-PSENTINEL_ALLOW_LEGACY_OTA_SIGNING=true`, R8 APK `< 6 MB`.
- Zero new third-party dependencies (no Room/KSP/kapt, no charting libs, no mock frameworks — all tests use real production objects / `SSLServerSocket`).
- Fail-Closed `HIGH_IMPACT` boundary: `ROUTER_REBOOT`, `ROUTER_FACTORY_RESET`, `ROUTER_WIFI_PASSWORD_CHANGE`, `SSH_CLI`, `PROFILE_DELETE`, `PROFILE_RESET_DATA`, `WIPE_CREDENTIALS`, `DISABLE_SECURITY_SHIELD`, LAN peer-IP blocks (`!isTrusted`), and Camera WAN isolation (`MIKROTIK_ISOLATE_WAN`) NEVER auto-execute in autonomous `Act`; they ALWAYS become 1-tap `AiRepairProposal`s (and `isHighImpact == true` proposals stay strictly session-bound in memory, stripped before SQLite persistence).
- `0` raw `.collectAsState(` in `app/src/main/java` (strictly `collectAsStateWithLifecycle()`), `0` `:app:lintDebug` errors, `TRACKED_APK_COUNT = 0`, `REAL_SECRET_HITS = 0`, frame-0 synchronous `FLAG_SECURE`, strictly HTTPS-only `validateHttpsUrl`.
- Keep `MainViewModel.kt` `< 950` lines and every UI/coordinator file `< 800` lines.
- PowerShell 5.1 command syntax (`;` not `&&`), `JAVA_HOME=C:\Program Files\Microsoft\jdk-17.0.17.10-hotspot`.

## Review Focus

1. **LAN Stranger & Camera False-Disconnect Guard:** A newly connected untrusted LAN phone (`!isTrusted`) or port-80/554 IP camera triggers an autonomous cycle -> MUST produce `QUARANTINE_STRANGER` / `HIGH_RISK_ROUTER_ACTION` proposals and NEVER auto-block the LAN peer IP or auto-isolate Camera WAN (pinned in Task 2: `AiAutonomyOrchestratorV31Test.lanStrangersAndCameraIsolationAreInterceptedIntoProposalsNeverAutoBlocked`).
2. **Background Watchdog vs Interactive Q&A Isolation:** A background Watchdog autonomous cycle completes right after the user asked AI a question or tapped Device `"AI kiểm tra"` -> MUST NOT overwrite `lastFinalUserReport` or hide the interactive Consumer Q&A Answer Card (pinned in Task 3: `AutonomyWiringAndUndoV31Test.backgroundAutonomousCycleNeverClobbersInteractiveFinalUserReport`).
3. **v3.0.0 Upgrade Opt-Out Preservation:** Existing v3.0.0 user with `authorityLevel == ADVISORY_ONLY` or `aiAutoFixSafeEnabled == false` upgrades to v3.1.0 -> `autonomy_v31_bootstrapped` MUST keep autonomy OFF (`enabled = false`, `watchdogDesiredEnabled = false`), whereas an untouched v3.0.0 user is promoted ONCE and any subsequent manual toggle persists permanently (pinned in Task 1: `AutonomyV31ModelsAndStorageTest.bootstrapV31PreservesExplicitOptOutAndPromotesDefaultOnce`).
4. **Consumer Unblockability & Zero-Clipping 3-Tab Layout:** After >3 autonomous actions push older blocks off Consumer Home's top-3 timeline -> Consumer Settings `"Mục đang chặn & Cảnh báo"` sheet and `"FIREWALL"`/`"ALERTS"` deep links MUST expose every active block/alert for 1-tap unblock/inspect, and all Consumer primary/device button labels fit `360dp` without clipping (pinned in Task 4: `ConsumerV31UiLogicTest.deepLinksAndShortLabelsSupport3TabUnblockAndZeroClipping`).
5. **Android 14+/16 FGS Safety & Shared Cycle Mutex:** Simultaneous `onAppForegrounded()`, network switch, and Watchdog tick when OS throws `SecurityException`/`IllegalStateException` on FGS start -> MUST catch gracefully without crash, fall back to foreground autonomy, and execute at most ONE cycle per profile via `autonomyCycleMutex` (pinned in Task 3: `AutonomyWiringAndUndoV31Test.foregroundAutoStartSurvivesFgsRestrictionAndDeduplicatesConcurrentCycles`).

---

## File Map

- **Models & Storage (Task 1):**
  - Modify: `app/src/main/java/com/lanwan/sentinel/model/NetworkModels.kt`
  - Modify: `app/src/main/java/com/lanwan/sentinel/data/SentinelStateStore.kt`
  - Modify: `app/src/main/java/com/lanwan/sentinel/data/SentinelSqliteStore.kt`
  - Modify: `app/src/main/java/com/lanwan/sentinel/data/SentinelRepository.kt`
  - Create: `app/src/test/java/com/lanwan/sentinel/data/AutonomyV31ModelsAndStorageTest.kt`
- **Autonomous AI Core & Reversible MikroTik Rollback (Task 2):**
  - Create: `app/src/main/java/com/lanwan/sentinel/engine/soc/AiAutonomyOrchestrator.kt`
  - Modify: `app/src/main/java/com/lanwan/sentinel/engine/ai/AiAutoSentinelEngine.kt`
  - Modify: `app/src/main/java/com/lanwan/sentinel/engine/mgmt/MikroTikRestClient.kt`
  - Modify: `app/src/main/java/com/lanwan/sentinel/engine/mgmt/RouterAutomationEngine.kt`
  - Create: `app/src/test/java/com/lanwan/sentinel/engine/soc/AiAutonomyOrchestratorV31Test.kt`
- **Foreground/Background Wiring, Master Controls & 5-Token Undo (Task 3):**
  - Modify: `app/src/main/java/com/lanwan/sentinel/engine/soc/BackgroundWatchdogService.kt`
  - Modify: `app/src/main/java/com/lanwan/sentinel/ui/MainViewModel.kt`
  - Modify: `app/src/main/java/com/lanwan/sentinel/ui/coordinators/AiCommandOsDispatcher.kt`
  - Modify: `app/src/main/java/com/lanwan/sentinel/ui/coordinators/ProfileLifecycleCoordinator.kt`
  - Modify: `app/src/main/java/com/lanwan/sentinel/ui/coordinators/ToolboxDiagnosticsController.kt`
  - Create: `app/src/test/java/com/lanwan/sentinel/ui/AutonomyWiringAndUndoV31Test.kt`
- **Ultra-Minimal 3-Tab Consumer UI Rebuild (Task 4):**
  - Modify: `app/src/main/java/com/lanwan/sentinel/MainActivity.kt`
  - Refactor/Split: `app/src/main/java/com/lanwan/sentinel/ui/screens/ConsumerSimpleScreens.kt` (shared helpers, header, 3-tab bottom bar, deep-link router)
  - Create: `app/src/main/java/com/lanwan/sentinel/ui/screens/ConsumerHomeScreen.kt`
  - Create: `app/src/main/java/com/lanwan/sentinel/ui/screens/ConsumerDevicesAndSettingsScreens.kt`
  - Create: `app/src/main/java/com/lanwan/sentinel/ui/screens/ConsumerSheets.kt`
  - Create: `app/src/test/java/com/lanwan/sentinel/ui/ConsumerV31UiLogicTest.kt`
- **IT Pro Autonomy Integration (Task 5):**
  - Modify: `app/src/main/java/com/lanwan/sentinel/ui/screens/DashboardScreen.kt`
  - Modify: `app/src/main/java/com/lanwan/sentinel/ui/screens/AiAdvisorScreen.kt`
  - Modify: `app/src/test/java/com/lanwan/sentinel/ui/CoordinatorsAndViewModelV3Test.kt`
- **Version Bump (`v3.1.0`, code 24), ProGuard & Release Verification (Task 6):**
  - Modify: `app/build.gradle.kts`, `app/proguard-rules.pro`, `app/src/main/java/com/lanwan/sentinel/engine/vps/VpsSyncClient.kt`
  - Modify: `vps-server/server.py`, `vps-server/test_server.py`
  - Modify: `app/src/test/java/com/lanwan/sentinel/SuperpowersTask3ProtocolsRepoTest.kt`, `app/src/test/java/com/lanwan/sentinel/SuperpowersTask5OrchestrationTest.kt`

---

### Task 1: v3.1.0 Autonomous Models, SQLite WAL v1→v2 Migration, Per-Profile State & Opt-Out-Safe Bootstrap

**Files:**
- Modify: `app/src/main/java/com/lanwan/sentinel/model/NetworkModels.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/data/SentinelStateStore.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/data/SentinelSqliteStore.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/data/SentinelRepository.kt`
- Modify (minimal compile alignment for 3-tab `ConsumerNavTab`): `app/src/main/java/com/lanwan/sentinel/MainActivity.kt`, `app/src/main/java/com/lanwan/sentinel/ui/screens/ConsumerSimpleScreens.kt`, `app/src/test/java/com/lanwan/sentinel/data/SentinelV3StorageVaultTest.kt`, `app/src/test/java/com/lanwan/sentinel/ui/UiPolicyAndConsumerLogicV3Test.kt`
- Test: `app/src/test/java/com/lanwan/sentinel/data/AutonomyV31ModelsAndStorageTest.kt`

**Interfaces:**
- Produces in `com.lanwan.sentinel.model`:
  - `enum class ConsumerNavTab(val labelVi: String) { HOME("Trang chủ"), DEVICES("Thiết bị"), SETTINGS("Cài đặt") }`
  - `enum class AiProposalKind { HIGH_RISK_APP_COMMAND, HIGH_RISK_ROUTER_ACTION, ENABLE_VPN_SHIELD, OPEN_MODEM_BROWSER, QUARANTINE_STRANGER, SUGGESTED_FIREWALL_RULE }`
  - `enum class AiProposalStatus { PENDING, APPROVED, DISMISSED, EXPIRED }`
  - `data class AiRepairProposal(...)` (exact fields from Spec §4.1)
  - `data class AiAutoActionRecord(...)` (exact fields from Spec §4.1)
  - `data class AiAutonomyRuntimeStatus(...)` (exact fields from Spec §4.1)
  - `AiAutoObserverConfig` defaults (`enabled = true`, `aiAutoFixSafeEnabled = true`, `autonomousStartupSweepEnabled = true`, `userCustomizedAutonomy = false`)
  - Per-profile fields on `NetworkProfile`: `lastAutonomousCycleMs`, `lastAutonomousMode`, `lastAutonomousSummaryVi`, `lastObservedFingerprint`, `aiAutoActions`, `aiProposals`
- Produces in `com.lanwan.sentinel.data`:
  - `SentinelSchemaSql.DATABASE_VERSION = 2`, `CREATE_AI_AUTO_ACTIONS_TABLE`, `CREATE_AI_PROPOSALS_TABLE`, indexes, `SentinelStateStore.saveAiAutoActions(...)`, `saveAiProposals(...)`
  - `SentinelGlobalPrefsSnapshot.watchdogDesiredEnabled: Boolean = true`
  - `SentinelRepository`: `aiAutoActions: StateFlow<List<AiAutoActionRecord>>`, `aiProposals: StateFlow<List<AiRepairProposal>>`, `autonomyRuntimeStatus: StateFlow<AiAutonomyRuntimeStatus>`, `watchdogDesiredEnabled: StateFlow<Boolean>`, `setWatchdogDesiredEnabled(enabled: Boolean)`, `updateAutonomyRuntimeStatus(status: AiAutonomyRuntimeStatus)`, `updateActiveProfileAutonomyMeta(cycleMs: Long, mode: String, summaryVi: String, fingerprint: String, expectedEpoch: Long? = null)`, `recordAiAutoAction(record: AiAutoActionRecord, expectedEpoch: Long? = null)`, `markAiAutoActionUndone(actionId: String, expectedEpoch: Long? = null): Boolean`, `upsertAiProposal(proposal: AiRepairProposal, expectedEpoch: Long? = null): Boolean`, `dismissAiProposal(proposalId: String, expectedEpoch: Long? = null): Boolean`, `resolveAiProposal(proposalId: String, status: AiProposalStatus = AiProposalStatus.APPROVED, expectedEpoch: Long? = null): Boolean`, `reconcileResolvedProposals(expectedEpoch: Long? = null)`.

- [ ] **Step 1: Write failing unit tests in `AutonomyV31ModelsAndStorageTest.kt`**
  - `consumerNavTabHasExactlyThreeMinimalTabs()` — asserts `ConsumerNavTab.entries == listOf(HOME, DEVICES, SETTINGS)`.
  - `bootstrapV31PreservesExplicitOptOutAndPromotesDefaultOnce()` — verifies:
    1. Simulated v3.0.0 store (`kv_meta` lacking `autonomy_v31_bootstrapped`, `aiAutoObserver.enabled = false`, `aiAutoFixSafeEnabled = true`, `authorityLevel = SAFE_AUTO`) promotes `enabled = true`, `watchdogDesiredEnabled = true`, stamps `autonomy_v31_bootstrapped = "1"`.
    2. Subsequent user opt-out (`enabled = false`, `userCustomizedAutonomy = true`) persists across reload without re-promoting.
    3. Existing v3.0.0 store with `authorityLevel = ADVISORY_ONLY` OR `aiAutoFixSafeEnabled = false` preserves `enabled = false` and `watchdogDesiredEnabled = false`.
  - `highImpactProposalsAreSessionBoundAndStrippedBeforePersistence()` — inserts one `HIGH_RISK_ROUTER_ACTION` (`isHighImpact = true`) and one `ENABLE_VPN_SHIELD` (`isHighImpact = false`), flushes persistence, reloads new repository on same store -> `ENABLE_VPN_SHIELD` survives reload, `HIGH_RISK_ROUTER_ACTION` is stripped (`0` high-impact proposals loaded).
  - `proposalsDeduplicateRespect24hDismissalEscalateOnCriticalAndAutoReconcile()` — verifies:
    1. Duplicate `dedupKey` replaces instead of duplicating; active pending list sorts by severity descending and caps view cleanly.
    2. Dismissed `WARNING` proposal suppresses identical `dedupKey` for `< 24h`, but re-opens immediately if severity escalates to `CRITICAL`.
    3. `reconcileResolvedProposals()` expires `ENABLE_VPN_SHIELD` when `vpnRunning = true && vpnMode == targetMode`, expires `QUARANTINE_STRANGER` when device marked trusted or blocked, expires `SUGGESTED_FIREWALL_RULE` when matching rule is added.
  - `autonomyActionsAndProposalsIsolatePerProfileAndCleanOnDeleteOrReset()` — Profile A actions/proposals/metadata (`lastAutonomousCycleMs`, `lastObservedFingerprint`) do not leak into Profile B and clear on `resetCurrentNetworkData()` / `deleteProfile()`.
  - `sqliteSchemaV2DefinesForeignKeyCascadeTablesAndUpgradesIdempotently()` — verifies `SentinelSchemaSql.DATABASE_VERSION == 2` and `ALL_CREATE_TABLE_STATEMENTS` / `ALL_CREATE_INDEX_STATEMENTS` include `ai_auto_actions` and `ai_proposals` with `ON DELETE CASCADE`.

- [ ] **Step 2: Run targeted test to verify RED**
  - Run: `.\gradlew.bat :app:testDebugUnitTest --tests "com.lanwan.sentinel.data.AutonomyV31ModelsAndStorageTest" --console=plain`
  - Expected: Compilation/test FAIL (missing v3.1 models & repository APIs).

- [ ] **Step 3: Implement Task 1 models, SQLite v2 schema, `InMemorySentinelStateStore`, `SentinelSqliteStore`, and `SentinelRepository` APIs**
  - Update `NetworkModels.kt` with exact Spec §4.1 models and 3-tab `ConsumerNavTab`.
  - Update `SentinelStateStore.kt` & `SentinelSqliteStore.kt` (`DATABASE_VERSION = 2`, `ai_auto_actions` & `ai_proposals` tables with `prof.id` FK binding, `watchdogDesiredEnabled` in `SentinelGlobalPrefsSnapshot`, stripping `isHighImpact == true` proposals on save & load, caps `50` actions / `20` proposals per profile).
  - Update `SentinelRepository.kt` with the exact StateFlows, one-time `autonomy_v31_bootstrapped` logic in hydration, per-profile swap/save/reset/delete, proposal dedup/dismissal/escalation/reconciliation (`reconcileResolvedProposals` invoked on `setVpnRunning`, `setVpnMode`, `setDeviceTrusted`, `addFirewallRule`).
  - Keep existing code compiling cleanly by updating the `ConsumerNavTab.PROTECTION` references in `MainActivity.kt`, `ConsumerSimpleScreens.kt`, `SentinelV3StorageVaultTest.kt`, and `UiPolicyAndConsumerLogicV3Test.kt` to the 3-tab contract (full UI rebuild happens in Task 4).

- [ ] **Step 4: Run full unit test suite to verify GREEN**
  - Run: `.\gradlew.bat :app:testDebugUnitTest --console=plain`
  - Expected: `BUILD SUCCESSFUL` (100% PASS, 0 failures).

- [ ] **Step 5: Commit Task 1**
  - `git add ...; git commit -m "feat(autonomy-core): add v3.1 autonomous models, SQLite WAL v2 tables, proposal lifecycle and opt-out-safe bootstrap"`

---

### Task 2: Pure-Kotlin `AiAutonomyOrchestrator` (Dual-Engine Cloud + Offline Brain, `AutonomyActAllowlist`, LAN-vs-WAN Filter & Reversible MikroTik Rollback)

**Files:**
- Create: `app/src/main/java/com/lanwan/sentinel/engine/soc/AiAutonomyOrchestrator.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/engine/ai/AiAutoSentinelEngine.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/engine/mgmt/MikroTikRestClient.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/engine/mgmt/RouterAutomationEngine.kt`
- Test: `app/src/test/java/com/lanwan/sentinel/engine/soc/AiAutonomyOrchestratorV31Test.kt`

**Interfaces:**
- Consumes: Task 1 models & `SentinelRepository` APIs (`AiRepairProposal`, `AiAutoActionRecord`, `AiAutonomyRuntimeStatus`, `recordAiAutoAction`, `upsertAiProposal`, `reconcileResolvedProposals`, `updateActiveProfileAutonomyMeta`).
- Produces:
  - `MikroTikRestClient.addFirewallDropPortTagged(baseUrl, username, password, port, commentTag, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore): Result<String>` (creates comment-tagged drop rule on `/rest/ip/firewall/filter` and returns created rule `.id` or comment tag).
  - `MikroTikRestClient.removeFirewallFilterByComment(baseUrl, username, password, commentTag, ...): Result<Int>` (queries `/rest/ip/firewall/filter` matching `comment == commentTag` and `DELETE`s matching `.id`s).
  - `AiAutoSentinelEngine.shouldTriggerAutoAnalysis(..., allowOfflineBrain: Boolean = true): Boolean` and `[PROPOSAL:KIND|SEVERITY|TITLE|REASON|ACTION_LABEL|PAYLOAD]` parser in `parseExecutiveVerdict`.
  - `object AiAutonomyOrchestrator`:
    - `data class CycleContext(val trigger: TriggerSource, val profileId: String, val profileEpoch: Long, val sessionId: String, val allowCloudLlm: Boolean, val allowAct: Boolean, val inDoze: Boolean, val playbookEvents: List<AutomationPlaybookEngine.PlaybookEvent> = emptyList())`
    - `enum class TriggerSource { FOREGROUND_STARTUP, NETWORK_SWITCH, WATCHDOG_TICK, MANUAL_AUTOPILOT }`
    - `data class CycleOutcome(val executed: Boolean, val skippedReason: String = "", val engineMode: String = "OFFLINE_BRAIN", val fingerprint: String = "", val headlineVi: String = "", val summaryVi: String = "", val autoActions: List<AiAutoActionRecord> = emptyList(), val proposals: List<AiRepairProposal> = emptyList(), val verdict: AiExecutiveVerdict? = null, val notifiedCritical: Boolean = false)`
    - `fun isLocalLanOrDeviceTarget(target: String, devices: List<NetworkDevice>, localNet: LocalNetworkSnapshot): Boolean`
    - `fun isAllowedInAutonomyAct(cmd: AiAppCommand): Boolean` and `fun isReversibleAutonomousRouterAction(action: AiRouterAction, router: RouterProfile?): Boolean`
    - `suspend fun executeCycle(repo: SentinelRepository, ctx: CycleContext, deps: Dependencies): CycleOutcome` (with injectable `Dependencies` defaulting to real production engines — `AiNetworkAnalyzer`, `OfflineRemediationEngine`, `AutomationPlaybookEngine`, `MikroTikRestClient`, DNS verifier, shield-pack rebuilder — so every code path is JVM-tested without mocks).
    - `fun tryAcquireProfileCycle(profileId: String): Boolean` / `fun releaseProfileCycle(profileId: String)` (shared per-profile concurrency lock preventing overlapping startup/switch/Watchdog cycles).

- [ ] **Step 1: Write failing tests in `AiAutonomyOrchestratorV31Test.kt`**
  - `lanStrangersAndCameraIsolationAreInterceptedIntoProposalsNeverAutoBlocked()` *(Review Focus #1)* — runs `executeCycle` with an online untrusted LAN phone (`192.168.1.44`, `!isTrusted`) AND an online `CAMERA_NVR` (`192.168.1.50`, open ports 80/554) AND a matched `MIKROTIK_REST_HTTPS` router AND an external malicious domain `evil-phish.example` + external C2 IP `198.51.100.77`:
    - Asserts `evil-phish.example` and `198.51.100.77` ARE auto-blocked (`AiAutoActionRecord` created with `APP_FIREWALL_RULE_ID:` undo token).
    - Asserts `192.168.1.44` is NOT added to `repo.rules` and instead produces a `QUARANTINE_STRANGER` proposal (`secondaryLabelVi = "Là máy nhà mình"`).
    - Asserts `192.168.1.50` Camera WAN isolation (`MIKROTIK_ISOLATE_WAN`) is NOT auto-executed on router and instead produces a `HIGH_RISK_ROUTER_ACTION` proposal.
  - `highImpactAndSshCliAndVpnOffProduceProposalsNeverAutoExecute()` — verifies `ROUTER_REBOOT`, `SSH_CLI` (OpenWrt UCI), `WIPE_CREDENTIALS`, and rules added while `!vpnRunning` all produce deduplicated `AiRepairProposal`s (`ENABLE_VPN_SHIELD`, `HIGH_RISK_APP_COMMAND`, `HIGH_RISK_ROUTER_ACTION`) with zero silent execution.
  - `cloudHubFailureFallsBackToOfflineBrainAndSelfHealsReversibleMikroTikDnsOnDnsFailure()` — spins up a real local `SSLServerSocket`:
    1. Cloud AI Hub returns HTTP 503 -> orchestrator cleanly falls back to `OFFLINE_BRAIN` without crashing.
    2. With a real local HTTPS MikroTik REST stub returning healthy `/rest/ip/dns` (`servers=192.168.1.1`) and accepting `MIKROTIK_DNS_HARDEN` (`1.1.1.1,8.8.8.8`), when post-fix DNS verifier returns `false`, orchestrator AUTOMATICALLY rolls back `/rest/ip/dns` to `192.168.1.1` and records a `SELF_HEAL` `AiAutoActionRecord`!
    3. Tests `MikroTikRestClient.addFirewallDropPortTagged` + `removeFirewallFilterByComment` over real local `SSLServerSocket`, confirming exact `DELETE /rest/ip/firewall/filter/*id` invocation.
  - `subsumedPlaybookExecutionEmitsAutoActionsAndVpnProposalWithoutDuplicates()` — feeds `DNS_OR_PROXY_HIJACK` and `C2_OR_SCAN_BURST` `PlaybookEvent`s into `executeCycle`, verifies Shield Pack enabled + `PLAYBOOK_RUN:` undo token + single deduplicated `ENABLE_VPN_SHIELD` proposal when VPN is off.
  - `sharedProfileMutexSkipsOverlappingCycleAndDozeSkipsHeavyWork()` — verifies concurrent `executeCycle` on same profile returns `executed = false, skippedReason = "IN_FLIGHT"`, and `inDoze = true` skips cloud/active probes cleanly.

- [ ] **Step 2: Run targeted test to verify RED**
  - Run: `.\gradlew.bat :app:testDebugUnitTest --tests "com.lanwan.sentinel.engine.soc.AiAutonomyOrchestratorV31Test" --console=plain`
  - Expected: FAIL (`AiAutonomyOrchestrator` not defined).

- [ ] **Step 3: Implement `AiAutonomyOrchestrator.kt`, `AiAutoSentinelEngine.kt`, `MikroTikRestClient.kt`, and `RouterAutomationEngine.kt`**
  - Implement `addFirewallDropPortTagged` & `removeFirewallFilterByComment` in `MikroTikRestClient.kt` (enforcing existing HTTPS-only + per-profile TOFU pinning + `isAllowlistedMikroTikRestWrite`).
  - Update `AiAutoSentinelEngine.shouldTriggerAutoAnalysis` (`allowOfflineBrain: Boolean = true`) and `buildAutonomousObserverPrompt` / `parseExecutiveVerdict`.
  - Implement `AiAutonomyOrchestrator.kt` with strict `AutonomyActAllowlist`, `isLocalLanOrDeviceTarget`, Cloud-to-Offline failover, Playbook subsumption, Stage-3 DNS verify + auto-rollback, and deduplicated `AiRepairProposal` generation.

- [ ] **Step 4: Run targeted & full unit tests to verify GREEN**
  - Run: `.\gradlew.bat :app:testDebugUnitTest --console=plain`
  - Expected: `BUILD SUCCESSFUL` (100% PASS).

- [ ] **Step 5: Commit Task 2**
  - `git add ...; git commit -m "feat(autonomy): add unified AiAutonomyOrchestrator with LAN-vs-WAN safety filter, offline fallback and reversible MikroTik rollback"`

---

### Task 3: End-to-End Wiring (`BackgroundWatchdogService`, `MainViewModel`, `AiCommandOsDispatcher`, 5-Token Unified Undo & Keyless `AI_OBSERVER`)

**Files:**
- Modify: `app/src/main/java/com/lanwan/sentinel/engine/soc/BackgroundWatchdogService.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/ui/MainViewModel.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/ui/coordinators/AiCommandOsDispatcher.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/ui/coordinators/ProfileLifecycleCoordinator.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/ui/coordinators/ToolboxDiagnosticsController.kt`
- Test: `app/src/test/java/com/lanwan/sentinel/ui/AutonomyWiringAndUndoV31Test.kt`

**Interfaces:**
- Consumes: Task 1 `SentinelRepository` APIs & Task 2 `AiAutonomyOrchestrator` + `MikroTikRestClient.removeFirewallFilterByComment`.
- Produces on `MainViewModel` / `AiCommandOsDispatcher`:
  - `val aiAutoActions: StateFlow<List<AiAutoActionRecord>>`
  - `val aiProposals: StateFlow<List<AiRepairProposal>>`
  - `val autonomyRuntimeStatus: StateFlow<AiAutonomyRuntimeStatus>`
  - `val watchdogDesiredEnabled: StateFlow<Boolean>`
  - `fun onAppForegrounded()` — safely starts `BackgroundWatchdogService` when `aiAutoObserver.enabled && watchdogDesiredEnabled` (catching `SecurityException`/`IllegalStateException` for Android 14+/16 FGS safety) and schedules `runAutonomousCycleIfDue(TriggerSource.FOREGROUND_STARTUP)` after initial network refresh.
  - `fun setConsumerAutonomyMasterEnabled(enabled: Boolean)` — atomically syncs `aiAutoObserver.enabled`, `aiAutoFixSafeEnabled`, `watchdogDesiredEnabled`, `userCustomizedAutonomy = true`, and starts/stops `BackgroundWatchdogService`.
  - `fun approveRepairProposal(proposal: AiRepairProposal, onRequestVpn: (VpnInspectionMode) -> Unit, onOpenModemBrowser: (String) -> Unit)` — handles ALL 6 `AiProposalKind`s with exact `sessionId`/`profileId`/`profileEpoch` validation for `isHighImpact == true`, records `AiAutoActionRecord`, and resolves the proposal.
  - `fun secondaryActionRepairProposal(proposal: AiRepairProposal)` — handles `"Là máy nhà mình"` for `QUARANTINE_STRANGER` (marks device trusted + resolves proposal).
  - `fun dismissRepairProposal(proposalId: String)`
  - `fun undoAutoAction(actionId: String)` — handles ALL 5 undo tokens (`APP_FIREWALL_RULE_ID:`, `PACK_ENABLE:`, `PLAYBOOK_RUN:`, `AI_MODEL_SELECT:`, `ROUTER_ROLLBACK:`) and marks `AiAutoActionRecord.undone = true`.

- [ ] **Step 1: Write failing tests in `AutonomyWiringAndUndoV31Test.kt`**
  - `backgroundAutonomousCycleNeverClobbersInteractiveFinalUserReport()` *(Review Focus #2)* — seeds an interactive `lastFinalUserReport` ("Trả lời trực tiếp cho anh"), runs `AiAutonomyOrchestrator.executeCycle(TriggerSource.WATCHDOG_TICK)` -> asserts `repo.lastFinalUserReport.value` is completely unchanged while `repo.aiAutoActions`, `repo.aiProposals`, and `repo.aiExecutiveVerdict` update cleanly.
  - `foregroundAutoStartSurvivesFgsRestrictionAndDeduplicatesConcurrentCycles()` *(Review Focus #5)* — injects a `watchdogStarter` that throws `IllegalStateException("ForegroundServiceStartNotAllowedException")` -> `onAppForegrounded()` catches cleanly without crash, sets `watchdogRunning = false`, still executes foreground autonomous cycle ONCE even when invoked concurrently from startup + network switch.
  - `unifiedFiveTokenUndoReversesRulesPacksPlaybooksAiModelAndMikroTikRestRollback()` — tests all 5 undo tokens (`APP_FIREWALL_RULE_ID:`, `PACK_ENABLE:`, `PLAYBOOK_RUN:`, `AI_MODEL_SELECT:`, `ROUTER_ROLLBACK:` against real local `SSLServerSocket`) via `undoAutoAction(actionId)` and confirms each mutation is reversed and `undone == true`.
  - `consumerMasterSwitchAndItProIndependentWatchdogOptOutAndKeylessAiObserver()` — verifies:
    1. `toggleAiAutoObserver(true)` and `setServiceStateIdempotent("AI_OBSERVER", "ON")` SUCCEED with blank API key (`!repo.isAiConfigured()`).
    2. IT Pro `toggleWatchdogService()` off persists `watchdogDesiredEnabled == false` while keeping `aiAutoObserver.enabled == true`, so subsequent `onAppForegrounded()` does NOT restart Watchdog.
    3. Consumer `setConsumerAutonomyMasterEnabled(false)` sets `aiAutoObserver.enabled = false`, `aiAutoFixSafeEnabled = false`, `watchdogDesiredEnabled = false`, `userCustomizedAutonomy = true`, and stops Watchdog; subsequent manual `runAiAutopilotRequest` runs read-only (`Sense → Propose`) without silent `Act`.
  - `approveHighImpactProposalEnforcesSessionProfileEpochFailClosed()` — verifies stale `profileEpoch` or wrong `sessionId` on `HIGH_RISK_APP_COMMAND` / `HIGH_RISK_ROUTER_ACTION` is strictly rejected and audited.

- [ ] **Step 2: Run targeted test to verify RED**
  - Run: `.\gradlew.bat :app:testDebugUnitTest --tests "com.lanwan.sentinel.ui.AutonomyWiringAndUndoV31Test" --console=plain`
  - Expected: FAIL (missing new dispatcher/ViewModel wiring).

- [ ] **Step 3: Implement Task 3 wiring across Watchdog, ViewModel & Coordinators**
  - Refactor `BackgroundWatchdogService.kt` to delegate BOTH Playbook evaluation and autonomous AI Guardian cycles into `AiAutonomyOrchestrator.executeCycle(TriggerSource.WATCHDOG_TICK)` (deleting duplicate standalone Playbook execution/notification block; routing notifications to `"PROPOSALS"`/`"HOME"`).
  - Update `ToolboxDiagnosticsController.kt` to persist `watchdogDesiredEnabled` on manual toggle and remove the `!repo.isAiConfigured()` block from `"AI_OBSERVER"`.
  - Update `AiCommandOsDispatcher.kt` with keyless `toggleAiAutoObserver`, `setConsumerAutonomyMasterEnabled`, `approveRepairProposal`, `secondaryActionRepairProposal`, `dismissRepairProposal`, `undoAutoAction` (all 5 tokens including real `ROUTER_ROLLBACK:`), and read-only `Sense → Propose` when master autonomy is OFF.
  - Update `ProfileLifecycleCoordinator.kt` (3s debounced autonomous trigger on network switch) and `MainViewModel.kt` (`onAppForegrounded()` FGS-safe auto-start + delegated flows, keeping `MainViewModel.kt < 950` lines).

- [ ] **Step 4: Run full unit test suite to verify GREEN**
  - Run: `.\gradlew.bat :app:testDebugUnitTest --console=plain`
  - Expected: `BUILD SUCCESSFUL` (100% PASS).

- [ ] **Step 5: Commit Task 3**
  - `git add ...; git commit -m "feat(autonomy-wiring): unify Watchdog/foreground autonomous loop, keyless AI Observer, proposal approval and 5-token undo"`

---

### Task 4: Ultra-Minimal, Glitch-Free 3-Tab Consumer UI Rebuild & `Scaffold(bottomBar)` Fix

**Files:**
- Modify: `app/src/main/java/com/lanwan/sentinel/MainActivity.kt`
- Refactor/Modify: `app/src/main/java/com/lanwan/sentinel/ui/screens/ConsumerSimpleScreens.kt` (keep `< 650` lines: `ConsumerTextFormatter`, `ConsumerHeroStateMapper`, `ConsumerDeepLinkRouter`, `ConsumerTopHeader`, `ConsumerBottomBar`, `ConsumerScoreArcGauge`)
- Create: `app/src/main/java/com/lanwan/sentinel/ui/screens/ConsumerHomeScreen.kt` (`< 700` lines)
- Create: `app/src/main/java/com/lanwan/sentinel/ui/screens/ConsumerDevicesAndSettingsScreens.kt` (`< 700` lines)
- Create: `app/src/main/java/com/lanwan/sentinel/ui/screens/ConsumerSheets.kt` (`< 650` lines: Wi-Fi Sheet, Speed Sheet, Device Detail Sheet, AI Key Setup Sheet, Blocked Rules & Alerts Sheet, Full Auto-Action History Sheet)
- Test: `app/src/test/java/com/lanwan/sentinel/ui/ConsumerV31UiLogicTest.kt`
- Update existing test if needed: `app/src/test/java/com/lanwan/sentinel/ui/UiPolicyAndConsumerLogicV3Test.kt`

**Interfaces:**
- Consumes: Task 1–3 ViewModel StateFlows & actions (`aiAutoActions`, `aiProposals`, `autonomyRuntimeStatus`, `onAppForegrounded`, `setConsumerAutonomyMasterEnabled`, `approveRepairProposal`, `secondaryActionRepairProposal`, `dismissRepairProposal`, `undoAutoAction`).
- Produces:
  - `ConsumerDeepLinkRouter.resolve(rawTarget: String): ConsumerNavigationTarget` with `tab: ConsumerNavTab`, `openModemBrowser: Boolean`, `openAiSheet: Boolean`, `openAlertsSheet: Boolean`, `openBlockedRulesSheet: Boolean`, `openAiKeySheet: Boolean`, `focusShield: Boolean`.
  - Pure-Kotlin UI formatting helpers testable on JVM:
    - `ConsumerUiCompactLabels.wifiBadge(localNet, meshReport, forensics, busy): String` (guaranteed `<= 12` chars)
    - `ConsumerUiCompactLabels.devicesBadge(onlineCount, strangerCount): String` (guaranteed `<= 12` chars)
    - `ConsumerUiCompactLabels.speedBadge(wan, localNet, forensics, busy): String` (guaranteed `<= 12` chars)
    - `ConsumerUiCompactLabels.devicePrimaryButtons(isTrusted: Boolean): Pair<String, String>` (`"Tin cậy" to "AI kiểm tra"` / `"Đổi tên" to "AI kiểm tra"`, each `<= 14` chars!)
    - `ConsumerUiCompactLabels.sanitizeConsumerCopy(raw: String): String` (strips raw IT jargon tokens like `Playbooks`, `Full DPI`, `VPS`, `CIDR`, `SNMP`, `Model AI`).
    - `ConsumerHomeQaState`: determines when Interactive Q&A Answer Card is shown (`lastFinalUserReport != null && lastFinalUserReport.generatedAtMs > dismissedReportTimestampMs`).

- [ ] **Step 1: Write failing tests in `ConsumerV31UiLogicTest.kt`**
  - `deepLinksAndShortLabelsSupport3TabUnblockAndZeroClipping()` *(Review Focus #4)*:
    - Verifies `"ALERTS"`/`"IDS"` -> `HOME` + `openAlertsSheet = true`; `"FIREWALL"`/`"PACKETS"` -> `SETTINGS` + `openBlockedRulesSheet = true`; `"PROTECTION"`/`"SHIELD"`/`"PLAYBOOKS"` -> `SETTINGS` + `focusShield = true`; `"AI_HUB"`/`"AI_SETTINGS"` -> `SETTINGS` + `openAiKeySheet = true`; `"DEVICES"` -> `DEVICES`; `"MODEM_BROWSER"` -> `openModemBrowser = true`.
    - Verifies all `ConsumerUiCompactLabels` outputs across edge cases (Mesh 4 nodes, 2 strangers, 1000 Mbps, offline, cellular, scanning) are `<= 12` chars and device card button labels are `<= 14` chars.
    - Verifies `sanitizeConsumerCopy` strips IT jargon (`Playbooks`, `Full DPI`, `VPS`, `SNMP`, `CIDR`, `Model AI`).
  - `interactiveQaCardDismissalAndReappearanceOnNewUserQuestion()` — verifies Q&A Answer Card appears on new `lastFinalUserReport`, hides on dismiss (`dismissedReportTimestampMs = report.generatedAtMs`), and reappears when a newer user Q&A report arrives, while never disappearing or flashing on background `autonomyRuntimeStatus` ticks.
  - `allMainSourcesHaveZeroRawCollectAsStateAndFocusedFileLineBudgets()` — scans `app/src/main/java` asserting `0` matches for `\.collectAsState\(` and verifying new Consumer UI files are each `< 800` lines.

- [ ] **Step 2: Run targeted test to verify RED**
  - Run: `.\gradlew.bat :app:testDebugUnitTest --tests "com.lanwan.sentinel.ui.ConsumerV31UiLogicTest" --console=plain`
  - Expected: FAIL (`ConsumerUiCompactLabels` / updated `ConsumerNavigationTarget` fields missing).

- [ ] **Step 3: Rebuild Consumer 3-Tab UI cleanly & fix `MainActivity` `Scaffold(bottomBar)`**
  - Update `MainActivity.kt`:
    - Call `vm.onAppForegrounded()` on `Lifecycle.Event.ON_START`.
    - Move `ConsumerBottomBar` into `Scaffold(bottomBar = { if (appMode == AppExperienceMode.SIMPLE && activeDeviceIp == null && !showConsumerBrowser && !imeVisible) ConsumerBottomBar(...) })`, applying `innerPadding` cleanly to content `Box` and `SnackbarHost` (zero floating overlap, zero hardcoded `bottom = 104.dp`!).
    - Wire deep-link signals (`openAlertsSheet`, `openBlockedRulesSheet`, `openAiKeySheet`, `focusShield`, `openAiQa`) cleanly into the 3 Consumer tabs.
  - Implement slim 1-row `ConsumerTopHeader` and spacious 3-tab `ConsumerBottomBar` in `ConsumerSimpleScreens.kt`.
  - Implement `ConsumerHomeScreen.kt` (strictly 4 calm blocks + conditional `AI đề xuất sửa` + dismissible interactive Q&A card; zero duplicate Shield card, zero 5-chip technical scroll bar).
  - Implement `ConsumerDevicesAndSettingsScreens.kt` (zero-truncation 2-row header / 2-button Device cards; strictly 3 clean Settings cards with single Shield section using `HyperSinglePillTabs` `"Lá chắn nhẹ"` / `"Bảo vệ toàn diện"` + collapsible 5 plain-Vietnamese Shield Packs + `"Mục đang chặn & Cảnh báo"` sheet trigger).
  - Implement `ConsumerSheets.kt` (Wi-Fi Sheet, Speed Sheet, Device Detail Sheet, AI Key Setup Sheet preserving `AiDraftGuard`, Blocked Rules & Alerts Sheet with 1-tap Unblock + Ask AI, Full Auto-Action History Sheet with 1-tap Undo).

- [ ] **Step 4: Run unit tests & Android Lint to verify GREEN**
  - Run: `.\gradlew.bat :app:testDebugUnitTest :app:lintDebug --console=plain`
  - Expected: `BUILD SUCCESSFUL`, `0` test failures, `0` lint errors.

- [ ] **Step 5: Commit Task 4**
  - `git add ...; git commit -m "feat(consumer-ui): rebuild ultra-minimal glitch-free 3-tab Consumer UI with AI Proposals, Auto-Action Timeline and Scaffold bottomBar"`

---

### Task 5: IT Pro Autonomy Visibility & Keyless AI Observer Integration

**Files:**
- Modify: `app/src/main/java/com/lanwan/sentinel/ui/screens/DashboardScreen.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/ui/screens/AiAdvisorScreen.kt`
- Modify: `app/src/test/java/com/lanwan/sentinel/ui/CoordinatorsAndViewModelV3Test.kt`

**Interfaces:**
- Consumes: Task 3 ViewModel StateFlows & actions (`autonomyRuntimeStatus`, `aiProposals`, `aiAutoActions`, `approveRepairProposal`, `dismissRepairProposal`, `undoAutoAction`).
- Produces: IT Pro UI cards/banners surfacing live Autonomous AI status (Cloud vs Offline Autonomous mode), pending `AiRepairProposal` triage right inside IT Pro Dashboard/AI SOC, and keyless `AI Auto-Observer` toggle support in `AiAdvisorScreen`.

- [ ] **Step 1: Write failing test in `CoordinatorsAndViewModelV3Test.kt`**
  - `itProAutonomyControlsSupportKeylessObserverAndProposalLifecycle()` — verifies toggling IT Pro `AI Auto-Observer` without API key succeeds, running an autonomous cycle surfaces `AiRepairProposal`s + `AiAutoActionRecord`s observable by IT Pro, and approving/undoing works identically from IT Pro.

- [ ] **Step 2: Run targeted test to verify RED**
  - Run: `.\gradlew.bat :app:testDebugUnitTest --tests "com.lanwan.sentinel.ui.CoordinatorsAndViewModelV3Test.itProAutonomyControlsSupportKeylessObserverAndProposalLifecycle" --console=plain`
  - Expected: FAIL if new IT Pro helper/status mapping isn't wired yet (verify real RED before editing).

- [ ] **Step 3: Wire live Autonomy Status, Pending Proposals & Keyless Observer into `DashboardScreen.kt` and `AiAdvisorScreen.kt`**
  - Keep all 5 IT Pro tabs and existing features 100% intact, with `collectAsStateWithLifecycle()` only (zero raw `.collectAsState(`) and scoped flow collection to preserve 120fps Compose performance.

- [ ] **Step 4: Run unit tests & lint to verify GREEN**
  - Run: `.\gradlew.bat :app:testDebugUnitTest :app:lintDebug --console=plain`
  - Expected: `BUILD SUCCESSFUL`, `0` errors.

- [ ] **Step 5: Commit Task 5**
  - `git add ...; git commit -m "feat(it-pro): surface unified AI autonomy status, repair proposals and keyless observer in IT Pro screens"`

---

### Task 6: Version Bump (`v3.1.0-autonomous-ai-os`, code 24), ProGuard R8 Audit & Full Release Gate 1 Prep

**Files:**
- Modify: `app/build.gradle.kts` (`versionCode = 24`, `versionName = "3.1.0-autonomous-ai-os"`)
- Modify: `app/proguard-rules.pro` (keep rules verified via `seeds.txt` for `AiRepairProposal$$serializer`, `AiAutoActionRecord$$serializer`, `AiAutonomyOrchestrator`)
- Modify: `app/src/main/java/com/lanwan/sentinel/engine/vps/VpsSyncClient.kt` (`CLIENT_VERSION = "3.1.0"`)
- Modify: `vps-server/server.py` (`DEFAULT_VERSION_CODE = 24`, `DEFAULT_VERSION_NAME = "3.1.0-autonomous-ai-os"`)
- Modify: `vps-server/test_server.py` (align default versionName check to `3.1.0-autonomous-ai-os`)
- Modify: `app/src/test/java/com/lanwan/sentinel/SuperpowersTask3ProtocolsRepoTest.kt`, `app/src/test/java/com/lanwan/sentinel/SuperpowersTask5OrchestrationTest.kt`

**Interfaces:**
- Consumes: All Tasks 1–5 completed on `feat/v3.1.0-autonomous-ai-os`.
- Produces: R8-minified release APK `app/build/outputs/apk/release/app-release.apk` (`< 6 MB`, `versionCode = 24`, `versionName = "3.1.0-autonomous-ai-os"`, exact OTA signer SHA-256 `6f8586bb84555b1f7cc1ee852d3ac4fdb468f5a8d38b5f347a910729490e276b`).

- [ ] **Step 1: Update version assertions in Android & VPS tests first (RED)**
  - Update `SuperpowersTask5OrchestrationTest.kt` (`versionCode = 24`, `3.1.0-autonomous-ai-os`), `SuperpowersTask3ProtocolsRepoTest.kt` (`NetSentinelOS/3.1.0`), and `vps-server/test_server.py` (`3.1.0-autonomous-ai-os`).
  - Run tests and verify expected RED on version mismatch.

- [ ] **Step 2: Apply version bump & R8 ProGuard audit**
  - Update `app/build.gradle.kts`, `VpsSyncClient.kt`, `vps-server/server.py`, and audit `app/proguard-rules.pro`.

- [ ] **Step 3: Run full Gate 1 verification (GREEN)**
  - Run: `python -W error::ResourceWarning -m unittest -v vps-server\test_server.py` -> Expect `21/21 PASS`, `0` ResourceWarnings.
  - Run: `.\gradlew.bat :app:testDebugUnitTest :app:lintDebug :app:assembleRelease -PSENTINEL_ALLOW_LEGACY_OTA_SIGNING=true --rerun --console=plain` -> Expect `BUILD SUCCESSFUL`, `0` failures, `0` lint errors, `lintVitalRelease` clean.
  - Inspect `app/build/outputs/mapping/release/seeds.txt` confirming retention of `AiRepairProposal$$serializer`, `AiAutoActionRecord$$serializer`, `AiAutonomyOrchestrator`, `SentinelSqliteStore`, `MainViewModel`, `WebViewSessionHolder`.
  - Verify R8 `app-release.apk` `< 6 MB`, `apksigner verify --print-certs` SHA-256 == `6f8586bb84555b1f7cc1ee852d3ac4fdb468f5a8d38b5f347a910729490e276b`, `TRACKED_APK_COUNT = 0`, `RAW_COLLECT_AS_STATE = 0`, `REAL_SECRET_HITS = 0`.

- [ ] **Step 4: Commit Task 6**
  - `git add ...; git commit -m "chore(release): bump NetSentinel OS to v3.1.0-autonomous-ai-os (code 24) and verify R8 keep rules"`
