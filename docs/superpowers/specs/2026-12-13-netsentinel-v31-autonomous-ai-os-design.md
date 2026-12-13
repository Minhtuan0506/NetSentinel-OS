# Design Spec: NetSentinel OS v3.1.0 — Deep Autonomous AI OS & Ultra-Minimal Consumer UI

- **Date:** 2026-12-13
- **Version Target:** `versionCode = 24`, `versionName = "3.1.0-autonomous-ai-os"` (in-place OTA upgrade from `v3.0.0-2027-flagship`, `versionCode = 23`)
- **Baseline:** `main` (`41e656f`), preserving all v3.0.0 security invariants, SQLite WAL storage, dual-stack NIO VPN, Multi-Provider AI Hub, and full 5-tab IT Pro mode.

---

## 1. Intent & Why

After real-device use of `v3.0.0`, two core gaps remain:
1. **AI is still too passive and shallow:** On app launch, background `Watchdog` and `AiAutoObserver` default to `OFF`; no automatic initial cycle runs on startup; even when background Watchdog AI runs, it only writes chat text/alerts and never executes safe/reversible fixes, never verifies/rolls back fixes, and never surfaces self-initiated repair proposals to Consumer users.
2. **Consumer (`SIMPLE`) UI is cluttered and has display bugs:** The Shield toggle is duplicated across 3 screens (`Trang chủ`, `Bảo vệ`, `Cài đặt`); `Bảo vệ` dumps 5 long sections (40+ cards) with IT jargon (`Playbooks`, `Full DPI`, `VPS`, `Telemetry`); the 3-line top header, 3-column status row (`CompactEverydayPill`), side-by-side `FilterChip`s, and 3-control Device Card button rows clip/truncate Vietnamese text (`...`) on standard `360–412dp` portrait screens; and `Trang chủ` stacks 8–9 competing cards including a giant multi-section report wall.

**User-Approved Direction:**
- **Autonomy Boundary (User Choice #1):** Full autonomous self-management for safe & reversible fixes (auto-start, auto-sense, auto-block external WAN threats/malicious domains/C2/phishing/IOCs, auto-enable safe Shield Packs, auto-heal AI models, auto-apply verified reversible router fixes) **+** 1-tap **"AI đề xuất sửa"** approval cards for destructive/high-impact actions, Android OS VPN permission, AND newly joined untrusted LAN devices / Camera WAN isolation (**User Choice #1 on Builder Check Q1**, preventing accidental disconnects of family phones or cloud cameras).
- **Consumer UX (User Choice: Phương án 1):** Ultra-minimal, glitch-free **3-Tab** Consumer UI (`Trang chủ` • `Thiết bị` • `Cài đặt`) with zero clipping, zero overlap, zero triple duplication, and zero IT jargon — while preserving **IT Pro Mode** (`5 tabs`) intact.

---

## 2. Goals, Non-Goals & Anti-Goals

### Goals
1. **Unified Always-On Autonomous AI Core (`AiAutonomyOrchestrator`):**
   - Single `Sense → Decide → Act → Verify → Propose` orchestrator shared by foreground (`MainViewModel` startup / network switch) and 24/7 background (`BackgroundWatchdogService`), subsuming Watchdog's standalone Playbook execution loop so there is zero double-execution or duplicate notification.
   - **Defaults ON** for fresh installs and one-time upgrade bootstrap (`autonomy_v31_bootstrapped` in `kv_meta`), while permanently honoring explicit user opt-out.
   - **Dual-Engine (Cloud Multi-Provider Hub + Zero-Key Offline Brain):** Works 100% with OpenAI / Gemini Native / Anthropic Native (with failover & circuit breaker) AND seamlessly falls back to / operates in zero-key Offline Autonomous Mode (`OfflineRemediationEngine` + `BehavioralBaselineEngine` + `AutomationPlaybookEngine`).
   - **Strict `AutonomyActAllowlist` & LAN-vs-WAN Safety Filter:** Autonomous `Act` executes ONLY verified reversible operations with real undo tokens; ALL local LAN peer-IP blocks (`!isTrusted` strangers) and Camera WAN isolations (`MIKROTIK_ISOLATE_WAN`) are intercepted and converted into 1-tap `QUARANTINE_STRANGER` / `HIGH_RISK_ROUTER_ACTION` proposals rather than silently disconnecting local family devices or cloud cameras.
   - **Self-Initiated Repair Proposals (`AiRepairProposal`) + Unified Timeline (`AiAutoActionRecord`) + 1-Tap Undo:** Clear, deduplicated, profile-scoped proposal queue surfaced at the top of Consumer Home (max 5 active items) and via cooldown-guarded 1-tap notifications, paired with a plain-Vietnamese autonomous timeline with real 1-tap Undo.
2. **Ultra-Minimal, Glitch-Free 3-Tab Consumer UI:**
   - Consolidate `ConsumerNavTab` from 4 → **3 tabs**: `HOME("Trang chủ")`, `DEVICES("Thiết bị")`, `SETTINGS("Cài đặt")`.
   - Fix floating bottom bar overlap via `Scaffold(bottomBar = ...)`, slim 1-row `ConsumerTopHeader`, wrap-safe status chips, zero-truncation 2-button Device cards, single Shield control card in Settings (with a clean `"Mục đang chặn & Cảnh báo"` sheet so users can always unblock any rule or inspect any alert without switching to IT Pro).
   - Keep interactive user Q&A (`lastFinalUserReport`) cleanly separated from background Watchdog ticks and immediately visible on Consumer Home when the user asks a question or taps `"AI kiểm tra"` on a device.
3. **Zero-Regression Release & Upgrade (`v3.0.0` → `v3.1.0`):**
   - Lossless SQLite WAL migration DB v1 → DB v2 (`ai_auto_actions`, `ai_proposals`), R8 release APK `< 6 MB`, exact OTA signer SHA-256 (`6f8586bb84555b1f7cc1ee852d3ac4fdb468f5a8d38b5f347a910729490e276b`), `0` raw `.collectAsState(`, `0` lint errors, full JVM + VPS + Android 16 Emulator E2E PASS.

### Non-Goals
- Changing VPS server wire protocol (existing v3.0.0 VPS SOC Fleet Console remains 100% compatible; bump `VpsSyncClient.CLIENT_VERSION` to `"3.1.0"`).
- Redesigning the 5 IT Pro expert tabs (preserve them intact and wire the new proposal/autonomy status flows cleanly).
- Bypassing Android OS `VpnService.prepare()` consent dialog (handled cleanly via 1-tap `ENABLE_VPN_SHIELD` proposal).
- Auto-executing `HIGH_IMPACT` destructive actions or arbitrary SSH/OpenWrt CLI mutations without explicit 1-tap approval.

### Anti-Goals
- Silently cutting off a newly connected family phone/guest device or cloud camera (EZVIZ/Imou) during background scans.
- Background Watchdog ticks wiping out an explicit user Q&A answer (`lastFinalUserReport`).
- Re-enabling Watchdog or AI Autonomy after the user explicitly turns them OFF.
- Runaway battery/token burn (missing posture-fingerprint gate, Doze guard, cooldown, or shared cycle mutex).
- Any button text clipped to `...` on `360dp` portrait screens, floating bottom bar overlapping cards/inputs, or IT jargon (`Playbooks`, `Full DPI`, `VPS`, `Model AI`, `SNMP`, `CIDR`) exposed by default on Consumer Home.
- Android 14+/16 `ForegroundServiceStartNotAllowedException` crashes.

---

## 3. Approaches Considered

| Approach | Summary | Tradeoffs | Verdict |
|---|---|---|---|
| **Approach 1 (Selected)** | Unified `AiAutonomyOrchestrator` (foreground + 24/7 background, online + offline, strict reversible `AutonomyActAllowlist` + `AiRepairProposal` queue + 1-tap Undo) **+** rebuilt **3-Tab** Consumer UI (`Trang chủ` • `Thiết bị` • `Cài đặt`) fixing all display/duplication/jargon bugs. | Touches autonomous AI core, SQLite v2, and `ConsumerSimpleScreens.kt` (~6 TDD tasks), cleanly solving both deep autonomy and ultra-simple glitch-free UX. | **Approved by User (`Phương án 1`)** |
| **Approach 2** | Same AI core + **Zero-Tab** single vertical screen (Devices & Settings in modal sheets). | Maximum minimalism, but managing 15–20 devices or Shield rules inside bottom sheets feels cramped. | Rejected |
| **Approach 3** | Keep v3.0.0 4-Tab layout; only enable Watchdog by default and tweak font/padding. | Fastest, but `Bảo vệ` remains a 5-section, 40-card wall and triple-duplicated Shield controls stay messy. | Rejected |

---

## 4. Detailed Architecture & Design

### 4.1 Data Models (`NetworkModels.kt`)

1. **`ConsumerNavTab` (3 tabs):**
   ```kotlin
   @Serializable
   enum class ConsumerNavTab(val labelVi: String) {
       HOME("Trang chủ"),
       DEVICES("Thiết bị"),
       SETTINGS("Cài đặt")
   }
   ```
2. **Self-Initiated Repair Proposals (`AiRepairProposal`):**
   ```kotlin
   @Serializable
   enum class AiProposalKind {
       HIGH_RISK_APP_COMMAND,   // Wraps AiAppCommand (requiresExplicitConfirm = true)
       HIGH_RISK_ROUTER_ACTION, // Wraps AiRouterAction (HIGH_IMPACT, non-reversible router fix, or Camera WAN isolation)
       ENABLE_VPN_SHIELD,       // AI added rules/packs while VPN off or DNS_GUARD needs FULL_DPI
       OPEN_MODEM_BROWSER,      // Router issue detected without API/SSH credentials -> 1-tap AI Browser
       QUARANTINE_STRANGER,     // Untrusted new LAN device or risky camera -> 1-tap Block / Trust / Dismiss
       SUGGESTED_FIREWALL_RULE  // Advisory fleet IOC or moderate rule awaiting confirmation
   }

   @Serializable
   enum class AiProposalStatus { PENDING, APPROVED, DISMISSED, EXPIRED }

   @Serializable
   data class AiRepairProposal(
       val id: String,
       val dedupKey: String,          // e.g. "VPN_SHIELD:FULL_DPI", "STRANGER:aa:bb:...", "CAMERA_ISO:192.168.1.50"
       val profileId: String,
       val kind: AiProposalKind,
       val severity: AlertSeverity = AlertSeverity.WARNING,
       val titleVi: String,           // Plain Vietnamese, max ~70 chars, zero IT jargon
       val reasonVi: String,          // 1-2 plain sentences why AI proposes this
       val impactVi: String = "",     // Explicit impact warning for HIGH_IMPACT
       val actionLabelVi: String,     // Short wrap-safe primary label (<= 20 chars)
       val secondaryLabelVi: String = "", // Optional secondary action (e.g., "Là máy nhà mình" for QUARANTINE_STRANGER)
       val dismissLabelVi: String = "Bỏ qua",
       val requiresBiometric: Boolean = false,
       val isHighImpact: Boolean = false,
       val targetMode: VpnInspectionMode? = null,
       val targetUrl: String = "",
       val targetDeviceIp: String = "",
       val suggestedRule: AiSuggestedRule? = null,
       val routerAction: AiRouterAction? = null,
       val appCommand: AiAppCommand? = null,
       val status: AiProposalStatus = AiProposalStatus.PENDING,
       val createdAtMs: Long = System.currentTimeMillis(),
       val expiresAtMs: Long = 0L,
       val sessionId: String = "",
       val profileEpoch: Long = 0L
   )
   ```
   - **Fail-Closed Persistence Rule:** Proposals with `isHighImpact == true` (`HIGH_RISK_APP_COMMAND`, `HIGH_RISK_ROUTER_ACTION` marked `HIGH_IMPACT`) are strictly session-bound in memory (`sessionId`, `profileId`, `profileEpoch` checked before execution and stripped on SQLite save/load, matching `pendingHighRiskCommands`). Non-destructive proposals (`ENABLE_VPN_SHIELD`, `OPEN_MODEM_BROWSER`, `QUARANTINE_STRANGER`, `SUGGESTED_FIREWALL_RULE`) persist per-profile in SQLite and auto-expire when their underlying condition clears.

3. **Unified Autonomous Action Timeline (`AiAutoActionRecord`):**
   ```kotlin
   @Serializable
   data class AiAutoActionRecord(
       val id: String,
       val profileId: String,
       val timestampMs: Long = System.currentTimeMillis(),
       val source: String = "AI_AUTONOMOUS", // AI_CLOUD | AI_OFFLINE | PLAYBOOK | SELF_HEAL
       val titleVi: String,                  // Plain Vietnamese: "Đã chặn tên miền lừa đảo evil.vn"
       val detailVi: String = "",            // Optional 1-line post-fix verification proof
       val verifiedOk: Boolean = true,
       val undoToken: String = "",           // APP_FIREWALL_RULE_ID: | PACK_ENABLE: | PLAYBOOK_RUN: | AI_MODEL_SELECT: | ROUTER_ROLLBACK:
       val undoPayload: String = "",         // Structured rollback metadata (e.g., JSON/spec for ROUTER_ROLLBACK)
       val undone: Boolean = false
   )
   ```

4. **Per-Profile Autonomy State vs Global Autonomy Prefs *(Engineering Calls #3, #4, #7)*:**
   - **Global (`AiAutoObserverConfig` & `SentinelGlobalPrefsSnapshot`):**
     - `AiAutoObserverConfig`: `enabled = true`, `cooldownMinutes = 10`, `notifyOnHighRisk = true`, `aiAutoFixSafeEnabled = true`, `autonomousStartupSweepEnabled = true`, `userCustomizedAutonomy: Boolean = false`.
     - `SentinelGlobalPrefsSnapshot`: add persisted `watchdogDesiredEnabled: Boolean = true` (separate from ephemeral `_watchdogRunning` so IT Pro users can pause Watchdog independently without `onAppForegrounded()` overriding them!).
     - `AiAdvancedSettings`: keep `authorityLevel` default at `AiAuthorityLevel.SAFE_AUTO` for interactive IT Pro chat *(Engineering Call #1)* so chat never silently runs unprompted `APP_VPN_CONTROL` / `AI_MODEL_CONFIGURE` unless the user explicitly enables `FULL_AUTOPILOT`, while `AiAutonomyOrchestrator` uses its own strict reversible `AutonomyActAllowlist`!
   - **Per-Profile (`NetworkProfile`):**
     - Add `lastAutonomousCycleMs: Long = 0L`, `lastAutonomousMode: String = ""` (`"CLOUD_HUB"` / `"OFFLINE_BRAIN"` / `"PAUSED"`), `lastAutonomousSummaryVi: String = ""`, `lastObservedFingerprint: String = ""`, `aiAutoActions: List<AiAutoActionRecord> = emptyList()`, `aiProposals: List<AiRepairProposal> = emptyList()`.
     - Switching from freshly scanned Home Wi-Fi (Profile A) to unscanned Office Wi-Fi (Profile B) therefore triggers Profile B's autonomous cycle immediately with zero cross-profile interference!
   - **Live UI Flow (`AiAutonomyRuntimeStatus`):**
     ```kotlin
     data class AiAutonomyRuntimeStatus(
         val active: Boolean = true,
         val runningCycle: Boolean = false,
         val stageLabelVi: String = "",        // "AI đang tự bảo vệ 24/7" / "AI đang kiểm tra mạng..." / "Tự động đang tắt"
         val engineMode: String = "OFFLINE_BRAIN", // "CLOUD_HUB" | "OFFLINE_BRAIN" | "PAUSED"
         val lastCycleAtMs: Long = 0L,
         val lastSummaryVi: String = "",
         val autoFixedCount24h: Int = 0,
         val pendingProposalCount: Int = 0
     )
     ```

---

### 4.2 Persistence & Lossless Upgrade (`SentinelStateStore.kt`, `SentinelSqliteStore.kt`, `SentinelRepository.kt`)

- **SQLite Schema Version `1 → 2` (`SentinelSchemaSql.DATABASE_VERSION = 2`):**
  - Add 2 profile-scoped tables with `FOREIGN KEY(profile_id) REFERENCES profiles(id) ON DELETE CASCADE`:
    1. `ai_auto_actions (id TEXT PRIMARY KEY, profile_id TEXT NOT NULL, timestamp_ms INTEGER NOT NULL, payload_json TEXT NOT NULL)` + index `(profile_id, timestamp_ms DESC)`. Retain max `50` entries per profile.
    2. `ai_proposals (id TEXT PRIMARY KEY, profile_id TEXT NOT NULL, dedup_key TEXT NOT NULL, created_at_ms INTEGER NOT NULL, payload_json TEXT NOT NULL)` + index `(profile_id, created_at_ms DESC)`. Persist ONLY non-`isHighImpact` proposals (retain max `20` per profile; dismissed `dedupKey` suppresses re-proposing the same item for 24h unless severity escalates to `CRITICAL`).
  - `onUpgrade(db, oldVersion, newVersion)` executes idempotent `CREATE TABLE IF NOT EXISTS` / `CREATE INDEX IF NOT EXISTS` — 100% lossless upgrade from `v3.0.0` DB v1.
- **One-Time Upgrade Bootstrap *(Engineering Call #4)*:**
  - On first `v3.1.0` load when `kv_meta["autonomy_v31_bootstrapped"] != "1"`:
    - If the existing `v3.0.0` user had explicitly opted out (`authorityLevel == ADVISORY_ONLY` OR `aiAutoFixSafeEnabled == false`), **preserve their opt-out** (`aiAutoObserver.enabled = false`, `watchdogDesiredEnabled = false`).
    - Otherwise, promote `aiAutoObserver.enabled = true`, `aiAutoFixSafeEnabled = true`, `watchdogDesiredEnabled = true` ONCE.
    - Stamp `kv_meta["autonomy_v31_bootstrapped"] = "1"` immediately. Any subsequent user toggle sets `userCustomizedAutonomy = true` and is permanently respected across restarts.
- **Per-Profile Lifecycle & Auto-Reconciliation:**
  - `reconcileResolvedProposals()` automatically expires/removes `ENABLE_VPN_SHIELD` once `vpnRunning` matches `targetMode`, expires `QUARANTINE_STRANGER` once the device is marked trusted or blocked, and expires `SUGGESTED_FIREWALL_RULE` once an equivalent enabled rule exists.
  - `deleteProfile()` and `resetCurrentNetworkData()` clear all `ai_auto_actions` and `ai_proposals` for that profile cleanly.

---

### 4.3 Deep Autonomous AI Core (`AiAutonomyOrchestrator.kt`)

A pure-Kotlin engine (`com.lanwan.sentinel.engine.soc.AiAutonomyOrchestrator`) unifies foreground and background autonomy behind **one shared per-profile mutex (`autonomyCycleMutex`)** *(Engineering Call #7)* so `MainViewModel.init`, `onAppForegrounded()`, network-switch reconcile, and `BackgroundWatchdogService` NEVER run colliding LAN/AI cycles.

#### Trigger Matrix
| Trigger | Entry Point | Coordination / Gate | Action |
|---|---|---|---|
| **App Foreground** | `MainViewModel.onAppForegrounded()` | If `aiAutoObserver.enabled && watchdogDesiredEnabled`, safely start `BackgroundWatchdogService` (`try/catch` for Android 14+ FGS). Let `refreshNetworkAndWan` finish sensor population first; if active profile has `lastAutonomousCycleMs == 0L` or `now - lastAutonomousCycleMs >= cooldownMinutes` and mutex is free -> run cycle. | `Sense → Decide → Act → Verify → Propose` (does NOT touch `lastFinalUserReport`) |
| **Network / Wi-Fi Switch** | `ProfileLifecycleCoordinator` + `BackgroundWatchdogService` | Debounced 3s after switch; skips if disconnected or `aiAutoObserver.enabled == false`; acquires `autonomyCycleMutex`. | Fresh profile sweep + autonomous cycle |
| **24/7 Background Tick** | `BackgroundWatchdogService` | ~60s tick: skips heavy probes in Doze; **subsumes Watchdog's standalone `AutomationPlaybookEngine` block** *(Engineering Call #2)*; runs full autonomous decision when posture fingerprint changes, Playbook trigger fires, CRITICAL incident (`90s` cooldown), or normal cooldown (`cooldownMinutes`, default `10m`) elapses. | `Sense → Decide → Act → Verify → Propose` (never overwrites `lastFinalUserReport`, never emits UI tab navigation) |
| **Manual User Prompt / `"Quét & tối ưu ngay"` / Device `"AI kiểm tra"`** | `AiCommandOsDispatcher.runAiAutopilotRequest()` | Cancels any in-flight autonomous cycle for same profile, runs full 360° Two-Pass ReAct Investigation, writes `lastFinalUserReport` (visible immediately in Consumer Q&A Answer Card!). If `aiAutoObserver.enabled == false`, runs read-only `Sense → Propose` without silent `Act` *(Engineering Call #3)*. | Interactive Full Investigation + visible Q&A Card + Proposals |

#### Strict Autonomous `Act` Allowlist & LAN-vs-WAN Safety Filter *(User Choice #1 + Engineering Calls #1, #5)*
Autonomous `Act` runs ONLY when `aiAutoObserver.enabled && aiAutoObserver.aiAutoFixSafeEnabled` and obeys this exact contract:
1. **Auto-Executed Automatically (Reversible, Verified Undo):**
   - **External WAN Threats (`BLOCK_DOMAIN`, external `BLOCK_IP`, external `BLOCK_PORT`):** Verified malicious/phishing/C2 domains & external WAN IPs (strictly excluding core safe domains, local RFC1918/link-local/ULA LAN peer IPs, and UPnP port 80/8080!). Undo token: `APP_FIREWALL_RULE_ID:<id>`.
   - **Safe Shield Packs (`MALWARE_C2`, `PHISHING_VN`):** Auto-enabled when malware/C2/phishing threat signals fire (rebuilding `CompiledFirewallIndex` immediately). Undo token: `PACK_ENABLE:<packId>`.
   - **Playbook Safe Actions (`TIMED_PCAP_60S`, `TARGETED_DEEP_AUDIT`, `SHIELD_PACK_ENABLE`, external `TEMP_DPI_QUARANTINE_TTL`):** Executed through `AiAutonomyOrchestrator` (replacing Watchdog's duplicate loop). Undo token: `PLAYBOOK_RUN:<runId>`.
   - **Headless Safe App Commands:** `AI_MODEL_AUTO_FALLBACK`, `AI_MODEL_SELECT` (auto-healing dead AI models), `APP_SLA_TARGET`, `PLAYBOOK_MANAGE`, `APP_DLP_THRESHOLD`, `APP_VPS_SYNC`, `APP_AUTO_PROFILE_SWITCH`. Undo token: `AI_MODEL_SELECT:<oldModel>` where applicable.
   - **Verified Reversible Router Primitives ONLY *(Engineering Call #5)*:** `MIKROTIK_DNS_HARDEN` (on `MIKROTIK_REST_HTTPS`, capturing exact previous DNS servers before write) and comment-tagged `MIKROTIK_FIREWALL_DROP_PORT` (on `MIKROTIK_REST_HTTPS`, tagging with `netsentinel-auto-<id>` for exact removal). Mandatory `captureAutoBackup` before write + Stage-3 post-fix DNS/reachability verification + automatic rollback on failure! Undo token: `ROUTER_ROLLBACK:<actionId>` with structured `undoPayload`.
2. **Intercepted & Converted to 1-Tap `AiRepairProposal` ("AI đề xuất sửa") — NEVER Auto-Executed:**
   - **New/Untrusted LAN Devices (`!isTrusted` local IPs) & Camera WAN Isolation (`MIKROTIK_ISOLATE_WAN`) *(User Choice #1)*:** Intercepted from both `OfflineRemediationEngine` and LLM outputs by an explicit `isLocalLanOrDeviceTarget()` policy filter and converted into `QUARANTINE_STRANGER` proposals (`actionLabelVi = "Chặn ngay"`, `secondaryLabelVi = "Là máy nhà mình"`, `dismissLabelVi = "Bỏ qua"` — or `HIGH_RISK_ROUTER_ACTION` for Camera WAN isolation with `"Cô lập Camera"`).
   - **All `HIGH_IMPACT` Router & App Actions:** `ROUTER_REBOOT`, `ROUTER_FACTORY_RESET`, `ROUTER_WIFI_PASSWORD_CHANGE`, `SSH_CLI` (including OpenWrt UCI changes — *Engineering Call #1*), non-REST router mutations without structured rollback (`MIKROTIK_BINARY_API` / generic connectors), `PROFILE_DELETE`, `PROFILE_RESET_DATA`, `WIPE_CREDENTIALS`, `DISABLE_SECURITY_SHIELD` → session-bound `isHighImpact = true` proposals requiring explicit 1-tap approval (+ biometric if `biometricLockEnabled`).
   - **Android VPN Consent / Tier Upgrade (`ENABLE_VPN_SHIELD`):** Whenever autonomous `Act` persists a block rule or Shield Pack while `!vpnRunning` (or adds IP/Port block while `vpnMode == DNS_GUARD`) → single deduplicated `ENABLE_VPN_SHIELD` proposal (`"Bật Lá chắn ngay"` / `"Nâng lên Bảo vệ toàn diện"`).
   - **Unmatched Router Issues (`OPEN_MODEM_BROWSER`):** Exposed router ports/TR-069/UPnP when no saved router credential matches → 1-tap `"Mở trang Modem cùng AI"`.
   - **Advisory VPS `fleet_iocs` (`SUGGESTED_FIREWALL_RULE`):** When `autoBlockFleetIocs == false`.

#### Keyless Offline Autonomy *(Engineering Call #3)*
- Remove the `!repo.isAiConfigured()` block from `AiCommandOsDispatcher.toggleAiAutoObserver(true)` and `ToolboxDiagnosticsController.setServiceStateIdempotent("AI_OBSERVER")`.
- `AiAutoSentinelEngine.shouldTriggerAutoAnalysis(...)` supports an explicit `allowOfflineBrain: Boolean = true` mode so Watchdog & foreground autonomy seamlessly run the Offline Brain when no API key is configured or when all Cloud AI Hub slots fail!

#### Unified 1-Tap Undo (`undoAutoAction(actionId)`)
- Single clean dispatcher handling ALL 5 undo tokens:
  - `APP_FIREWALL_RULE_ID:<id>` → `repo.deleteFirewallRule(id)` + rebuild `CompiledFirewallIndex`
  - `PACK_ENABLE:<packId>` → `repo.setShieldPackEnabled(pack, false)` + rebuild `CompiledFirewallIndex`
  - `PLAYBOOK_RUN:<runId>` → `undoPlaybookRun(runId)`
  - `AI_MODEL_SELECT:<oldModel>` → restores previous model on active slot
  - `ROUTER_ROLLBACK:<actionId>` → executes structured inverse command on `MIKROTIK_REST_HTTPS` (restore previous DNS / remove comment-tagged rule)
- Atomically marks `AiAutoActionRecord.undone = true` in SQLite.

---

### 4.4 Ultra-Minimal, Glitch-Free 3-Tab Consumer UI (`ConsumerSimpleScreens.kt` + `MainActivity.kt`)

#### Structural Layout & Overflow Fixes
1. **Proper `Scaffold(bottomBar = ...)` Architecture (`MainActivity.kt`):**
   - Move `ConsumerBottomBar` (and `HyperCapsuleBottomBar` for IT Pro if appropriate, or specifically Consumer shell first) into `Scaffold.bottomBar` (hidden when `imeVisible`) and apply `innerPadding` cleanly to the content `Box` and `SnackbarHost`. Eliminates floating bottom-bar overlap over cards/input boxes and removes hardcoded `bottom = 104.dp` hacks!
2. **Slim 1-Row `ConsumerTopHeader`:**
   - Left (`weight(1f)`): `"NetSentinel"` (18sp ExtraBold) + single clickable line `● <Tên mạng> ▾` (`maxLines = 1, Ellipsis`). Removes the 3rd `physicalSubtitle` line.
   - Right: Compact `IT` chip (`Icon(Terminal) + "IT"`, `minHeight = 48.dp`) + `48.dp` theme toggle circle. Guarantees `>= 200dp` width for left network label on `360dp` phones.
3. **3-Tab `ConsumerBottomBar` (`Trang chủ` • `Thiết bị` • `Cài đặt`):**
   - 3 spacious equal tabs (`~105dp` each — zero ellipsis).
   - Badge dots: Amber dot on `Trang chủ` if `pendingProposals.isNotEmpty()`; Crimson dot on `Thiết bị` if `unknownOnlineCount > 0`; Blue dot on `Cài đặt` if `otaUpdate != null`.

#### Tab 1 — `Trang chủ` (`ConsumerHomeScreen`): Strictly 4 Calm Blocks
- Optional slim top strip for OTA update or network-switch notice (max 1 line).
- **Block 1 — Unified AI Autonomous Status Hero Card:**
  - Top status pill: pulsing **`● AI Tự động 24/7`** (or `● AI đang kiểm tra...` / `○ Tự động đang tắt`).
  - Horizontal header row: `80.dp` `ConsumerScoreArcGauge` on left + `Column(weight(1f))` on right with concise plain-Vietnamese Headline (`17sp`, `maxLines = 2`) & 1-line summary (`12.5sp`, `maxLines = 2`).
  - Clean wrap-safe **3-metric inline bar** inside the hero (`Wi-Fi`, `Thiết bị`, `Tốc độ` with guaranteed-short labels like `"Khỏe"`, `"8 máy"`, `"120M"` — tapping opens Wi-Fi Sheet / Devices Tab / Speed Sheet, zero `360dp` truncation!).
  - Bottom full-width button `"Quét & tối ưu ngay"` (or live 3-step progress bar while running). Zero duplicate Shield toggle card!
- **Block 2 — `AI đề xuất sửa` Card *(ONLY rendered when `pendingProposals.isNotEmpty()`)*:**
  - Up to 3 visible cards (+ `"Xem thêm (+N)"` expandable).
  - Plain-Vietnamese title (`maxLines = 2`), reason (`maxLines = 3`), optional `⚠ impactVi`, and wrap-safe full-width action buttons:
    - Primary button (`actionLabelVi`, `maxLines = 2`, `weight(1f)`) + optional secondary (`secondaryLabelVi`, e.g. `"Máy nhà mình"`) + compact `"Bỏ qua"`.
    - Approving `HIGH_IMPACT` verifies `sessionId`/`profileId`/`profileEpoch` + biometric gate (when `bioLock = true`), executes, logs to `AiAutoActionRecord`, and removes proposal cleanly.
- **Interactive Q&A Answer Card *(ONLY shown when user explicitly asked AI / tapped `"Quét & tối ưu ngay"` / tapped Device `"AI kiểm tra"` — Engineering Call #2)*:**
  - Renders right above Block 4 (or right below Block 2) with a clean `"Đóng"` button so interactive user Q&A answers are IMMEDIATELY visible after SSE streaming completes — NEVER buried in a collapsed drawer and NEVER overwritten by background Watchdog ticks!
- **Block 3 — `AI vừa tự xử lý cho bạn` Card:**
  - Top 3 `AiAutoActionRecord`s in plain Vietnamese + timestamp + compact `Hoàn tác` pill (`!undone && undoToken.isNotBlank()`), plus `"Xem tất cả (N)"` sheet when > 3 records exist.
  - Empty state: single calm green row (`"AI đang tự động theo dõi 24/7 — mạng ổn định, chưa phát hiện mối nguy nào."`).
- **Block 4 — 1-Line Ask AI Bar:**
  - Clean rounded input `"Nhắn yêu cầu cho AI..."` + `Gửi` button (zero 5-chip technical scroll bar!). Live SSE streaming preview renders right above while responding.

#### Tab 2 — `Thiết bị` (`ConsumerDevicesScreen`) — Zero-Truncation Cards
- Top summary card (`"8 thiết bị đang kết nối • 1 máy lạ"`) + full-width `"Quét lại thiết bị"` button.
- Each Device Card:
  - Row 1: `40.dp` icon + `Column(weight(1f))`:
    - Line 1: `dev.displayName` (`14sp Bold`, full width, `maxLines = 1, Ellipsis`).
    - Line 2: Status Badge (`"Quen thuộc"` / `"Máy lạ"` / `"Đang tắt"`) + short vendor/type (`"Samsung • Điện thoại"`, `maxLines = 1, Ellipsis`). Badge NEVER crowds `displayName`!
  - Optional plain-Vietnamese 1-line warning (`⚠ ...`, `maxLines = 2`).
  - Bottom action row: **Strictly 2 equal spacious buttons** (`weight(1f)` each, short labels that NEVER clip on `360dp`):
    - Untrusted: `"Tin cậy"` + `"AI kiểm tra"`.
    - Trusted: `"Đổi tên"` + `"AI kiểm tra"`.
  - Tapping the card opens the clean Device Detail Bottom Sheet (`Đổi tên`, `Tin cậy / Máy lạ`, `Chặn IP`, `AI kiểm tra`, full issue list).

#### Tab 3 — `Cài đặt` (`ConsumerSettingsScreen`) — Strictly 3 Clean Cards
1. **Card 1 — AI Tự động Toàn quyền:**
   - Master Switch `"AI tự hoạt động & tự sửa 24/7"` (syncs `aiAutoObserver.enabled`, `aiAutoFixSafeEnabled`, `watchdogDesiredEnabled`, and starts/stops `BackgroundWatchdogService`).
   - Status badge: `"Đang dùng: AI Đám mây + Tự trị Offline"` or `"Chế độ Tự trị Offline (không cần Key)"`.
   - Single button `"Cài đặt Khóa AI"` → opens a clean `ModalBottomSheet` for API Key / Base URL / Model selection (preserving `AiDraftGuard` & `AiHubConfig` sync).
2. **Card 2 — Lá chắn Bảo vệ *(The SINGLE Shield section in Consumer Mode — Engineering Call #6)*:**
   - Master Shield Switch (`vpnRunning`) + `"Đã chặn: N"` pill.
   - Wrap-safe mode selector (`HyperSinglePillTabs` `"Lá chắn nhẹ"` / `"Bảo vệ toàn diện"` — replacing cramped side-by-side `FilterChip`s!).
   - Collapsible `"Gói chặn tự động (X/5)"` toggles in plain Vietnamese (5 Shield Packs, zero `"Playbooks"` / `"Telemetry"` / `"VPS"` jargon).
   - Compact row **`"Mục đang chặn (N) & Cảnh báo (M)"`** → opens a clean bottom sheet listing all active firewall rules (with 1-tap `"Bỏ chặn"`) and recent alerts (with 1-tap `"Hỏi AI"`), ensuring Consumer users can always unblock any rule or review alerts without entering IT Pro mode!
3. **Card 3 — Mạng, Modem & Chế độ Kỹ sư IT:**
   - `"Tự nhớ từng mạng Wi-Fi"` toggle (`autoProfileSwitch`).
   - `"Mở trang cài đặt Modem / Wi-Fi (cùng AI)"` button.
   - `"Chuyển sang Chế độ Kỹ sư IT (5 tab)"` Indigo primary button.
   - Compact `"Cập nhật ứng dụng (v3.1.0)"` row with `"Kiểm tra"` / `"Cập nhật ngay"`.

#### Updated Deep-Link Router (`ConsumerDeepLinkRouter`) *(Engineering Call #6)*
- `"HOME"`, `"AUTOPILOT"`, `"PROPOSALS"` → `ConsumerNavTab.HOME`.
- `"AI_SOC"`, `"AI_ASK"` → `ConsumerNavTab.HOME` (`openAiSheet = true` for `"AI_ASK"`, focus interactive Q&A for `"AI_SOC"`).
- `"ALERTS"`, `"IDS"` → `ConsumerNavTab.HOME` (`openAlertsSheet = true`).
- `"DEVICES"`, `"LAN"`, `"WIFI"`, `"MESH"` → `ConsumerNavTab.DEVICES`.
- `"SETTINGS"`, `"OTA"` → `ConsumerNavTab.SETTINGS`.
- `"PROTECTION"`, `"SHIELD"`, `"PLAYBOOKS"` → `ConsumerNavTab.SETTINGS` (`focusShield = true`).
- `"FIREWALL"`, `"PACKETS"` → `ConsumerNavTab.SETTINGS` (`openBlockedRulesSheet = true`).
- `"AI_HUB"`, `"AI_SETTINGS"` → `ConsumerNavTab.SETTINGS` (`openAiKeySheet = true`).
- `"MODEM_BROWSER"`, `"BROWSER"` → `ConsumerNavTab.HOME` (`openModemBrowser = true`).

---

## 5. Security, Privacy & Platform Constraints

1. **Fail-Closed `HIGH_IMPACT` Boundary:** `AiAutonomyOrchestrator` structurally refuses to auto-execute `ROUTER_REBOOT`, `ROUTER_FACTORY_RESET`, `ROUTER_WIFI_PASSWORD_CHANGE`, `SSH_CLI`, `PROFILE_DELETE`, `PROFILE_RESET_DATA`, `WIPE_CREDENTIALS`, `DISABLE_SECURITY_SHIELD`, LAN peer-IP blocks, or Camera WAN isolation — always surfacing them as explicit 1-tap `AiRepairProposal`s (with session/profile/epoch validation and biometric prompt when `biometricLockEnabled = true`).
2. **Android 14+/16 FGS Safety:** Auto-starting `BackgroundWatchdogService` happens strictly from foreground `Activity`/`ViewModel` lifecycle wrapped in `try/catch` (`ForegroundServiceStartNotAllowedException` / `SecurityException`), degrading gracefully to foreground-only autonomous cycles if restricted.
3. **Zero Background UI Hijacking:** Background cycles never emit `AiUiEvent` tab switches or open WebView/Modem Browser unexpectedly.
4. **Doze & Battery Hygiene:** Background ticks respect `PowerManager.isDeviceIdleMode`, per-profile posture fingerprints, `cooldownMinutes`, failure backoff, and the shared `autonomyCycleMutex`.
5. **Existing v3.0.0 Invariants Preserved:** Frame-0 `FLAG_SECURE`, HTTPS-only AI Hub (`validateHttpsUrl`), per-profile TOFU pinning, zero raw `.collectAsState(`, constant-time OTA signer lineage verification, `TRACKED_APK_COUNT = 0`, `REAL_SECRET_HITS = 0`, R8 APK `< 6 MB`.

---

## 6. Decisions Left to the Builder

- Clean file split of `ConsumerSimpleScreens.kt` (e.g., `ConsumerHomeScreen.kt`, `ConsumerDevicesAndSettingsScreens.kt`, `ConsumerSheets.kt`) so every UI file stays compact (`< 800` lines) and maintainable.
- Exact Vietnamese phrasing polish for status/action strings while keeping labels short (`<= 20 chars` on buttons) and jargon-free.
- Updating existing v3.0.0 unit tests tied to old 4-tab `ConsumerNavTab` or old `enabled = false` / `CLIENT_VERSION = "3.0.0"` assertions while adding full real-object TDD test suites covering `AiAutonomyOrchestrator`, LAN-vs-WAN proposal interception, SQLite v1→v2 lossless migration, `autonomy_v31_bootstrapped` opt-out preservation, unified 5-token Undo, and 3-tab Consumer UI routing/layout logic.
