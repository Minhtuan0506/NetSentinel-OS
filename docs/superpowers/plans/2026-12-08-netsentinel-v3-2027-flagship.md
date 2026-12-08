# NetSentinel OS v3.0.0 ("2027 Flagship") Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Upgrade NetSentinel OS from `v2.6.1` (`df93a7c`) to `v3.0.0-2027-flagship` (`versionCode = 23`), closing all 6 Critical, 8 Important, 7 Minor, 6 deferred minor, 11 UI/UX bugs and 13 unwired backend-to-UI loops while delivering a dual-stack NIO VPN + $O(L)$ Shield Packs, SQLite WAL storage, modular `MainViewModel`, proactive Baselines/Playbooks/Streaming AI Hub, 2027 Obsidian Glass/Ceramic Mist WCAG AA UI with 4 interactive Canvas charts, and VPS SOC Fleet Console v3.

**Architecture:** Five integrated tracks structured into 9 sequential TDD tasks from bottom data plane and storage up through domain engines, proactive AI, 6 ViewModel coordinators, 2027 Compose UI, and the VPS FastAPI SOC Fleet Hub. Zero mocks/stubs; zero Room/KSP/TensorFlow/SPA bloat; strict Fail-Closed safety and per-profile isolation throughout.

**Tech Stack:** Android Kotlin 2.0.21, Jetpack Compose (BOM `2024.10.01`, `lifecycle-runtime-compose:2.8.7`), native Android `SQLiteOpenHelper` (WAL), Java NIO `Selector`, `kotlinx-serialization-json:1.7.3`, JSch `0.2.20`, JUnit 4 + `kotlinx-coroutines-test`, Python 3.12 + FastAPI + SQLite WAL + Uvicorn.

**Spec:** `docs/superpowers/specs/2026-12-08-netsentinel-v3-2027-flagship-design.md`

---

## Global Constraints

- **Seamless OTA Upgrade:** `applicationId = "com.lanwan.sentinel"`, `versionCode = 23`, `versionName = "3.0.0-2027-flagship"`, same OTA signer (`6f8586bb84555b1f7cc1ee852d3ac4fdb468f5a8d38b5f347a910729490e276b` via `-PSENTINEL_ALLOW_LEGACY_OTA_SIGNING=true` unless release keystore is set), R8 release APK `< 6 MB`, `REAL_SECRET_HITS=0`, `TRACKED_APK_COUNT=0`.
- **Zero-Mock / Zero-Bloat:** No Room/KSP/kapt, no TensorFlow/GGUF, no third-party Compose chart libs, no VPS SPA/Node build, no `python-multipart`; every metric/chart/pack/playbook/fleet card uses real runtime data.
- **Lossless Migration:** Upgrade `v2.6.1 → v3.0.0` automatically migrates `sentinel_state_v2.json` → `sentinel_v3.db` (renaming legacy file to `sentinel_state_v2.json.migrated` only after verified commit) and `ai-provider.enc` → `AiHubConfig` with zero data loss; `FLAG_SECURE` stays applied synchronously on frame 0.
- **Fail-Closed Safety:** All `HIGH_IMPACT` actions (reboot, factory reset — `no-defaults=no` across REST/Binary/SSH, Wi-Fi password change, deleting credentials/profiles, disabling shields, UPnP port delete, cross-origin AI `baseUrl`/`apiKey` edits, SSH/TLS changed-key override) require explicit human + biometric/PIN confirmation and are structurally unrepresentable in Playbooks and VPS `/sync-bundle`.
- **Per-Profile Isolation:** All devices, alerts, local rules, Shield Pack selections, baselines, playbooks, domain stats, SSH known-hosts, LAN TLS pins, and VPS sync payloads are strictly scoped by `networkProfileId` / `networkKey`.
- **User Product Decisions:** Consumer (`SIMPLE`) uses **4 tabs** (`HOME`, `PROTECTION`, `DEVICES`, `SETTINGS`); Playbooks ship with **2/5 default-ON** (`DNS_OR_PROXY_HIJACK`, `WAN_LATENCY_DRIFT`) and **3/5 default-OFF**, and **never silently start/restart VPN** when manually OFF; VPS `fleet_iocs` default to **advisory IDS alert + 1-tap Block** with opt-in `autoBlockFleetIocs = false`.
- **VPS Backward Compatibility:** Preserve canonical `/api/v1/sentinel/snapshots` and `/api/v1/sentinel/policy` alongside aliases `/telemetry`, `/policies`, `PATCH /policy/{id}`, `/sync-bundle`; legacy `SENTINEL_API_TOKEN` downgrades to Agent-scoped when `SENTINEL_ADMIN_TOKEN` is set, and keeps Admin fallback otherwise.

## Review Focus

1. **Corrupt/truncated `sentinel_state_v2.json` during migration & frame-0 `FLAG_SECURE`:** Truncated legacy JSON must fail-safe into a valid default profile without crashing or deleting the corrupt file, and `flagSecureEnabled` must load synchronously from lightweight prefs before `setContent {}` (pinned in Task 1).
2. **Malformed/non-QUIC `UDP/443` payloads (DTLS, WireGuard, STUN, bad lengths):** `DpiInspector.extractQuicInitialSni()` and NIO UDP handler must never throw uncaught crypto/bounds exceptions or stall the `Selector` loop; must fail-open to normal UDP forwarding (pinned in Tasks 2 & 3).
3. **Cross-profile gateway IP collision (`192.168.1.1` on Profile A vs Profile B) during SSH/TLS & Playbook Undo:** Pin lookups and Playbook rollback actions must bind strictly to `networkProfileId` and `profileSwitchEpoch` so Profile A pins/rules never leak into or falsely lock out Profile B (pinned in Tasks 1, 4, & 5).
4. **Partial/corrupt SSE lines & mid-stream 429/drop across multi-provider AI Hub:** Broken SSE frames or empty-content drops must trigger circuit-breaker failover cleanly without corrupting chat history or overwriting user form drafts (pinned in Tasks 5 & 8).
5. **Spoofed multi-hop `X-Forwarded-For` behind Nginx/Docker bridge + Agent Token privilege escalation:** `_client_ip()` must pick the rightmost non-trusted hop (ignoring forged leftmost IPs) and Agent Tokens must get HTTP `403` on every mutating policy/incident/agent endpoint (pinned in Task 9).

---

### Task 1: Core v3 Models, Encrypted Vault v3 & SQLite WAL Persistence (`C4`, Lossless Migration, Lock-Free Hot Path)

**Files:**
- Modify: `app/src/main/java/com/lanwan/sentinel/model/NetworkModels.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/data/CredentialVault.kt`
- Create: `app/src/main/java/com/lanwan/sentinel/data/SentinelStateStore.kt`
- Create: `app/src/main/java/com/lanwan/sentinel/data/SentinelSqliteStore.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/data/SentinelRepository.kt`
- Test: `app/src/test/java/com/lanwan/sentinel/data/SentinelV3StorageVaultTest.kt`

**Interfaces:**
- Consumes: Existing `NetworkModels.kt`, `CredentialVault.kt`, `SentinelRepository.kt`
- Produces:
  - `RuleType.ALLOW_DOMAIN`, `RuleType.ALLOW_IP`; `FirewallRule(..., origin: String = "LOCAL", remotePolicyId: String = "", expiresAtEpochMs: Long? = null)`
  - `NetworkDevice(..., categoryConfidence: Int = 0, identityEvidence: List<String> = emptyList())`
  - `PacketRecord(..., ja4Fingerprint: String = "")`
  - `WifiApRecord(..., qbssUtilizationPct: Int? = null, qbssStationCount: Int? = null, mleMldMac: String = "")`
  - `ShieldPackId` enum (`MALWARE_C2`, `PHISHING_VN`, `ADS_TRACKERS`, `IOT_TELEMETRY`, `FAMILY_SAFE`), `DomainTrafficStat`, `RunningStat`, `DeviceBehaviorRecord`, `ProfileBaseline`, `PlaybookTriggerType`, `PlaybookActionType` (SAFE-only enum: `TEMP_DPI_QUARANTINE_TTL`, `TIMED_PCAP_60S`, `TARGETED_DEEP_AUDIT`, `SHIELD_PACK_ENABLE`, `NOTIFY_HIGH_PRIORITY`), `AutomationPlaybook`, `PlaybookRunRecord`, `AiDialect` (`OPENAI_COMPAT`, `GEMINI_NATIVE`, `ANTHROPIC_NATIVE`), `AiProviderSlot`, `AiHubConfig`, `SshKnownHostPin`, `LanTlsCertPin`, `FleetIocNotice`, `ConsumerNavTab` (`HOME`, `PROTECTION`, `DEVICES`, `SETTINGS`)
  - `CredentialVault`: `loadAiHubConfig(): AiHubConfig`, `saveAiHubConfig(cfg: AiHubConfig)`, `getSshHostPin(profileId: String, targetKey: String): SshKnownHostPin?`, `saveSshHostPin(pin: SshKnownHostPin)`, `clearSshHostPin(profileId: String, targetKey: String)`, `getLanTlsPin(profileId: String, targetKey: String): LanTlsCertPin?`, `saveLanTlsPin(pin: LanTlsCertPin)`, `clearLanTlsPin(profileId: String, targetKey: String)`, `listPinsForProfile(profileId: String): Pair<List<SshKnownHostPin>, List<LanTlsCertPin>>`
  - `SentinelStateStore` interface + `SentinelSqliteStore(context: Context)` (WAL `sentinel_v3.db`, `migrateFromLegacyJsonIfNeeded(legacyFile: File)`) + `InMemorySentinelStateStore`
  - `SentinelRepository`: `isHydrated: StateFlow<Boolean>`, `activeShieldPacks: StateFlow<Set<ShieldPackId>>`, `domainStats: StateFlow<List<DomainTrafficStat>>`, `playbooks: StateFlow<List<AutomationPlaybook>>`, `playbookRuns: StateFlow<List<PlaybookRunRecord>>`, `profileBaseline: StateFlow<ProfileBaseline?>`, `fleetIocs: StateFlow<List<FleetIocNotice>>`, `autoBlockFleetIocs: StateFlow<Boolean>`, `lastActiveVpnMode: StateFlow<VpnInspectionMode>`, `reconcileVpsRules(remoteRules: List<FirewallRule>)`, `recordPacketFast(pkt: PacketRecord)`, `incrementRuleHitFast(ruleId: String)`, `MAX_CUSTOM_RULES = 500`

- [ ] **Step 1: Write failing tests in `SentinelV3StorageVaultTest.kt`**
  - `legacyJsonMigratesLosslesslyToStateStoreAndRenamesSource()` — seeds realistic `sentinel_state_v2.json` with 2 profiles, devices, alerts, rules, backups, AI chats; verifies 100% row parity after migration and rename to `.migrated`.
  - `corruptLegacyJsonRecoversSafelyWithoutCrashingOrDeletingFile()` *(Review Focus #1)* — feeds truncated JSON; verifies default profile boots cleanly, `flagSecureEnabled` defaults `true`, corrupt file remains intact for forensics.
  - `aiHubConfigMigratesLegacySingleProviderLosslessly()` — legacy `AiProviderConfig` migrates into `AiHubConfig` slot #0 preserving `baseUrl`, `apiKey`, `model` and adds presets.
  - `sshAndTlsPinsIsolateByProfileIdForSameGatewayIp()` *(Review Focus #3)* — saves distinct pins for `(profileA, "192.168.1.1:22")` and `(profileB, "192.168.1.1:22")`; verifies zero cross-profile collision and persistence round-trip.
  - `reconcileVpsRulesUpdatesAndDeletesOnlyVpsOriginNeverLocal()` — verifies deleting/toggling a VPS rule removes/toggles `origin == "VPS"` while preserving `origin == "LOCAL"` and enforces 500-rule cap.
  - `fastRuleHitAccumulatorBatchesWithoutContention()` — 2,000 concurrent `incrementRuleHitFast` calls converge cleanly on flush without dropping counts.
- [ ] **Step 2: Run test to verify failure**
  - Run: `.\gradlew.bat :app:testDebugUnitTest --tests "com.lanwan.sentinel.data.SentinelV3StorageVaultTest" --rerun`
  - Expected: FAIL (missing symbols/classes).
- [ ] **Step 3: Implement models, Vault v3, SQLite WAL store, and lock-free `SentinelRepository` updates**
  - Extend `NetworkModels.kt` with all v3 `@Serializable` models using default values so every existing `v2.6.1` JSON deserializes seamlessly.
  - Extend `CredentialVault.kt` with encrypted `ai-hub.enc` (auto-migrating `ai-provider.enc`), `ssh-pins.enc`, and `tls-pins.enc` scoped by `profileId::targetKey`.
  - Implement `SentinelStateStore.kt` and `SentinelSqliteStore.kt` (`SQLiteOpenHelper`, `PRAGMA journal_mode=WAL`, `synchronous=NORMAL`, `foreign_keys=ON`, all 12 indexed tables from Spec §4 Track 2.1, transactional `migrateFromLegacyJsonIfNeeded`).
  - Refactor `SentinelRepository.kt`: mirror `flagSecureEnabled` + `darkTheme` + `appExperienceMode` + `lastActiveVpnMode` + `autoBlockFleetIocs` in tiny fast prefs for frame-0 sync read (`MainActivity.onCreate`), hydrate profiles/state asynchronously on `Dispatchers.IO`, decouple VPN `recordPacketFast()` via bounded packet-only ring flushed every 250ms and `ConcurrentHashMap<String, AtomicLong>` rule hits flushed every 1s, raise rule cap to `500`, implement `reconcileVpsRules()`, seed 5 Playbook presets (`2` default-ON, `3` default-OFF) per profile.
- [ ] **Step 4: Run tests to verify pass**
  - Run: `.\gradlew.bat :app:testDebugUnitTest --rerun`
  - Expected: PASS (all existing 177 tests + new Task 1 tests green).
- [ ] **Step 5: Commit**
  - `git add app/src/main/java/com/lanwan/sentinel/model/ app/src/main/java/com/lanwan/sentinel/data/ app/src/test/java/com/lanwan/sentinel/data/`
  - `git commit -m "feat(storage): add v3 models, scoped TOFU/AI-Hub vault, SQLite WAL store and lock-free hot path"`

---

### Task 2: Compiled Firewall Index ($O(L)$), 5 Offline Shield Packs, QUIC Initial SNI / JA4 / DNS `AAAA`+`CNAME` & Behavioral IDS (`C2/D3`, `Important #11`, `#12`)

**Files:**
- Create: `app/src/main/java/com/lanwan/sentinel/engine/dpi/CompiledFirewallIndex.kt`
- Create: `app/src/main/java/com/lanwan/sentinel/engine/dpi/ShieldPackManager.kt`
- Create: `app/src/main/java/com/lanwan/sentinel/engine/dpi/DomainTrafficAggregator.kt`
- Create: `app/src/main/assets/shield_packs/malware_c2.txt.gz`
- Create: `app/src/main/assets/shield_packs/phishing_vn.txt.gz`
- Create: `app/src/main/assets/shield_packs/ads_trackers.txt.gz`
- Create: `app/src/main/assets/shield_packs/iot_telemetry.txt.gz`
- Create: `app/src/main/assets/shield_packs/family_safe.txt.gz`
- Modify: `app/src/main/java/com/lanwan/sentinel/engine/dpi/DpiInspector.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/engine/dpi/FirewallDlpEngine.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/engine/soc/ThreatCorrelationEngine.kt`
- Test: `app/src/test/java/com/lanwan/sentinel/engine/dpi/CompiledFirewallAndQuicIdsTest.kt`

**Interfaces:**
- Consumes: Task 1 `RuleType.ALLOW_*`, `FirewallRule.expiresAtEpochMs`, `ShieldPackId`, `DomainTrafficStat`, `PacketRecord.ja4Fingerprint`
- Produces:
  - `CompiledFirewallIndex.compile(rules: List<FirewallRule>, packDomains: Map<ShieldPackId, Set<String>>, nowMs: Long): CompiledFirewallIndex`
  - `CompiledFirewallIndex.evaluate(dstIp: String, dstPort: Int, domain: String?): FirewallMatchResult` (`ALLOW_WHITELIST`, `BLOCK_RULE`, `BLOCK_SHIELD_PACK`, `ALLOW_DEFAULT`)
  - `ShieldPackManager(context: Context?)`: `loadPackDomains(id: ShieldPackId): Set<String>`, `rebuildIndexAsync(rules, activePacks): CompiledFirewallIndex`, `currentIndex(): CompiledFirewallIndex`
  - `DpiInspector.isTcpInitialPayloadComplete(bytes: ByteArray): Boolean` (strict HTTP verb + space only, never 1-byte prefix; sane TLS record length `<= 16384`)
  - `DpiInspector.extractQuicInitialSni(udpPayload: ByteArray): QuicInitialInfo?` (RFC 9001 §5.2 v1 & v2 HKDF-SHA256 + AES-128-GCM + header-protection removal -> `sni`, `alpn`, `ja4`)
  - `DpiInspector.computeJa4FromClientHello(payload: ByteArray, isQuic: Boolean): String`
  - `DpiInspector.parseDnsPacket(udpPayload: ByteArray)` extended for `A` (`1`), `AAAA` (`28`), `CNAME` (`5`)
  - `DomainTrafficAggregator`: `record(profileId, domain, bytesOut, bytesIn, blocked, packId)`, `snapshot(profileId): List<DomainTrafficStat>`, `clearProfile(profileId)`
  - `FirewallDlpEngine`: horizontal worm scan `(srcIp, dstPort) -> >=8 distinct dstIps / 10s`, C2 beaconing (`samples >= 10`, `meanIat in 5s..600s`, `CV < 0.22`), multi-query apex DNS tunneling (`uniqueSubdomains >= 25` / `nxRatio >= 0.35` / `txtCnameRatio >= 0.40` / `entropy >= 3.6`)

- [ ] **Step 1: Write failing tests in `CompiledFirewallAndQuicIdsTest.kt`**
  - `whitelistOverridesBlockRuleAndShieldPack()` — `ALLOW_DOMAIN` / `ALLOW_IP` beats both custom `BLOCK_*` and active Shield Pack; expired TTL rules (`expiresAtEpochMs < now`) are excluded.
  - `compiledIndexHandles50kDomainsUnder10MicrosecondsPerLookup()` — compiles 50,000 domains + IPv4/IPv6 CIDRs + ports; asserts exact/wildcard hit accuracy and average lookup `< 10 µs/pkt`.
  - `allFiveShieldPackAssetsAreValidGzipNonEmptyAndSafeFromCoreAllowlist()` — reads all 5 `.txt.gz` files, verifies non-empty normalized domains, total size `< 150 KB`, and zero hits on `soc.tuannguyenminh.com`, `github.com`, `googleapis.com`, `google.com`, `apple.com`, `android.com`.
  - `nonHttpPrefixLikeSingleByteOrRedisDoesNotStallInitialDpi()` *(C2/D3)* — `"G"`, `"P"`, `"GET key\r\n"`, and bogus `0x16 0x03 0x01 0xFF 0xFF` return `true` (complete / pass-through) while genuine fragmented `"GET /index HTTP/1.1\r\nHost: ex"` returns `false`.
  - `extractQuicInitialSniDecryptsRfc9001InitialAndComputesJa4()` — constructs valid RFC 9001 v1 QUIC Initial packet encapsulating a TLS 1.3 ClientHello for `blocked.example.com`; asserts SNI + JA4 extracted.
  - `malformedUdp443PayloadsFailOpenWithoutException()` *(Review Focus #2)* — fuzzes empty, 1-byte, DTLS, WireGuard, STUN, and truncated QUIC headers; asserts `null` without throw.
  - `dnsParserExtractsAaaaAndCnameRecords()` — parses DNS response containing CNAME + AAAA (`2001:db8::1`) and verifies IPv6 attribution.
  - `behavioralIdsDetectsHorizontalWormScanC2BeaconAndSlowDnsTunnel()` — exercises all 3 detectors plus verifies no false positive on random human traffic.
  - `threatCorrelationMapsVpnVirtualIpsAndUsesDeepForensicsCgnat()` *(Important #11)* — verifies Rule #2 fires for `10.215.0.1` & `fd00:215::1` and Rule #11 fires when `deepForensics.cgnatDetected == true`.
- [ ] **Step 2: Run test to verify failure**
  - Run: `.\gradlew.bat :app:testDebugUnitTest --tests "com.lanwan.sentinel.engine.dpi.CompiledFirewallAndQuicIdsTest" --rerun`
  - Expected: FAIL.
- [ ] **Step 3: Implement `CompiledFirewallIndex`, 5 `.txt.gz` assets + `ShieldPackManager`, `DomainTrafficAggregator`, QUIC/JA4/DNS in `DpiInspector`, Behavioral IDS in `FirewallDlpEngine`, and `ThreatCorrelationEngine` fixes**
  - Generate the 5 clean permissive-license curated `.txt.gz` domain packs (verifying total `< 150 KB` and zero core OS/app/VPS false positives).
  - Implement reversed-label domain trie + binary Patricia IPv4/IPv6 trie + 65,536-bit `BitSet` in `CompiledFirewallIndex.kt`.
  - Implement RFC 9001 §5.2 QUIC Initial crypto (`Mac("HmacSHA256")`, `Cipher("AES/GCM/NoPadding")`, `Cipher("AES/ECB/NoPadding")`), JA4 computation, strict HTTP/TLS completeness check, and DNS `A`/`AAAA`/`CNAME` parsing in `DpiInspector.kt`.
  - Add horizontal scan, C2 beaconing, and multi-query apex DNS tunneling detectors in `FirewallDlpEngine.kt`, and fix Rule #2 & Rule #11 in `ThreatCorrelationEngine.kt`.
- [ ] **Step 4: Run tests to verify pass**
  - Run: `.\gradlew.bat :app:testDebugUnitTest --rerun`
  - Expected: PASS.
- [ ] **Step 5: Commit**
  - `git add app/src/main/assets/shield_packs/ app/src/main/java/com/lanwan/sentinel/engine/dpi/ app/src/main/java/com/lanwan/sentinel/engine/soc/ThreatCorrelationEngine.kt app/src/test/java/com/lanwan/sentinel/engine/dpi/`
  - `git commit -m "feat(dpi): add O(L) compiled firewall, 5 shield packs, QUIC SNI, JA4 and behavioral IDS"`

---

### Task 3: Dual-Stack (IPv4 + IPv6) NIO Selector VPN Data Plane & TCP Reliability (`C1`, `C2`, `C5`, `D1`, `D2`, `Important #7`)

**Files:**
- Modify: `app/src/main/java/com/lanwan/sentinel/engine/dpi/PacketCodec.kt`
- Create: `app/src/main/java/com/lanwan/sentinel/engine/dpi/TcpSessionStateMachine.kt`
- Create: `app/src/main/java/com/lanwan/sentinel/engine/dpi/VpnNioEngine.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/engine/dpi/NetSentinelVpnService.kt`
- Test: `app/src/test/java/com/lanwan/sentinel/engine/dpi/VpnDualStackTcpNioTest.kt`

**Interfaces:**
- Consumes: Task 1 `SentinelRepository.recordPacketFast`/`incrementRuleHitFast`, Task 2 `ShieldPackManager.currentIndex()`, `DpiInspector` (QUIC SNI, JA4, `isTcpInitialPayloadComplete`), `DomainTrafficAggregator`
- Produces:
  - `PacketCodec`: `parseIpv6Packet(buf, len)`, `buildIpv6TcpPacket(...)`, `buildIpv6UdpPacket(...)`, `buildIpv6IcmpEchoReply(...)`, `buildIpv4IcmpEchoReply(...)`, `fragmentIpv4UdpPacket(srcIp, dstIp, srcPort, dstPort, payload, mtu): List<ByteArray>`, `fragmentIpv6UdpPacket(...): List<ByteArray>`
  - `TcpSessionStateMachine`: pure-Kotlin testable TCP state machine handling RFC 7323 Window Scale (`shift = 4`), atomic `zeroWindowAdvertised` + 0-byte Zero-Window Probe ACK (**C1/D1**), bounded 16-segment OOO `TreeMap` reassembly + `finSeq == nextExpectedClientSeq` guard (**D2**), `INITIAL_DPI_HOLD_MS = 180L` deadline + `finPending` backpressure (**C2**), `unackedQueue.size >= 64` upstream read throttle + full half-close `UPSTREAM_FIN_SENT` (60s upload grace) + RFC 6298 Karn/Jacobson adaptive RTO (`200ms..16_000ms`, max 8 retries) (**C5**)
  - `VpnNioEngine`: non-blocking `Selector` reactor (`configureBlocking(false)` before `protect(channel.socket())`, max `1,024` flows, pooled `ByteBuffer` slabs)
  - `NetSentinelVpnService`: dual-stack TUN (`10.215.0.1/32` + `0.0.0.0/0` + `10.215.0.53` AND `fd00:215::1/128` + `::/0` + `fd00:215::53`, MTU `1500`), zero `allowFamily(AF_INET6)` bypass, live `PcapWriter` stats exposed via `StateFlow`

- [ ] **Step 1: Write failing tests in `VpnDualStackTcpNioTest.kt`**
  - `zeroWindowFlagSetAtThresholdAndZeroByteProbeAlwaysGetsAck()` *(C1/D1)* — pushes queue to `queuedCount = 29` (`freeSlots = 3 <= 4`), verifies `windowSize == 0` sets `zeroWindowAdvertised = true`, 0-byte probe receives ACK, drain emits ordered reopen ACK.
  - `initialDpiHoldExpiresAfter180msAndFinPendingDoesNotDropPayload()` *(C2/D2)* — verifies held partial stream flushes at `180ms`, out-of-order FIN waits until missing gap arrives, and full outbound queue sets `finPending` until drained.
  - `smallFrameStreamThrottlesUpstreamBeforeUnackedEvictionAndSupportsHalfClose()` *(C5)* — sends 64 × 40-byte frames, asserts `shouldThrottleUpstreamRead() == true` with zero evicted segments; verifies upstream EOF keeps client→upstream upload open past 4s; verifies Karn/Jacobson RTO backoff (`250ms -> 500ms -> 1000ms ... <= 16000ms`).
  - `ipv6PacketCodecRoundTripsTcpUdpIcmpAndFragmentsLargeUdp()` *(Important #7)* — validates IPv6 TCP/UDP checksums, ICMPv4/v6 echo replies, and IPv4/IPv6 fragmentation of a 2,400-byte DNSSEC UDP response into valid MTU-1500 fragments.
  - `quicUdp443BlockedDomainIsDroppedAndMalformedUdpPassesThrough()` *(Review Focus #2)* — feeds blocked QUIC Initial + malformed UDP/443 through NIO UDP handler; verifies block rule fires for QUIC SNI and malformed payload forwards cleanly without error.
- [ ] **Step 2: Run test to verify failure**
  - Run: `.\gradlew.bat :app:testDebugUnitTest --tests "com.lanwan.sentinel.engine.dpi.VpnDualStackTcpNioTest" --rerun`
  - Expected: FAIL.
- [ ] **Step 3: Implement `PacketCodec` IPv6/fragmentation, `TcpSessionStateMachine`, `VpnNioEngine`, and wire into `NetSentinelVpnService`**
  - Keep `TcpSessionStateMachine` 100% pure Kotlin (zero Android dependencies) so all edge cases are exhaustively JVM-tested.
  - In `VpnNioEngine`, always call `channel.configureBlocking(false)` before `protect(channel.socket())` and `connect()`, never touching `SocketAdaptor` streams/timeouts.
  - Wire `DomainTrafficAggregator` in both `DNS_GUARD` and `FULL_DPI` and expose live `PcapStats(packetCount, byteCount, limitReached, failed, activePath)` from `NetSentinelVpnService`.
- [ ] **Step 4: Run tests to verify pass**
  - Run: `.\gradlew.bat :app:testDebugUnitTest --rerun`
  - Expected: PASS.
- [ ] **Step 5: Commit**
  - `git add app/src/main/java/com/lanwan/sentinel/engine/dpi/ app/src/test/java/com/lanwan/sentinel/engine/dpi/`
  - `git commit -m "feat(vpn): upgrade to dual-stack NIO selector data plane with RFC 7323/6298 TCP and IPv6/UDP fragmentation"`

---

### Task 4: Fast NIO LAN Scanner, Bayesian Fingerprinting, Physics Wi-Fi 6/6E/7 RF Planner & Router/SSH/UPnP/WoL Hardening (`C4`, `Important #8`, `M17`, `M18`, `D4`)

**Files:**
- Modify: `app/src/main/java/com/lanwan/sentinel/engine/lan/LanDiscoveryEngine.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/engine/lan/DeviceFingerprintEngine.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/engine/lan/ActiveServiceExploitAuditor.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/engine/lan/WifiSpectrumAnalyzer.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/engine/lan/MeshNetworkAnalyzer.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/engine/lan/UpnpIgdAuditor.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/engine/mgmt/RouterAutomationEngine.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/engine/mgmt/SshClientManager.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/engine/mgmt/MikroTikRestClient.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/engine/mgmt/WakeOnLanSender.kt`
- Test: `app/src/test/java/com/lanwan/sentinel/engine/lan/LanWifiRouterHardeningV3Test.kt`

**Interfaces:**
- Consumes: Task 1 `NetworkDevice.categoryConfidence`/`identityEvidence`, `WifiApRecord.qbssUtilizationPct`/`qbssStationCount`/`mleMldMac`, `CredentialVault` per-profile SSH/TLS pin APIs
- Produces:
  - `LanDiscoveryEngine`: NIO `Selector` multi-host TCP prober (up to 192 sockets, adaptive timeout `120–350ms`), explicit LAN `NetworkInterface` binding for SSDP/WS-Discovery/mDNS (**M17**), IPv6 `AAAA` mDNS / neighbor harvesting
  - `DeviceFingerprintEngine.scoreCategoryBayesian(signals): BayesianCategoryResult(category, confidence, evidence)` + early-termination HTTP/RTSP banner parser stopping on `</title>` / `\r\n\r\n` (**M18**)
  - `ActiveServiceExploitAuditor`: exact `readFully` for RFB 3.7/3.8 `1 + numTypes` bytes (**D4**)
  - `WifiSpectrumAnalyzer`: `computeSinrMwChannelPlan(aps, band, widthMhz)`, IEEE 802.11e QBSS IE 11 parser `parseQbssLoadIe(bytes): Pair<Int, Int>?`, Wi-Fi 7 MLE MLD-MAC parser `parseMleMldMac(bytes): String?`, 5 GHz DFS + 6 GHz PSC & `320-1`/`320-2` grids + verified `centerFreq1Mhz` check
  - `MeshNetworkAnalyzer`: OUI/SSID/MLE multi-octet clustering + `computeDsaturChannelPlan(nodes): Map<String, Int>`
  - `RouterAutomationEngine`: OpenWrt UCI allowlist explicitly rejecting `wireless.*.key`, `wireless.*.encryption=none`, `firewall.*.input=ACCEPT`, `network.lan.ipaddr`, `network.lan.netmask`, `dropbear`/`uhttpd` WAN exposure (**Important #8**)
  - `SshClientManager` & `LanTlsPinning` (`MikroTikRestClient.kt`): per-profile persistent TOFU backed by `CredentialVault` (**C4**), supporting `profileId` parameter and explicit `allowChangedHostKey` re-pin
  - `WakeOnLanSender.computeSubnetBroadcast(subnetCidr: String): String` + `sendAndVerifyWake(mac, subnetCidr, targetIp)`
  - `UpnpIgdAuditor.deletePortMapping(controlUrl, serviceType, externalPort, protocol): Result<String>` (confirmation-gated SOAP `DeletePortMapping`)

- [ ] **Step 1: Write failing tests in `LanWifiRouterHardeningV3Test.kt`**
  - `openWrtUciAllowlistBlocksWifiPassphraseEncryptionNoneAndLanLockout()` *(Important #8)* — verifies `uci set wireless.@wifi-iface[0].key=12345678`, `encryption=none`, `firewall.@defaults[0].input=ACCEPT`, and `network.lan.ipaddr=10.99.99.1` are all rejected (`BLOCKED`).
  - `sshAndTlsTofuIsolateAcrossProfilesWithSameRouterIp()` *(C4 / Review Focus #3)* — verifies `(profileA, 192.168.1.1:22)` and `(profileB, 192.168.1.1:22)` verify independently without false MITM error, while key change on same profile requires `allowChangedHostKey = true`.
  - `wifiAnalyzerUsesMwDomainSinrQbssLoadIe11And6GhzPsc320Grids()` — asserts 1 adjacent AP at `-42 dBm` outweighs 5 distant APs at `-90 dBm`, parses QBSS IE 11 bytes (`stationCount=12, util=128 -> 50%`), recommends 6 GHz PSC channel, and computes IEEE 802.11be `320-2` block cleanly.
  - `meshAnalyzerClustersMultiOctetVendorsAndDsaturAssignsNonOverlappingChannels()` — tests Asus/Deco `+16` BSSID steps + MLE MLD-MAC grouping and DSATUR coloring on a 3-node mesh triangle.
  - `bayesianFingerprintScoresSignalsWithConfidenceAndEarlyTerminatesHttpBanner()` *(M18)* — tests MacBook AirPlay vs ONVIF Camera vs Mesh AP scoring + early stop on `</title>` without waiting for EOF.
  - `rfbSecurityTypesReadHandlesSplitTcpChunks()` *(D4)* — feeds 1-byte-at-a-time chunked stream for RFB 3.8 security types; verifies exact parse.
  - `wolComputesDirectedSubnetBroadcastAndUpnpBuildsDeleteSoapEnvelope()` — verifies `192.168.10.5/24 -> 192.168.10.255` and valid SOAP `DeletePortMapping` XML.
- [ ] **Step 2: Run test to verify failure**
  - Run: `.\gradlew.bat :app:testDebugUnitTest --tests "com.lanwan.sentinel.engine.lan.LanWifiRouterHardeningV3Test" --rerun`
  - Expected: FAIL.
- [ ] **Step 3: Implement all Task 4 engine upgrades**
  - Implement NIO `Selector` LAN probe + explicit `NetworkInterface` multicast binding (`M17`), Bayesian scorer + early-termination banner (`M18`), RFB `readFully` (`D4`), mW SINR + QBSS IE 11 + 6 GHz PSC/320 + DSATUR Mesh, OpenWrt UCI deny rules (`Important #8`), per-profile persistent SSH/TLS TOFU (`C4`), WoL directed broadcast + ping verify, and UPnP SOAP `DeletePortMapping`.
- [ ] **Step 4: Run tests to verify pass**
  - Run: `.\gradlew.bat :app:testDebugUnitTest --rerun`
  - Expected: PASS.
- [ ] **Step 5: Commit**
  - `git add app/src/main/java/com/lanwan/sentinel/engine/lan/ app/src/main/java/com/lanwan/sentinel/engine/mgmt/ app/src/test/java/com/lanwan/sentinel/engine/lan/`
  - `git commit -m "feat(lan-mgmt): add NIO LAN scanner, Bayesian fingerprint, physics Wi-Fi 6E/7, DSATUR mesh, persistent TOFU and OpenWrt/UPnP/WoL fixes"`

---

### Task 5: Proactive Autonomous Core (`BehavioralBaselineEngine`, `AutomationPlaybookEngine`, Multi-Provider Streaming AI Hub, `OfflineRemediationEngine` & Watchdog v3)

**Files:**
- Create: `app/src/main/java/com/lanwan/sentinel/engine/soc/BehavioralBaselineEngine.kt`
- Create: `app/src/main/java/com/lanwan/sentinel/engine/soc/AutomationPlaybookEngine.kt`
- Create: `app/src/main/java/com/lanwan/sentinel/engine/ai/OfflineRemediationEngine.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/engine/ai/AiCommandOsEngine.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/engine/ai/AiNetworkAnalyzer.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/engine/ai/AiUserReportParser.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/engine/soc/BackgroundWatchdogService.kt`
- Test: `app/src/test/java/com/lanwan/sentinel/engine/soc/ProactiveBrainAndAiHubV3Test.kt`

**Interfaces:**
- Consumes: Task 1 models (`ProfileBaseline`, `AutomationPlaybook`, `PlaybookRunRecord`, `PlaybookActionType`, `AiHubConfig`, `AiDialect`), Task 2 `CompiledFirewallIndex`/`ShieldPackId`, Task 4 `LanTlsPinning`
- Produces:
  - `BehavioralBaselineEngine`: `recordSample(baseline, wanRttMs, lossPct, onlineCount, wifiUtilPct, devices, nowMs): BaselineUpdateResult(updatedBaseline, anomalies)` (Welford EWMA/variance, warmup `N >= 10`, 3-consecutive-tick confirmation, 24h/7d `DeviceBehaviorRecord`, 48h trend buckets)
  - `AutomationPlaybookEngine`: `defaultPresets(profileId): List<AutomationPlaybook>` (`2` default-ON: `DNS_OR_PROXY_HIJACK`, `WAN_LATENCY_DRIFT`; `3` default-OFF), `evaluate(playbooks, event, vpnActive, vpnMode, nowMs): List<PlaybookDecision>` (respects manual VPN OFF — emits `needsVpnPrompt = true` instead of starting VPN; structurally SAFE-only), `buildUndoPlan(run: PlaybookRunRecord): PlaybookUndoPlan`
  - `AiCommandOsEngine`: adds `AiAppCommandTarget.PLAYBOOK_LIST` and `AiAppCommandTarget.PLAYBOOK_MANAGE` (38 → 40 tools)
  - `AiNetworkAnalyzer`: `streamAnalyzeWithFailover(hubConfig, prompt, telemetry, onToken: (String) -> Unit, toolExecutor): AiAnalysisOutcome` supporting OpenAI-compat SSE, Gemini SSE, Native Anthropic `/v1/messages` SSE (`x-api-key`, `anthropic-version: 2023-06-01`), circuit-breaker failover (3 failures → 5-min cooldown), parallel read-only ReAct tool batching (`coroutineScope { async }`), priority-weighted token budgeter preserving `<untrusted_telemetry>...</untrusted_telemetry>` intact (**M15**)
  - `OfflineRemediationEngine.buildReport(telemetry): AiFinalUserReport` producing real clickable `pendingActions` & `pendingRules` offline
  - `BackgroundWatchdogService`: feeds RTT baseline, passive ARP delta, OS `systemHttpProxy` check, gateway TLS cert drift, passes `meshReport` & `deepAudit` into `computePostureFingerprint` (**Important #9**), evaluates Playbooks respecting manual VPN OFF, pulls VPS `/sync-bundle`

- [ ] **Step 1: Write failing tests in `ProactiveBrainAndAiHubV3Test.kt`**
  - `baselineRequiresWarmup10And3ConsecutiveAnomalyTicksBeforeAlerting()` — feeds 10 normal samples (20ms RTT), then 2 spikes (no alert), then 3rd spike (alert fires), plus off-hours device bitmask detection.
  - `playbooksSeed2On3OffNeverAutoStartOffVpnAndSupportOneTapUndo()` *(User Decision / Review Focus #3)* — verifies preset defaults, verifies `vpnActive = false` produces `needsVpnPrompt = true` with zero VPN start directive, verifies Undo checks `profileId` before reverting TTL rule.
  - `aiCommandOsSupportsPlaybookListAndManageToolsAndForbidsHighImpactAutoRun()` — verifies 40 tools total and blocks destructive playbook payloads.
  - `aiHubFailsOverAcrossDialectsParsesAnthropicSseAndSurvivesCorruptChunks()` *(Review Focus #4)* — mocks local `HttpServer` returning HTTP 429 on slot #1 and native Anthropic `content_block_delta` SSE (with an injected malformed `data: {broken` frame) on slot #2; verifies streaming tokens, failover attribution, and 3-fail circuit breaker.
  - `tokenBudgeterNeverSlicesUntrustedTelemetryClosingTag()` *(M15)* — feeds 45 KB telemetry prompt; asserts closing `</untrusted_telemetry>` is preserved and anomalies are kept at full fidelity while healthy trusted devices compress.
  - `offlineRemediationGeneratesActionablePendingRulesAndActionsWithoutApiKey()` — passes telemetry with exposed port 23, rogue device, UPnP exposure, disabled malware pack; asserts non-empty real `pendingActions` and `pendingRules`.
- [ ] **Step 2: Run test to verify failure**
  - Run: `.\gradlew.bat :app:testDebugUnitTest --tests "com.lanwan.sentinel.engine.soc.ProactiveBrainAndAiHubV3Test" --rerun`
  - Expected: FAIL.
- [ ] **Step 3: Implement `BehavioralBaselineEngine`, `AutomationPlaybookEngine`, `OfflineRemediationEngine`, `AiNetworkAnalyzer` v3, `AiCommandOsEngine` 40 tools, and `BackgroundWatchdogService` v3**
  - Follow exact signatures above; keep `AiUserReportParser.buildLocalFallbackUserReport` delegating to `OfflineRemediationEngine`.
- [ ] **Step 4: Run tests to verify pass**
  - Run: `.\gradlew.bat :app:testDebugUnitTest --rerun`
  - Expected: PASS.
- [ ] **Step 5: Commit**
  - `git add app/src/main/java/com/lanwan/sentinel/engine/soc/ app/src/main/java/com/lanwan/sentinel/engine/ai/ app/src/test/java/com/lanwan/sentinel/engine/soc/`
  - `git commit -m "feat(proactive-ai): add behavioral baselines, SAFE playbooks with undo, multi-provider SSE AI hub and offline remediation"`

---

### Task 6: Modular `MainViewModel` Decomposition (6 Coordinators) & Remaining E2E Engine Wiring (`C6`, `Important #10`, `M16`, `M19`, `M20`, `M21`)

**Files:**
- Create: `app/src/main/java/com/lanwan/sentinel/ui/coordinators/ProfileLifecycleCoordinator.kt`
- Create: `app/src/main/java/com/lanwan/sentinel/ui/coordinators/NetworkSweepOrchestrator.kt`
- Create: `app/src/main/java/com/lanwan/sentinel/ui/coordinators/AiCommandOsDispatcher.kt`
- Create: `app/src/main/java/com/lanwan/sentinel/ui/coordinators/RouterOpsController.kt`
- Create: `app/src/main/java/com/lanwan/sentinel/ui/coordinators/ToolboxDiagnosticsController.kt`
- Create: `app/src/main/java/com/lanwan/sentinel/ui/coordinators/FleetSyncOtaController.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/engine/vps/VpsSyncClient.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/engine/vps/OtaUpdater.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/ui/MainViewModel.kt`
- Test: `app/src/test/java/com/lanwan/sentinel/ui/CoordinatorsAndViewModelV3Test.kt`

**Interfaces:**
- Consumes: Tasks 1–5 (Storage, Vault v3, ShieldPackManager, NIO LAN/Wi-Fi/Router/UPnP/WoL, Baselines, Playbooks, Multi-Provider AI Hub)
- Produces:
  - 6 focused coordinators (`< 800` lines each) + thin `< 1,000`-line `MainViewModel` facade preserving UI-facing state flows & adding: `streamingAiText`, `aiHubConfig`, `activeShieldPacks`, `domainStats`, `playbooks`, `playbookRuns`, `pcapStats`, `pcapFiles`, `latestConfigDiff`, `fleetIocs`, `toggleShieldPack`, `togglePlaybook`, `undoPlaybookRun`, `approveFleetIocBlock`, `deleteUpnpMappingConfirmed`, `isolateCameraFromWan`, `pruneAndListPcaps`, `probeGatewayDefaultUrl`
  - `VpsSyncClient.pullSyncBundle(cfg, sinceRevision, etag): SyncBundleResult` (handles `304 Not Modified`, policies reconciliation, `fleet_iocs` advisory vs opt-in auto-block)
  - `OtaUpdater.verifyApkSigningDigestMatchesInstalled(apkDigests, installedDigests): Boolean` (**M21**)

- [ ] **Step 1: Write failing tests in `CoordinatorsAndViewModelV3Test.kt`**
  - `routerOpsSshFactoryResetUsesNoDefaultsNoAndIpv6SafeHostExtraction()` *(C6 & M16)* — asserts MikroTik SSH reset command contains `no-defaults=no` (NEVER `no-defaults=yes`) and extracts `[fe80::1]` cleanly from `https://[fe80::1]:443`.
  - `browserAiAssistRespectsAiAutoFixSafeEnabledGate()` *(Important #10)* — when `aiAutoFixSafeEnabled = false`, `AiCommandOsDispatcher` downgrades Browser AI `SAFE` `APP_CMD` to `ADVISORY_ONLY` (zero auto-execution).
  - `fleetSyncReconcilesPoliciesAndKeepsFleetIocsAdvisoryByDefault()` *(User Decision)* — pulls mock `/sync-bundle`, verifies `origin="VPS"` reconciliation, verifies `fleet_iocs` appear as advisory alerts when `autoBlockFleetIocs == false` and materialize `BLOCK_*` only when toggled `true`.
  - `otaPreInstallRejectsMismatchedSigningCertificateDigest()` *(M21)* — verifies matching SHA-256 signing lineage passes and mismatched signer is blocked before installer launch.
  - `pcapPruningKeepsNewest20AndUnder100Mb()` — seeds 25 temp `.pcap` files; verifies oldest 5 pruned safely.
  - `parallelSlaPingRunsConcurrently()` *(M19)* — verifies 4 targets execute concurrently via `async`.
- [ ] **Step 2: Run test to verify failure**
  - Run: `.\gradlew.bat :app:testDebugUnitTest --tests "com.lanwan.sentinel.ui.CoordinatorsAndViewModelV3Test" --rerun`
  - Expected: FAIL.
- [ ] **Step 3: Implement the 6 coordinators, `VpsSyncClient` `/sync-bundle`, `OtaUpdater` cert check, and slim `MainViewModel.kt`**
  - Extract logic cleanly from `MainViewModel.kt` (target `< 1,000` lines facade) while wiring SNMP/ONT into `runFullSystemDeepAudit()`, `meshReport`+`deepAudit` into 360° fingerprint (`Important #9`), HTTPS-443 gateway default probe (`M20`), pre/post `ConfigDiffEngine` snapshots on every router write, ONVIF `allowCleartextBasicFallback` + snapshot export + 1-tap WAN camera isolation, WoL subnet broadcast + verify, and UPnP confirmation-gated delete.
- [ ] **Step 4: Run tests to verify pass**
  - Run: `.\gradlew.bat :app:testDebugUnitTest --rerun`
  - Expected: PASS.
- [ ] **Step 5: Commit**
  - `git add app/src/main/java/com/lanwan/sentinel/ui/ app/src/main/java/com/lanwan/sentinel/engine/vps/ app/src/test/java/com/lanwan/sentinel/ui/`
  - `git commit -m "refactor(viewmodel): decompose MainViewModel into 6 coordinators, fix SSH reset/Browser AI gate/OTA signer and wire E2E loops"`

---

### Task 7: 2027 Flagship Design System (`HyperTheme` WCAG AA, `HyperComponents`) & 4 Interactive Canvas Visualizations

**Files:**
- Modify: `app/src/main/java/com/lanwan/sentinel/ui/theme/HyperTheme.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/ui/components/HyperComponents.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/ui/components/TopologyAndMarkdown.kt`
- Create: `app/src/main/java/com/lanwan/sentinel/ui/components/VisualCharts.kt`
- Test: `app/src/test/java/com/lanwan/sentinel/ui/theme/HyperThemeContrastAndChartMathTest.kt`

**Interfaces:**
- Consumes: Task 1–4 models (`NetworkDevice`, `TrafficSample`, `WifiApRecord`, `WifiScanSnapshot`, `MeshTopologyReport`, `ConfigBackupRecord`), `ConfigDiffEngine`
- Produces:
  - `HyperPalette` with distinct `background`/`surface`/`surfaceElevated`/`surfaceSubtle` and WCAG AA semantic pairs (`emeraldInk`/`emeraldContainer`, `amberInk`/`amberContainer`, `cyanInk`/`cyanContainer`, `crimsonInk`/`crimsonContainer`, `blueInk`/`blueContainer`), 8-role `HyperType` with `tnum`
  - `HyperComponents`: `graphicsLayer` spring press modifier, `>= 48dp` interactive buttons/pills, `HyperSinglePillTabs`, `HyperAnimatedScanIcon`, one-shot action tiles without misleading `"BẬT"/"TẮT"` badges
  - `InteractiveTopologyCanvas(devices, meshReport, onNodeClick)` (tap hit-testing + status pulse rings)
  - `BezierTrafficSparkline(samples, modifier)` (reused `Path`/`Brush`, Y-axis ticks, RX/TX legend, touch-drag scrub tooltip)
  - `WifiSpectrumCanvas(snapshot, selectedBand, onBandChange)` (2.4 / 5 / 6 GHz bell-curve envelopes, QBSS % airtime overlay, glowing optimal channel highlight)
  - `ConfigDiffViewer(backups, onSelectPair)` (A/B backup selectors, green `+` / red `-` / context lines, change count badges, search filter)

- [ ] **Step 1: Write failing tests in `HyperThemeContrastAndChartMathTest.kt`**
  - `allLightAndDarkSemanticInkPairsMeetWcagAa45To1()` — computes exact WCAG 2.1 relative luminance contrast ratio `(L1 + 0.05) / (L2 + 0.05)` for every semantic ink/container pair and `textMuted` on `surfaceSubtle` in BOTH Light Ceramic Mist and Dark Obsidian Glass; asserts `>= 4.5`.
  - `lightSurfaceAndSurfaceElevatedAreVisuallyDistinct()` — asserts `LightHyperPalette.surface != LightHyperPalette.surfaceElevated`.
  - `topologyHitTestResolvesTappedNodeCoordinatesAccurately()` — tests pure coordinate layout & nearest-node hit-test radius.
  - `wifiSpectrumCurveMathMaps24Ghz5GhzAnd6GhzFrequenciesInBounds()` — verifies channel center & 20/40/80/160/320 MHz bounds stay in `[0f, 1f]`.
  - `configDiffViewerComputesStructuredAddedRemovedCountsFromAnyABPair()` — verifies non-hardcoded `[i]` vs `[j]` comparison.
- [ ] **Step 2: Run test to verify failure**
  - Run: `.\gradlew.bat :app:testDebugUnitTest --tests "com.lanwan.sentinel.ui.theme.HyperThemeContrastAndChartMathTest" --rerun`
  - Expected: FAIL.
- [ ] **Step 3: Implement `HyperTheme.kt`, `HyperComponents.kt`, `InteractiveTopologyCanvas`, and `VisualCharts.kt`**
  - Keep pure math/layout helpers (`WcagContrast`, `TopologyLayoutEngine`, `SpectrumGeometry`, `DiffLineParser`) unit-testable on JVM.
  - Ensure zero allocations inside `Canvas` `onDraw` blocks (`remember` cached `Path`/`Brush`).
- [ ] **Step 4: Run tests to verify pass**
  - Run: `.\gradlew.bat :app:testDebugUnitTest --rerun`
  - Expected: PASS.
- [ ] **Step 5: Commit**
  - `git add app/src/main/java/com/lanwan/sentinel/ui/theme/ app/src/main/java/com/lanwan/sentinel/ui/components/ app/src/test/java/com/lanwan/sentinel/ui/theme/`
  - `git commit -m "feat(ui-design): add 2027 WCAG AA HyperTheme, spring components and 4 interactive Canvas visualizations"`

---

### Task 8: 2027 Flagship Screens, Consumer 4-Tab Upgrade, Retained WebView, 11 UI/UX Fixes & 120fps Compose Perf (`D5`, `D6`)

**Files:**
- Modify: `app/src/main/java/com/lanwan/sentinel/MainActivity.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/ui/screens/ConsumerSimpleScreens.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/ui/screens/AiSimpleAssistantScreen.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/ui/components/NetworkProfileBar.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/ui/screens/AdminBrowserScreen.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/ui/screens/DeviceDetailScreen.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/ui/screens/DashboardScreen.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/ui/screens/DevicesScreen.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/ui/screens/PacketDpiScreen.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/ui/screens/ToolboxScreen.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/ui/screens/WanSecurityScreen.kt`
- Modify: `app/src/main/java/com/lanwan/sentinel/ui/screens/AiAdvisorScreen.kt`
- Test: `app/src/test/java/com/lanwan/sentinel/ui/UiPolicyAndConsumerLogicV3Test.kt`

**Interfaces:**
- Consumes: Task 6 `MainViewModel` facade flows & actions, Task 7 `HyperTheme`, `HyperComponents`, `VisualCharts`
- Produces:
  - 4-tab Consumer (`SIMPLE`) UI (`HOME`, `PROTECTION`, `DEVICES`, `SETTINGS`) with full notification deep-linking, unified Hero state machine, remembered VPN tier on OFF→ON, Shield Packs + Top Domains + Playbooks + Alerts in `PROTECTION`, interactive Wi-Fi & 4G/5G Speed sheets, full Device fault/`riskReasons`/rename/offline sheet, always-accessible Profile switcher, direct Shield CTA in `AiSimpleAssistantScreen`
  - Retained Activity-scoped `WebViewSessionHolder` across bottom tabs (destroyed on `activeProfileId` change or explicit close), IME-aware floating bottom bar hidden when `WindowInsets.isImeVisible`, deduplicated `WebViewSecurityPolicy` (**D5**) where `allowSelfSignedLan = false` strictly returns `CANCEL` (honest `TLS Trust Shield` toggle)
  - All 140+ `collectAsState()` migrated to `collectAsStateWithLifecycle()`, split `DashboardScreen` root flows + draw-phase `ScoreArcGauge`, off-Main `PacketDpiScreen` filter + Live/Pause + JA4 column, `rememberSaveable` on all sub-tabs, single-level IT Pro tabs, removed duplicate `AiSettingsAndVaultTab`, draft-safe Multi-Provider AI Hub UI + live SSE streaming bubble, MikroTik IP validation + confirm, strict `1..65535` port validation, UniFi `8443` (**D6**), Router TLS/SSH pin manager UI, PCAP Capture Manager UI, ONVIF/WoL/UPnP UI wired to Task 6

- [ ] **Step 1: Write failing tests in `UiPolicyAndConsumerLogicV3Test.kt`**
  - `tlsTrustShieldOffCancelsSelfSignedLanImmediatelyAndOnPromptsTofu()` — verifies `WebViewSecurityPolicy.evaluateSslError(..., allowSelfSignedLan = false)` returns `CANCEL` and `true` returns `PROMPT_TOFU` for unseen LAN cert (never silent `PROCEED`).
  - `consumerHeroStateMachineNeverShowsSafeTitleOnAmberOrBlueOnLowScore()` — tests score 95 + stranger, score 55 + clean, score 35 + critical.
  - `consumerDeepLinkRoutesAllNotificationTargetsToValid4TabDestinations()` — maps `DASHBOARD`, `ALERTS`, `IDS`, `PACKETS`, `AI_SOC`, `DEVICES` cleanly in `SIMPLE` mode.
  - `portAndIpValidatorsRejectInvalidInputsAndDefaultUnifiTo8443()` *(D6)* — tests blank IP, port 0, port 70000, valid CIDR, and UniFi default port `8443`.
  - `aiConfigDraftGuardDoesNotOverwriteDirtyUserEditsOnBackgroundProbe()` *(Review Focus #4)* — verifies dirty draft state survives background `AiHubConfig` updates.
- [ ] **Step 2: Run test to verify failure**
  - Run: `.\gradlew.bat :app:testDebugUnitTest --tests "com.lanwan.sentinel.ui.UiPolicyAndConsumerLogicV3Test" --rerun`
  - Expected: FAIL.
- [ ] **Step 3: Implement all 2027 Screen upgrades, Consumer 4-tab UI, retained WebView, 11 UI/UX fixes, and Compose perf overhaul**
  - Verify zero remaining raw `.collectAsState(` across `app/src/main/java/com/lanwan/sentinel/ui/` and `MainActivity.kt` (all converted to `collectAsStateWithLifecycle()`).
  - Verify every interactive control meets `>= 48dp` minimum touch target and uses `tnum` for live metrics.
- [ ] **Step 4: Run tests & debug build to verify pass**
  - Run: `.\gradlew.bat :app:testDebugUnitTest :app:lintDebug :app:assembleDebug --rerun`
  - Expected: PASS (0 unit test failures, debug APK builds cleanly).
- [ ] **Step 5: Commit**
  - `git add app/src/main/java/com/lanwan/sentinel/MainActivity.kt app/src/main/java/com/lanwan/sentinel/ui/ app/src/test/java/com/lanwan/sentinel/ui/`
  - `git commit -m "feat(ui): ship 2027 flagship Consumer 4-tab & IT Pro UI, retained WebView, TLS Shield and Compose 120fps perf"`

---

### Task 9: VPS SOC Fleet Console v3 (`C3`, `Important #14`), Version Bump (`v3.0.0`, code 23) & Release R8 Verification

**Files:**
- Modify: `vps-server/Dockerfile`
- Modify: `vps-server/docker-compose.yml`
- Modify: `vps-server/server.py`
- Modify: `vps-server/test_server.py`
- Modify: `app/build.gradle.kts`
- Modify: `app/proguard-rules.pro`

**Interfaces:**
- Consumes: Task 6 `VpsSyncClient` `/sync-bundle` contract
- Produces:
  - `vps-server/Dockerfile`: `uvicorn server:app --host 0.0.0.0 --port 8488 --proxy-headers --forwarded-allow-ips=127.0.0.1,172.16.0.0/12,10.0.0.0/8,192.168.0.0/16`
  - `vps-server/server.py` (`SERVER_VERSION = "3.0.0"`): trusted-proxy rightmost-non-trusted `_client_ip()` (**C3**), RBAC `SENTINEL_ADMIN_TOKEN` + `agents` table SHA-256 scoped tokens + legacy `SENTINEL_API_TOKEN` compatibility (**Important #14**), canonical `/snapshots` & `/policy` + aliases `/telemetry`, `/policies`, `PATCH /policy/{id}` (`ALLOW_DOMAIN`/`ALLOW_IP` + IPv6 CIDRs + monotonic `revision`), per-profile snapshot pruning (`200/profile`), deduplicated `incidents` (`GET /incidents`, `POST /incidents/{id}/status`), `fleet_iocs` cross-site correlation + 2.5σ health drift, `GET /api/v1/sentinel/fleet`, `GET /api/v1/sentinel/sync-bundle` (`ETag` + `304` + `since_revision`), Obsidian Glass inline-SVG Fleet Dashboard (`GET /`)
  - `app/build.gradle.kts`: `versionCode = 23`, `versionName = "3.0.0-2027-flagship"`
  - `app/proguard-rules.pro`: keep rules verified for all new v3 `@Serializable`, SQLite, and NIO classes

- [ ] **Step 1: Write failing VPS tests in `vps-server/test_server.py`**
  - `test_trusted_proxy_isolates_real_client_ip_and_ignores_spoofed_left_xff()` *(C3 / Review Focus #5)* — sends 21 failed auth requests from attacker `198.51.100.7` with forged `X-Forwarded-For: 8.8.8.8, 198.51.100.7` via trusted loopback proxy; asserts `198.51.100.7` gets 429 while legitimate `203.0.113.9` succeeds (`200`).
  - `test_scoped_agent_token_allows_ingest_and_sync_bundle_but_forbids_admin_mutations()` *(Important #14 / Review Focus #5)* — creates agent token via Admin, verifies `POST /snapshots`, `POST /telemetry`, `GET /sync-bundle` succeed (`200`), while `POST/PATCH/DELETE /policy`, `POST /incidents/{id}/status`, `POST /agents` all return `403`, and legacy `SENTINEL_API_TOKEN` downgrades to Agent when `SENTINEL_ADMIN_TOKEN` is configured.
  - `test_per_profile_retention_does_not_evict_quiet_site()` — pushes 210 snapshots for Site A and 3 for Site B; asserts Site B retains all 3 snapshots.
  - `test_incidents_dedup_ack_resolve_and_cross_site_ioc_correlation()` — pushes identical malicious IP/domain from 2 profiles; asserts `CROSS_SITE_IOC` incident + `fleet_iocs` entry + Ack/Resolve status transitions.
  - `test_sync_bundle_etag_304_and_policy_allow_ipv6_toggle()` — creates `ALLOW_DOMAIN` & IPv6 `BLOCK_IP` rules, verifies `ETag` `304 Not Modified`, then `PATCH /policy/{id}` increments `revision` and breaks `304`.
  - `test_fleet_endpoint_and_dashboard_html_csp_headers()` — verifies `/api/v1/sentinel/fleet` sparklines and `/` SVG Obsidian Glass dashboard security headers.
- [ ] **Step 2: Run VPS tests to verify failure**
  - Run: `python -W error::ResourceWarning -m unittest -v vps-server\test_server.py`
  - Expected: FAIL.
- [ ] **Step 3: Implement VPS SOC Fleet Console v3, update `Dockerfile`/`docker-compose.yml`, bump Android `versionCode = 23` / `versionName = "3.0.0-2027-flagship"`, and audit `proguard-rules.pro`**
- [ ] **Step 4: Run full Gate 1 verification (VPS + Android Unit Tests + Lint + R8 Release Build + Signer Check)**
  - Run: `python -W error::ResourceWarning -m unittest -v vps-server\test_server.py`
  - Run: `.\gradlew.bat :app:testDebugUnitTest :app:lintDebug :app:assembleRelease -PSENTINEL_ALLOW_LEGACY_OTA_SIGNING=true --rerun`
  - Verify release APK `< 6 MB`, `apksigner verify` matches `6f8586bb84555b1f7cc1ee852d3ac4fdb468f5a8d38b5f347a910729490e276b`, `REAL_SECRET_HITS=0`, `TRACKED_APK_COUNT=0`.
- [ ] **Step 5: Commit**
  - `git add vps-server/ app/build.gradle.kts app/proguard-rules.pro`
  - `git commit -m "feat(vps-release): ship VPS SOC Fleet Console v3, trusted-proxy RBAC and bump NetSentinel OS to v3.0.0"`

---

## Self-Review Checklist (Completed)

- **Spec coverage:** Every section (§1–§6 + Appendix A M15–M21 & D1–D6 + all 3 User Decisions) maps 1:1 to Tasks 1–9 with zero omissions.
- **Type consistency:** Verified against live `NetworkModels.kt` (`NetworkDevice`, `RuleType`, `AiFinalUserReport`, `WifiApRecord`, `PacketRecord`, `FirewallRule`, `AiProviderConfig`) and live `vps-server/server.py` (`/snapshots`, `/policy`, `/health`, `/update.json`).
- **Review Focus:** All 5 uncovered failure modes explicitly pinned to failing tests across Tasks 1, 2, 3, 4, 5, 8, and 9.
- **Proportion:** Concise task/interface/test blueprint without redundant code transcripts.
