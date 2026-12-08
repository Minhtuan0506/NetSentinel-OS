# NetSentinel OS v3.0.0 ("2027 Flagship") — Design Specification

**Date:** 2026-12-08  
**Baseline:** `v2.6.1-superpowers-hardened` (`versionCode = 22`, commit `df93a7c` on `main`)  
**Target Release:** `v3.0.0-2027-flagship` (`versionCode = 23`)  
**Status:** Ready for User Approval (Builder Check resolved + User Product Decisions recorded)

---

## 1. Intent & Why

NetSentinel OS `v2.6.1` achieved strong defensive hardening and test coverage, yet a zero-blindspot end-to-end audit across all 59 Android Kotlin source files and the VPS FastAPI SOC hub uncovered:
- **6 Critical operational bugs** (VPN TCP zero-window deadlock, non-HTTP DPI reassembly deadlock + FIN flush drop, MikroTik SSH factory-reset `no-defaults=yes` brick regression, VPS global 429 lockout behind Nginx, volatile/cross-network-colliding SSH & LAN TLS TOFU pins, and VPN unacked-queue eviction / fixed RTO / truncated half-close).
- **8 Important algorithmic/security gaps** (100% IPv6 VPN bypass, ICMP blackhole & >1472 B UDP drops, OpenWrt UCI allowlist bypass, missing `meshReport`/`deepAudit` in Watchdog fingerprint, `runBrowserAiAssist` bypassing `aiAutoFixSafeEnabled`, 2 dead `ThreatCorrelationEngine` rules, missing horizontal port-scan / QUIC Initial SNI / DNS `AAAA`/`CNAME`, linear-dBm 20 MHz Wi-Fi planner, and VPS global snapshot eviction + single shared admin/agent token).
- **11 UI/UX bugs, 13 unwired backend-to-UI loops, and 4 structural bottlenecks** (`MainViewModel.kt` at 7,497 lines, `SentinelRepository` coarse `@Synchronized` contention + monolithic `sentinel_state_v2.json` startup I/O, 140+ lifecycle-unaware `collectAsState()` calls, and non-streaming sequential AI).

`v3.0.0` transforms NetSentinel OS into a **2027-grade flagship autonomous network & mobile SOC platform** that is genuinely proactive, fast, rock-solid on real networks, visually refined in both **Consumer (`SIMPLE`)** and **Engineer (`IT_PRO`)** modes, and backed by a multi-site **VPS SOC Fleet Console** — with **100% working real code and zero mocks/stubs**.

---

## 2. Approaches Considered & Selection

| Approach | Summary | Trade-Offs | Verdict |
|---|---|---|---|
| **Approach 1 — Full 2027 Flagship (All 5 Tracks)** | Fix all Critical/Important/UX bugs + 13 E2E loops; upgrade VPN to NIO Dual-Stack (IPv4+IPv6) with RFC 7323/Karn-Jacobson/QUIC SNI/JA4 & $O(L)$ Compiled Firewall; migrate persistence to zero-bloat Android SQLite WAL (lossless JSON migration); modularize `MainViewModel` into 6 coordinators; full 2027 Obsidian Glass/Ceramic Mist WCAG AA UI + 4 interactive Canvas visualizations + Compose 120fps perf; 5 Proactive Pillars (Baselines, Playbooks, 1-Tap Shield Packs, Multi-Provider Streaming AI + Offline Remediation, VPS SOC Fleet v3). | Largest implementation scope (5 coordinated TDD tracks + Emulator Gate 2 + VPS upgrade), requires strict per-track verification to prevent regressions. | **SELECTED by user (`"1 nhe"`)** |
| **Approach 2 — Flagship UX & Proactive First** | Fix Critical/UX bugs + 2027 UI + Shield Packs + Streaming AI + Playbooks + VPS Nginx fix, while keeping blocking 64-session IPv4-only VPN, JSON storage, and flat VPS snapshots. | Faster & lower refactor risk, but leaves IPv6 firewall bypass, 64-session VPN ceiling, JSON startup scaling, and multi-site VPS eviction unsolved. | Rejected |
| **Approach 3 — Core Infra Refactor First** | Full VPN NIO Dual-Stack + SQLite WAL + modular ViewModel + NIO LAN Scanner + VPS Fleet v3, with minimal bug-only UI fixes. | Strong engine, but fails the core 2027 flagship visual craft & Consumer/IT Pro ergonomics objective. | Rejected |

---

## 3. Goals, Non-Goals, Anti-Goals & Hard Constraints

### Goals
1. **Zero Critical/Important Regressions & Bugs:** Close all 6 Critical, 8 Important, 7 Minor, 6 v2.6.1 deferred minor, and 11 UI/UX bugs, plus all 13 unwired backend-to-UI loops.
2. **2027 Visual Craft & Smoothness:** WCAG AA contrast everywhere, tabular numerals (`tnum`), 48dp+ touch targets, IME-safe frosted navigation, retained router WebView across tabs, 4 interactive Canvas visualizations, and lifecycle-aware Compose state splitting.
3. **True Proactivity & Flexibility:** Per-profile behavioral baselines in Doze-safe Watchdog, autonomous IF-THEN Playbooks with 1-tap Undo, 1-tap offline Shield Packs (`50k–100k` domain capacity at `<10 µs/pkt`), multi-provider streaming AI Hub with failover + verified offline remediation, and multi-site VPS Fleet Console.

### Non-Goals & Anti-Goals
- **No mocks, stubs, fake charts, or synthetic telemetry.** Every UI number, Canvas plot, Shield Pack hit, Playbook run, and VPS Fleet sparkline must come from real runtime state.
- **No heavy bloat:** Do NOT add Room/KSP/kapt annotation processors, TensorFlow/ML runtimes, on-device GGUF LLMs, third-party Compose charting libraries, or a Node/React build chain on VPS. Use native Android `SQLiteOpenHelper` (WAL), pure Compose `Canvas`, pure Kotlin math/crypto, and zero-build HTML/CSS/SVG on VPS.
- **No offensive or unsafe bypasses:** Strictly defensive diagnostics and authorized, allowlisted administration. No HTTPS MITM Root CA decryption, no ARP spoofing/MITM attacks, no aggressive 60s active `/24` background scans draining battery, no unbounded PCAP disk growth.
- **No silent background destructive execution:** Neither Playbooks nor VPS `/sync-bundle` may ever auto-execute `HIGH_IMPACT` actions (reboot, factory reset, Wi-Fi password change, deleting credentials/profiles, disabling security shields, UPnP port deletion, cross-origin AI `baseUrl`/`apiKey` edits, or SSH/TLS changed-key override). All `HIGH_IMPACT` actions remain Fail-Closed behind explicit human + biometric/PIN confirmation.

### Hard Constraints (Invariants)
- **Seamless In-Place OTA Compatibility:** Keep `applicationId = "com.lanwan.sentinel"`, bump `versionCode = 23`, `versionName = "3.0.0-2027-flagship"`, and preserve signing lineage (`6f8586bb84555b1f7cc1ee852d3ac4fdb468f5a8d38b5f347a910729490e276b` via `-PSENTINEL_ALLOW_LEGACY_OTA_SIGNING=true` unless custom release keystore is explicitly provided).
- **Lossless Data & Credential Migration:** Upgrading `v2.6.1 → v3.0.0` must automatically migrate `sentinel_state_v2.json` → `sentinel_v3.db` and `ai-provider.enc` → `AiHubConfig` with zero loss of profiles, trusted devices, rules, alerts, router configs, or API keys.
- **Strict Per-Profile Isolation:** All devices, alerts, local firewall rules, Shield Pack overrides, baselines, playbooks, domain analytics, SSH known-hosts, LAN TLS pins, and VPS sync payloads are partitioned by `networkProfileId` (and `networkKey`).
- **R8 Release Size & Safety:** Release APK stays R8-minified + resource-shrunk, target `< 6 MB` including gzipped Shield Packs, `lintVitalRelease` clean, zero hardcoded secrets, zero tracked APKs in Git.
- **VPS Backward Compatibility:** Existing `v2.6.1` clients using `SENTINEL_API_TOKEN` must continue working without downtime when VPS upgrades to `v3.0.0`.

---

## 4. Detailed Architecture (5 Integrated Tracks)

### Track 1 — Hardened Dual-Stack NIO VPN Data Plane, Compiled Firewall & Behavioral IDS

#### 1.1 Event-Driven Dual-Stack VPN (`VpnNioEngine.kt`, `NetSentinelVpnService.kt`, `PacketCodec.kt`)
- **Non-Blocking NIO `Selector` Proxy (IPv4 + IPv6):**
  - Replace the 160-thread / 64-session blocking socket proxy with a 2-loop event-driven engine (`tunReadLoop` reading TUN frames → lock-free inbound queue → single NIO `Selector` worker managing non-blocking `SocketChannel` and `DatagramChannel` instances with pooled `ByteBuffer` slabs).
  - *Android `ojluni` safety rule:* Channels are configured `configureBlocking(false)` before `vpnService.protect(channel.socket())` and connect; never call blocking `socket().getInputStream()/getOutputStream()` or `soTimeout` on `SocketChannel` adaptors (avoids API 26–33 `blockingLock()` deadlock). Max concurrent flows raised from **64 → 1,024**.
  - **Dual-Stack IPv6 TUN:** Configure both IPv4 (`10.215.0.1/32`, `0.0.0.0/0`, virtual DNS `10.215.0.53`) and IPv6 (`fd00:215::1/128`, `::/0`, virtual DNS `fd00:215::53`) in `VpnService.Builder` (and remove bare `allowFamily(AF_INET6)` bypass). Extend `PacketCodec` with full IPv6 header parsing/building + TCP/UDP/ICMPv6 pseudo-header checksums.
  - **MTU & Large UDP/ICMP:** Set TUN MTU to `1500`. For inbound UDP payloads exceeding single-frame MTU (`> 1472 B` IPv4 / `> 1452 B` IPv6), emit valid IPv4 fragments (`MF` bit + fragment offset in 8-byte units) / IPv6 Fragment Extension Header (`Next Header = 44`) instead of silently dropping DNSSEC/QUIC packets. Handle ICMPv4/ICMPv6 Echo Requests via protected `InetAddress.isReachable` / diagnostic echo synthesizer so `ping` works under `FULL_DPI` instead of blackholing.
- **TCP State Machine & Stall Elimination (Fixes C1, C2, C5):**
  - **Zero-Window Fix (C1):** Whenever `advertisedWindowForQueue()` yields `0`, unconditionally set `session.zeroWindowAdvertised = true` on that TCP header (whether from `enqueueData`, `sendTcpAck`, or upstream `dataPkt`). When client sends a 0-byte Zero-Window Probe (`payloadLength == 0` while `zeroWindowAdvertised` or `seq == expectedSeq - 1`), ALWAYS emit an immediate ACK advertising the current window. When drain reopens the window (`> 0`), atomically clear `zeroWindowAdvertised` and emit a window-update ACK strictly ordered after the last transmitted `seq`.
  - **TCP RFC 7323 + OOO + Half-Close + Karn/Jacobson RTO (C5):**
    - Negotiate MSS + Window Scale (`shift = 4`, up to 1 MB effective window) in SYN-ACK options.
    - Throttle upstream reads whenever `inFlightBytes >= clientWindow` **OR** `unackedQueue.size >= MAX_UNACKED_SEGMENTS (64)` — never evict unacked segments on small-frame streams.
    - Maintain a bounded 16-segment out-of-order (`TreeMap<Long, ByteArray>`) reassembly buffer per TCP flow; defer FIN flush until `finSeq == nextExpectedClientSeq`.
    - Full half-close: upstream EOF sends server FIN to Android and transitions to `UPSTREAM_FIN_SENT`, keeping the client→upstream upload half open until client sends FIN or 60s idle timeout.
    - Adaptive RTO per RFC 6298: initialize `SRTT = 250ms`, `RTTVAR = 125ms`, update on non-retransmitted ACKs, exponential backoff (`RTO *= 2`, clamped `[200ms, 16_000ms]`, max 8 retries).
  - **DPI Initial Reassembly Deadlock Fix (C2):**
    - `DpiInspector.isTcpInitialPayloadComplete()` only holds packets when bytes match a concrete multi-byte TLS ClientHello header (`0x16 0x03 0x00..0x04` with sane record length `<= 16,384`) or a complete HTTP verb + space (`"GET "`, `"POST "`, etc. — NEVER 1-byte prefixes like `"G"` or `"P"`).
    - Enforce a hard **`INITIAL_DPI_HOLD_MS = 180ms`** timer on the `Selector` loop: if an incomplete initial buffer has not completed within 180ms, inspect what arrived and flush upstream immediately.
    - On client `FIN` with buffered initial bytes, if `enqueueOutboundChunks` returns `false` (backpressure), keep `finPending = true` and flush when outbound space drains instead of dropping bytes.

#### 1.2 Compiled Firewall Index, Whitelist & 1-Tap Shield Packs (`CompiledFirewallIndex.kt`, `ShieldPackManager.kt`, `FirewallDlpEngine.kt`)
- **Compiled Atomic Index (`AtomicReference<CompiledFirewallIndex>`):**
  - Reversed-label domain trie (`com -> tracker -> *`) supporting exact & subdomain wildcard matching in $O(L)$ where $L$ is label count (`< 10 µs/packet` even at 100,000 domains).
  - Binary Patricia / radix trie for IPv4 (32-bit) and IPv6 (128-bit) exact IPs & CIDRs.
  - 65,536-bit `BitSet` for exact port rules.
- **Rule Precedence & Whitelist:**
  - Add `RuleAction.ALLOW_DOMAIN` and `RuleAction.ALLOW_IP` (plus `RuleScope` / optional `expiresAtEpochMs: Long?` for TTL Playbook quarantines).
  - Strict evaluation order: (1) Active `ALLOW_DOMAIN` / `ALLOW_IP` whitelist → **ALLOW immediately**; (2) Active manual/VPS/Playbook `BLOCK_*` rules (cap raised from 256 → **500** matching VPS); (3) Enabled Shield Packs; (4) Default allow.
- **5 Curated Offline Shield Packs (`app/src/main/assets/shield_packs/*.txt.gz`)** *(Builder Call — settled)*:
  - **`50k–100k` domain capacity at `< 10 µs/pkt`** is the verified **`CompiledFirewallIndex` engine capacity** (proven by a 50,000-domain JVM benchmark test supporting large user-imported or VPS-synced lists).
  - The 5 shipped offline `.txt.gz` asset packs bundle a clean, high-signal, **permissive-license-only** (MIT / CC0 / Public Domain / first-party curated — zero GPL/NC licensing encumbrance) real domain baseline (~2,000–5,000 domains across all 5 packs, `< 150 KB` compressed, zero network download required to activate, guaranteed free of core OS/Google/Apple/GitHub/VPS endpoints):
    1. `malware_c2.txt.gz` — Malware, Ransomware & C2 domains
    2. `phishing_vn.txt.gz` — Phishing, Brand-Impersonation & VN Scam domains
    3. `ads_trackers.txt.gz` — Ad Networks & Cross-App Trackers
    4. `iot_telemetry.txt.gz` — Smart TV, Camera & IoT Phone-Home Telemetry
    5. `family_safe.txt.gz` — Adult, Gambling & Unsafe Content domains
  - Enabling/disabling packs compiles the merged `CompiledFirewallIndex` on `Dispatchers.Default` and swaps the `AtomicReference` atomically (`< 150ms`), with per-pack hit counters and persisted active pack IDs per profile.

#### 1.3 QUIC Initial SNI, JA4 TLS Fingerprint, DNS `AAAA`/`CNAME` & Behavioral IDS (`DpiInspector.kt`, `DomainTrafficAggregator.kt`, `ThreatCorrelationEngine.kt`)
- **QUIC v1/v2 Initial SNI Extraction (`UDP/443`):** Pure-Kotlin RFC 9001 §5.2 implementation (`HKDF-Extract` / `HKDF-Expand-Label` with QUIC v1 salt `0x38762cf7f55934b34d179ae6a4c80cadccbb7f0a` & v2 salt `0x0dede3def700a6db819381be6e269dcbf9bd2ed9`, `AES-128-GCM` payload decryption & `AES-ECB` header-protection removal) to parse the embedded TLS 1.3 `CRYPTO` frame ClientHello and extract SNI + ALPN. Feeds directly into `CompiledFirewallIndex` `BLOCK_DOMAIN` / `ALLOW_DOMAIN` enforcement!
- **JA4 Fingerprint:** Compute standard JA4 string (`t|q` + TLS version + `d|i` + cipher count + ext count + ALPN + `_<sha256_12(sorted_ciphers)>_<sha256_12(sorted_exts_sigalgs)>`) on TCP & QUIC ClientHello packets; surface in `PacketDpiScreen` detail and flag known scanner/C2 JA4 patterns.
- **DNS Parser Extension:** Parse `A` (`1`), `AAAA` (`28`), and `CNAME` (`5`) answer records; populate dual-stack IP→Domain cache so subsequent IPv4 & IPv6 flows inherit domain attribution.
- **`DomainTrafficAggregator`:** Lock-free per-profile domain telemetry (`domain`, `queryCount`, `bytesOut`, `bytesIn`, `blockedCount`, `categoryPackId`, `lastSeenMs`) populated in **both** `DNS_GUARD` and `FULL_DPI`, retaining top 500 active domains per profile.
- **Behavioral IDS Detectors (in `FirewallDlpEngine` + `ThreatCorrelationEngine`):**
  - *Horizontal Worm Scan Matrix:* Track `(srcIp, dstPort) -> bounded Set<dstIp>` in a 10s sliding window; trigger `HIGH` alert when `>= 8` distinct LAN hosts are probed on the same port.
  - *C2 Beaconing Detector:* Per-`(src, dstIp, dstPort)` 32-sample IAT ring; flag when `samples >= 10`, mean IAT in `[5s, 600s]`, Coefficient of Variation `CV = sigma / mu < 0.22`, and payload size std-dev is low.
  - *Multi-Query DNS Exfiltration:* Per-apex (eTLD+1) 10-minute sliding window tracking unique subdomain cardinality (`>= 25`), NXDOMAIN ratio (`>= 0.35`), TXT/NULL/CNAME ratio (`>= 0.40`), and mean subdomain Shannon entropy (`>= 3.6 bits/char`).
  - *Correlation Dead-Rule Fixes:* Map VPN virtual source IPs (`10.215.0.1`, `fd00:215::1`) to `localNet.localIp` in Rule #2; use `DeepForensicsReport.cgnatDetected || DeepForensicsReport.doubleNatDetected` in Rule #11.

---

### Track 2 — SQLite WAL Storage, Modular `MainViewModel`, Fast NIO LAN / Physics Wi-Fi 6E-7 & 13 Closed E2E Loops

#### 2.1 Zero-Bloat SQLite WAL Storage & Lock-Free Hot Path (`SentinelStateStore.kt`, `SentinelSqliteStore.kt`, `SentinelRepository.kt`)
- **Schema (`sentinel_v3.db`, `SQLiteOpenHelper`, WAL mode, `foreign_keys = ON`):**
  - Tables: `profiles`, `devices` (PK `(profile_id, id)` + index `(profile_id, mac)`), `alerts` (index `(profile_id, timestamp_ms DESC)`), `firewall_rules` (index `(profile_id, enabled)`), `config_backups` (index `(profile_id, router_id, created_at DESC)`), `ai_messages` (index `(profile_id, timestamp_ms)`), `sla_samples` (index `(profile_id, timestamp_ms)`), `baselines` (PK `profile_id`), `playbooks` (PK `(profile_id, id)`), `playbook_runs` (index `(profile_id, timestamp_ms DESC)`), `domain_stats` (PK `(profile_id, domain)`), `kv_meta`.
  - Pure-Kotlin `SentinelStateStore` interface lets Android use `SentinelSqliteStore` while JVM unit tests inject `InMemorySentinelStateStore` (and dedicated migration/SQLite contract tests verify serialization & migration round-trips).
- **Async Startup & Lossless Migration:**
  - Never read storage synchronously on Main thread in `SentinelRepository.init`. Hydrate asynchronously on `Dispatchers.IO` with an `isHydrated: StateFlow<Boolean>` signal (completing in `< 60ms` on WAL).
  - If `sentinel_v3.db` has no profiles and `sentinel_state_v2.json` exists, parse and insert all legacy profiles, devices, alerts, rules, backups, and AI chat history inside a single SQLite transaction, verify row counts, then atomically rename legacy file to `sentinel_state_v2.json.migrated`.
- **Lock-Free VPN Hot Path:**
  - Replace `@Synchronized recordPacket()` and `@Synchronized incrementRuleHit()` contention with a bounded lock-free ring buffer (`ArrayDeque` under a dedicated packet-only spin/light lock, flushed to UI `StateFlow` on a 250ms ticker) and `ConcurrentHashMap<String, AtomicLong>` rule-hit accumulators merged at 1 Hz (eliminating 200 StateFlow emissions/sec during block bursts and eliminating UI/persistence pauses on `tunReadLoop`).
  - Lazy hex-dump formatting: compute hex strings only for packets retained in the UI ring or matching alerts/PCAP, never on dropped fast-path packets.

#### 2.2 Decomposing `MainViewModel.kt` (7,497 lines → Thin Facade + 6 Coordinators)
Decompose `MainViewModel.kt` into 6 internal domain coordinators sharing `SentinelRepository`, `CredentialVault`, and `viewModelScope`, leaving `MainViewModel` (`< 1,000` lines) as the Compose-facing facade preserving existing public method signatures where convenient:
1. **`ProfileLifecycleCoordinator`**: Profile CRUD, auto-match binding, monotonic `profileSwitchEpoch` cancellation, per-profile WebView/TOFU teardown.
2. **`NetworkSweepOrchestrator`**: Single unified 360° sweep pipeline invoked identically by Dashboard, AI Autopilot, and Watchdog (removes ~180 lines of duplication). Wires `harvestSnmpRouterTables` & `probeUpstreamModems` into `runFullSystemDeepAudit()`. Passes `meshReport` and `deepAudit` into `computePostureFingerprint()`.
3. **`AiCommandOsDispatcher`**: Single policy-enforced execution gate for Autopilot, Browser AI, and Live Tools — guarantees `aiAutoFixSafeEnabled` is strictly honored in `runBrowserAiAssist` (fixes Important #10).
4. **`RouterOpsController`**: Unified MikroTik REST / Binary / SSH / OpenWrt / UniFi execution with pre-change + post-change auto-backup & `ConfigDiffEngine` diff generation.
   - **Fix C6:** Change MikroTik SSH factory reset at `MainViewModel.kt:4908` from `no-defaults=yes` to `no-defaults=no`.
   - **Fix Important #8 (OpenWrt UCI Allowlist):** Explicitly block `wireless.*.key`, `wireless.*.encryption=none`, `firewall.*.input=ACCEPT`, `network.lan.ipaddr`, `network.lan.netmask`, and `dropbear` / `uhttpd` WAN exposure in `RouterAutomationEngine.isAllowlistedSshAdminCommand()`, forcing `BLOCKED` or dedicated `HIGH_IMPACT` confirmed Wi-Fi flow matching MikroTik's guardrails.
   - **Fix Minor #16:** Replace all 4 `.substringBefore(":")` router host extractions with `RouterAutomationEngine.extractHostFromUrlOrHost()` (IPv6-safe).
5. **`ToolboxDiagnosticsController`**: Parallel `coroutineScope { async }` SLA pings (fixes Minor #19), live PCAP stats (`packetCount`, `byteCount`, `limitReached`, `failed`) + Capture Manager (list/share/delete/auto-prune keeping newest 20 `.pcap` files or `< 100 MB`), WoL subnet-directed broadcast (computed from `localNet.subnetCidr`) + post-wake ping verification, ONVIF `allowCleartextBasicFallback` UI toggle + snapshot save/share + 1-tap "Isolate Camera from WAN" rule, UPnP confirmation-gated SOAP `DeletePortMapping` in `UpnpIgdAuditor`.
6. **`FleetSyncOtaController`**: VPS sync/bundle pull, Agent token config, OTA SHA-256 + pre-install APK signing-certificate lineage verification (`PackageManager.GET_SIGNING_CERTIFICATES` vs installed app signing digest before launching PackageInstaller).

#### 2.3 Persistent Per-Profile SSH Known-Hosts & LAN TLS TOFU (Fixes C4)
- Store encrypted per-profile pin tables inside `CredentialVault`:
  - `SshKnownHostPin(networkProfileId, routerIdOrHostPort, keyType, sha256Fingerprint, firstSeenMs, lastVerifiedMs)`
  - `LanTlsCertPin(networkProfileId, routerIdOrHostPort, sha256Fingerprint, subjectCn, issuerCn, firstSeenMs)` (also synced with `RouterProfile.pinnedCertSha256`).
- Scope keys by `"$networkProfileId::$routerIdOrHostPort"` — completely eliminating false MITM lockouts when switching between different networks that share `192.168.1.1` / `192.168.88.1`.
- Wire complete UI: Router Edit dialog displays current TLS & SSH SHA-256 fingerprints with `Xóa pin / Tin cậy lại` action; changed-key errors open an explicit `HIGH_IMPACT` confirmation dialog wiring `allowChangedHostKey = true` / TLS re-pin after user confirms.

#### 2.4 Fast NIO LAN Scanner, Bayesian Identity Fusion & Physics Wi-Fi 6/6E/7 RF Planner
- **NIO LAN Scanner (`LanDiscoveryEngine.kt`):** Replace blocking per-host TCP port loops with a single-`Selector` non-blocking scanner (max 192 concurrent sockets, adaptive connect timeout `120–350ms` scaled from gateway RTT) + early-termination HTTP/RTSP banner reader (stops immediately upon `</title>` or `\r\n\r\n`, eliminating 550ms Keep-Alive stalls). Bind SSDP (`239.255.255.250:1900`), WS-Discovery (`239.255.255.250:3702`), and mDNS (`224.0.0.251:5353`) sockets explicitly to the active LAN `NetworkInterface` (`wlan0`/`eth0`), plus harvest IPv6 neighbors (`AAAA` mDNS + router `ip -6 neigh` when connected). Target full `/24` discovery in `~2–3s`.
- **Bayesian Device Identity Fusion (`DeviceFingerprintEngine.kt`):** Replace rigid `if/else` waterfall with calibrated log-odds evidence scoring across OUI, mDNS services, open port vector, TLS cert CN/Org, HTTP Server/Title, ONVIF/UPnP XML, and DHCP vendor class; store `categoryConfidence: Int` (0–100) and `identityEvidence: List<String>` on `LanDevice` (defaulting safely for backward compatibility). Also fixes RFB 3.7/3.8 split read in `ActiveServiceExploitAuditor.kt`.
- **Physics Wi-Fi 6/6E/7 RF Planner (`WifiSpectrumAnalyzer.kt` + `MeshNetworkAnalyzer.kt`):**
  - Convert AP RSSI to linear milliwatts ($P_{\text{mW}} = 10^{\text{RSSI}/10}$) and integrate fractional spectral overlap across full **20 / 40 / 80 / 160 / 320 MHz** candidate channel blocks for 2.4 GHz (`1/6/11`), 5 GHz (UNII-1/2A/2C/3 with mild DFS radar penalty), and 6 GHz (**PSC channels** `5, 21, 37, ..., 213` + both IEEE 802.11be `320-1` and `320-2` overlapping channel grids, fixing `centerFreq1Mhz` check to verify `channelWidthMhz == 160` / `80+80`).
  - Parse IEEE 802.11e **QBSS Load IE (Element ID `11`)** from `ScanResult.informationElements` (API 30+) to extract real AP-reported **channel airtime utilization (0–100%)** and **associated station count**, plus Wi-Fi 7 **Multi-Link Element (ID `255`, Ext `107`)** MLD MAC when available.
  - Upgrade `MeshNetworkAnalyzer` to cluster vendor BSSIDs via OUI + SSID + MLE MLD-MAC + multi-octet offset tolerance (instead of rigid `maxDelta = 8`), and run **DSATUR weighted graph coloring** to emit a concrete non-overlapping multi-node Mesh channel plan.

---

### Track 3 — Proactive Autonomous Brain (Baselines + Playbooks + AI Hub v3 + Offline Remediation)

#### 3.1 Per-Profile `BehavioralBaselineEngine` (`engine/soc/BehavioralBaselineEngine.kt`)
- Tracks per-profile statistical norms persisted in SQLite `baselines` table:
  - `RunningStat` (Welford O(1) count, EWMA mean, variance) for: WAN gateway RTT, internet RTT, packet loss %, active online device count, Wi-Fi channel utilization %.
  - `DeviceBehaviorRecord`: per-MAC `hourlyPresenceBitmask: Int` (24 bits), `dayOfWeekBitmask: Int` (7 bits), `seenCount`, `typicalPorts`.
  - `48h Trend Buckets`: rolling hourly health score, WAN latency, and blocked-threat counts for historical sparklines.
- **Watchdog Integration (`BackgroundWatchdogService.kt`):**
  - Warmup guard (`sampleCount >= 10`) and **3-consecutive-tick anomaly confirmation** to eliminate transient noise / Doze wake false positives.
  - Every Doze-safe Watchdog tick records WAN RTT into baseline, performs passive ARP / neighbor delta check, inspects OS `systemHttpProxy` for unexpected MITM proxy injection, checks gateway TLS cert pin drift, computes full posture fingerprint (including `meshReport` & `deepAudit`), and pulls VPS `/sync-bundle` if configured.

#### 3.2 `AutomationPlaybookEngine` (`engine/soc/AutomationPlaybookEngine.kt`)
- **Data Model:** `AutomationPlaybook(id, profileId, name, description, enabled, triggerType, thresholdParams, actionType, actionParams, ttlMinutes, cooldownMinutes, lastTriggeredMs)` + `PlaybookRunRecord(id, playbookId, profileId, timestampMs, triggerSummary, actionTaken, undoPayload, undone)`.
- **5 Built-In Presets (toggleable in 1 tap from both Simple & IT Pro UI) *(User Decision)*:**
  - **Default-ON (2/5 — non-disruptive alert/audit presets enabled by default on clean install and `v2.6.1 → v3.0.0` upgrade):**
    1. *Chống chiếm quyền DNS / Proxy MITM* (`DNS_OR_PROXY_HIJACK` → `NOTIFY_HIGH_PRIORITY` + `TARGETED_DEEP_AUDIT` + if VPN already ON, enforce active protection; if VPN OFF, prompt 1-tap enable).
    2. *Cảnh báo suy hao mạng WAN kéo dài* (`WAN_LATENCY_DRIFT` > 2.5σ for 3 ticks → `TARGETED_DEEP_AUDIT` + offline remediation suggestion + alert).
  - **Default-OFF (3/5 — opt-in 1-tap active containment/capture presets):**
    3. *Cách ly thiết bị lạ giờ khuya* (`ROGUE_DEVICE_OFF_HOURS` 00:00–05:30 → `TEMP_DPI_QUARANTINE_TTL` 60 min + high-priority alert).
    4. *Tự quay PCAP chứng cứ khi có quét cổng / C2* (`C2_OR_SCAN_BURST` → `TIMED_PCAP_60S` + alert).
    5. *Tự bật Khiên Mã độc khi phát hiện lỗ hổng Critical* (`MESH_OR_AUDIT_CRITICAL` → `SHIELD_PACK_ENABLE(malware_c2)` + alert).
- **Background VPN Respect Rule *(User Decision)*:** When a Playbook fires in background Watchdog while the user has manually turned `NetSentinelVpnService` **OFF** (or is in `DNS_GUARD` while `FULL_DPI`/PCAP is required), the Playbook MUST **never silently start or restart `NetSentinelVpnService`** (no unexpected socket drops or Android 15 FGS violations). Instead, it persists the rule/Shield Pack state cleanly and dispatches an actionable high-priority notification prompting 1-tap VPN activation/upgrade. If VPN is already running at the required tier, enforcement executes immediately. Undo reverts the persisted rule/pack/capture state without forcibly restarting VPN.
- **Hard Safety Boundary:** Playbook engine maintains an explicit compile-time allowlist of `SAFE`/`MODERATE` reversible actions (`TEMP_DPI_QUARANTINE_TTL`, `TIMED_PCAP_60S`, `TARGETED_DEEP_AUDIT`, `SHIELD_PACK_ENABLE`, `NOTIFY_HIGH_PRIORITY`). Any destructive / `HIGH_IMPACT` router or credential mutation is **structurally unrepresentable** as an automatic Playbook action (can only generate a pending human confirmation card). Every executed Playbook action creates a `PlaybookRunRecord` with **1-tap Undo** (e.g., removing the TTL quarantine rule or restoring the prior pack state).
- **AI Command OS Expansion (38 → 40 Tools):** Add `PLAYBOOK_LIST` (read-only) and `PLAYBOOK_MANAGE` (SAFE toggle preset / create reversible rule; validated through the same engine allowlist).

#### 3.3 Multi-Provider `AiHubConfig`, SSE Streaming, Parallel ReAct & `OfflineRemediationEngine`
- **Multi-Provider Vault (`AiHubConfig` in `CredentialVault.kt`):**
  - Stores a list of `AiProviderSlot(id, displayName, dialect, baseUrl, apiKey, model, enabled, priority)` with `activeSlotId` and `autoFailoverEnabled: Boolean`.
  - Automatic lossless migration from legacy single `ai-provider.enc` into slot #0 on first read.
  - **1-Tap Presets:** NobiHome (default), Google Gemini (`generativelanguage.googleapis.com`), OpenAI (`api.openai.com`), **Anthropic Claude** (`api.anthropic.com` — native `/v1/messages` with `x-api-key` and `anthropic-version: 2023-06-01`), OpenRouter (`openrouter.ai`), Groq (`api.groq.com`), Custom HTTPS.
  - **Circuit-Breaker Failover:** If the active slot fails with network error, HTTP `429`, or `5xx`, automatically fail over to the next enabled slot with an API key; trip a 5-minute circuit breaker after 3 consecutive failures on a slot and surface which provider answered in the message metadata.
- **SSE Streaming & Parallel ReAct (`AiNetworkAnalyzer.kt`):**
  - Stream tokens incrementally via `stream: true` across OpenAI-compatible SSE (`data: {...}`), Gemini SSE (`streamGenerateContent?alt=sse`), and Anthropic native SSE (`content_block_delta`) into a `streamingDraftText: StateFlow<String>` so the user sees text in `< 1.5s`.
  - Execute read-only ReAct tool calls within each round concurrently via `coroutineScope { batch.map { async { ... } }.awaitAll() }` with per-tool timeouts.
  - **Priority-Weighted Token Budgeter (Fixes Minor #15):** Never slice mid-tag across `<untrusted_telemetry>...</untrusted_telemetry>`. Always close delimiters cleanly, keep anomalies/alerts/untrusted devices/critical CVSS proofs at full detail, and compress healthy unchanged trusted devices into compact grouped counts.
- **Deterministic `OfflineRemediationEngine` (`engine/ai/OfflineRemediationEngine.kt`):**
  - Upgrades `AiUserReportParser.buildLocalFallbackUserReport()` so even with **zero API key** or **offline internet**, NetSentinel evaluates live telemetry (exposed ports, rogue devices, UPnP mappings, congested Wi-Fi channels, disabled Shield Packs, DNS/Proxy anomalies) and emits real structured `AiUserReport` with clickable `pendingActions` and `pendingRules` wired through the exact same verified command dispatcher.

---

### Track 4 — 2027 Flagship UI/UX Design System, 4 Interactive Canvas Visualizations & Compose Performance

#### 4.1 2027 Design System (`HyperTheme.kt`, `HyperComponents.kt`)
- **WCAG AA Palette & Multi-Depth Surfaces:**
  - *Ceramic Mist Light:* `background = #F2F5FA`, `surface = #FFFFFF`, `surfaceElevated = #F9FBFF` (with `1dp` crisp `#DCE4F0` hairline & subtle tonal lift), `surfaceSubtle = #EBF0F7`, `textPrimary = #0B1324`, `textSecondary = #42526B`, `textMuted = #5B6B82`.
  - *Obsidian Glass Dark:* `background = #070B12`, `surface = #101723`, `surfaceElevated = #182233` (luminous `#293750` hairline), `surfaceSubtle = #141D2C`, `textPrimary = #F8FAFC`, `textSecondary = #9FB0C7`, `textMuted = #8294AE` (contrast `>= 4.8:1` on `surfaceSubtle`).
  - *Accessible Semantic Ink & Container Pairs* (both themes guaranteed `>= 4.5:1` AA contrast): `emeraldInk`/`emeraldContainer`, `amberInk`/`amberContainer`, `cyanInk`/`cyanContainer`, `crimsonInk`/`crimsonContainer`, `blueInk`/`blueContainer`.
- **8-Role `HyperTypography` + Tabular Numerals:**
  - Add `displayScore`, `metricHero`, `metricCompact`, `sectionTitle`, `cardTitle`, `bodyDefault`, `labelBadge`, `codeMono`; apply `fontFeatureSettings = "tnum"` on every numeric metric, speed, RTT, score, packet count, and timestamp.
- **Motion, Ergonomics & Chrome Hygiene:**
  - Replace `Modifier.scale()` press feedback with `Modifier.graphicsLayer { scaleX = ...; scaleY = ... }` spring physics.
  - Enforce minimum `48dp × 48dp` interactive touch targets across all icon buttons, pills, profile chips, and row actions.
  - **IME-Aware Frosted Bottom Capsule:** Hide the floating bottom navigation capsule cleanly when `WindowInsets.isImeVisible` is true (`MainActivity.kt`) instead of pushing it on top of the keyboard; remove double `.imePadding()` gap in `AdminBrowserScreen`.
  - **Admin Browser Ergonomics:** Move AI Assist trigger into a sleek compact top/header pill or collapsible edge dock so it never overlaps Router Save/Apply buttons; auto-probe HTTPS (`443`) before HTTP (`80`) when defaulting gateway URL (fixes Minor #20).
  - **IT Pro Chrome Simplification:** Flatten double-stacked `HyperSegmentedTabs` into single-level compact pill strips; remove duplicate `AiSettingsAndVaultTab` from `WAN_TOOLS` (keep single canonical AI Hub in `AI_SOC` with deep-link jump from Settings); replace misleading `"BẬT"/"TẮT"` badges on one-shot action tiles with clean action chevrons; rotate/pulse active scan icons.

#### 4.2 Four Real Interactive Compose Canvas Visualizations (`TopologyAndMarkdown.kt`, `VisualCharts.kt`)
1. **`InteractiveTopologyCanvas`:** Radial/hierarchical gateway → Mesh AP → LAN device graph with `pointerInput(detectTapGestures)` hit-testing, color-synced status rings (trusted / untrusted / critical / offline), animated packet pulse along active edges, tapping any node opens a quick-inspect modal sheet (Trust, Rename, Quarantine/Block, Open Detail).
2. **`BezierTrafficSparkline`:** Cubic Bezier RX/TX live throughput chart with matched legend, dynamic Y-axis scale ticks (`Kbps/Mbps`), touch-drag scrub tooltip displaying exact timestamp + RX/TX values, and pre-allocated `remember` `Path`/`Brush` objects (zero allocation inside `onDraw`).
3. **`WifiSpectrumCanvas`:** Dedicated 2.4 / 5 / 6 GHz band-switcher RF spectrum chart drawing Gaussian/trapezoid channel envelopes per scanned AP (exact center freq + 20/40/80/160/320 MHz width + RSSI height), overlaid with QBSS % airtime utilization badges and a glowing highlighted optimal recommended channel band.
4. **`ConfigDiffViewer`:** Interactive router backup comparator with Backup A / Backup B dropdown selectors (defaulting to latest vs previous, not hardcoded `[1]` vs `[0]`), color-coded green `+` / red `-` / muted context lines, change-count summary pills (`+N added / -M removed`), and search filter.

#### 4.3 All 11 UI/UX Fixes & 120fps Compose Performance Overhaul
- **Persistent WebView Host:** Retain the active `AdminBrowserScreen` `WebView` instance across bottom-tab switches via an Activity-scoped `WebViewSessionHolder` (explicitly destroyed & cleared on `activeProfileId` change or explicit "Đóng phiên" action); migrate all sub-tab indices to `rememberSaveable`.
- **Honest `TLS Trust Shield` Toggle (`AdminBrowserScreen.kt` + `DeviceDetailScreen.kt`):** Deduplicate SSL TOFU aggregation helper; wire `allowSelfSignedLan` faithfully: when **OFF**, `evaluateSslError` returns `CANCEL` immediately (strict CA mode); when **ON**, first-contact / changed-cert LAN hosts prompt the explicit TOFU dialog and persist approved pins to `CredentialVault`.
- **Consumer (`SIMPLE`) Mode 4-Tab Architecture & Polish (`ConsumerSimpleScreens.kt`, `AiSimpleAssistantScreen.kt`, `MainActivity.kt`) *(User Decision)*:**
  - Expand `ConsumerNavTab` from 3 tabs → **4 clean tabs**: `HOME` (`Trang chủ`), `PROTECTION` (`Bảo vệ`), `DEVICES` (`Thiết bị`), `SETTINGS` (`Cài đặt`). Keep `Trang chủ` ultra-clean (Hero health score, quick 1-tap Shield toggle, Wi-Fi & Speed detail pills, AI assistant bar), while moving **1-Tap Shield Packs**, **Top Domains Analytics**, **Proactive Playbooks toggles**, and **IDS/Alerts Feed** into the dedicated `Bảo vệ` tab.
  - Unify Hero card color/title/status state machine (never show blue for low score or `"An toàn"` on Amber stranger warning).
  - Route ALL notification deep-links & AI `APP_NAVIGATE` targets cleanly in `SIMPLE` mode (`DASHBOARD` → `HOME`; `ALERTS`/`IDS`/`PACKETS` → `PROTECTION`; `AI_SOC` → `HOME` + open AI sheet; `DEVICES` → `DEVICES`).
  - Remember last active VPN tier (`FULL_DPI` vs `DNS_GUARD`) when toggling Consumer Shield OFF→ON so saved IP/Port rules stay enforced.
  - Add direct `Bật Lá chắn` interactive CTA button inside `AiSimpleAssistantScreen` when a block requires VPN, and emit truthful toasts across all 4 IT Pro screens whenever a rule is saved while VPN is OFF or in `DNS_GUARD`.
  - Make Consumer Wi-Fi & Speed pills open rich interactive detail bottom sheets (and handle Cellular/4G/5G Speed tests honestly without saying `"Hãy kết nối Wi-Fi"`).
  - Upgrade Consumer Device bottom sheet to show **all** `detectedFaults` + `riskReasons`, allow renaming any device (trusted or untrusted), and clearly dim offline devices with last-seen badge.
  - Keep Consumer Network Profile switcher/creator accessible even when `profiles.size == 1` (remove dead `simpleMode` parameter or wire it properly in `NetworkProfileBar.kt`).
- **Input Validation:** Validate IP/CIDR + require confirmation on MikroTik Block IP (`DeviceDetailScreen.kt:803-822`); enforce strict `1..65535` port validation across all 4 port inputs; align UniFi default port to `8443` everywhere.
- **Compose 120fps Performance:**
  - Migrate all **140+ `collectAsState()` → `collectAsStateWithLifecycle()`** (already provided by `lifecycle-runtime-compose:2.8.7`).
  - Split `DashboardScreen`'s 46 root flow collections into modular child composables each collecting only its slice; isolate `ScoreArcGauge` sweep animation into draw-phase `Canvas` so only the gauge redraws.
  - Have `MainActivity` derive lightweight badge counts (`distinctUntilChanged`) instead of observing full `devices`/`alerts` lists.
  - Move `PacketDpiScreen` filtering/sorting to `Dispatchers.Default` (`produceState`/`flowOn`) + add **Live / Pause** capture freeze toggle.
  - Memoize `.filter`/`.take` lists & backup line splits with `remember(key)`, replace `idx`-prefixed `LazyColumn` keys with stable entity IDs, eliminate nested `horizontalScroll` inside `LazyColumn` items where avoidable, and protect editable AI configuration form state from background probe overwrites.

---

### Track 5 — VPS SOC Fleet Console v3 (`vps-server/`)

#### 5.1 Trusted-Proxy Rate Limiting & Scoped Auth (Fixes C3 & Important #14)
- **Trusted Proxy IP Extraction:**
  - Update [Dockerfile](file:///d:/APKKKKKKKKK/Lan_Wan/vps-server/Dockerfile) CMD to pass `--proxy-headers --forwarded-allow-ips=127.0.0.1,172.16.0.0/12,10.0.0.0/8,192.168.0.0/16` (configurable via `SENTINEL_TRUSTED_PROXIES`).
  - Implement strict `_client_ip(request)` in `server.py`: only parse `X-Forwarded-For` / `X-Real-IP` when `request.client.host` falls inside `SENTINEL_TRUSTED_PROXIES`; extract the **rightmost non-trusted IP** in `X-Forwarded-For` so external attackers cannot spoof headers to evade rate limits, while Nginx proxy traffic resolves to each real external client IP (eliminating the global 429 DoS).
- **Scoped Agent Tokens vs Admin Token & Canonical Routes *(Builder Call — settled)*:**
  - **Canonical routes & backward-compatible aliases:** Preserve live `POST /api/v1/sentinel/snapshots` and `GET/POST/DELETE /api/v1/sentinel/policy` as primary routes for zero-downtime `v2.6.1` compatibility; expose `POST /api/v1/sentinel/telemetry` and `GET /api/v1/sentinel/policies` as aliases, plus add `PATCH /api/v1/sentinel/policy/{id}` (toggle enabled/disabled) and `GET /api/v1/sentinel/sync-bundle`.
  - **Policy schema expansion:** Expand VPS policy CRUD to support `ALLOW_DOMAIN` / `ALLOW_IP` alongside `BLOCK_*` and IPv6 CIDRs, incrementing monotonic `revision` on every create/delete/toggle.
  - **OTA publishing:** Remains file/SSH-based per existing VPS ops (NO HTTP multipart APK upload endpoint; keeps Nginx `client_max_body_size 1m` and avoids adding `python-multipart`).
  - **RBAC token separation:**
    - When `SENTINEL_ADMIN_TOKEN` IS configured, `SENTINEL_ADMIN_TOKEN` has full Admin rights (policy CRUD/toggle, incident Ack/Resolve, agent token create/revoke, web SOC admin), while legacy `SENTINEL_API_TOKEN` is **downgraded to Agent-scoped** (returning `403 Forbidden` on admin/delete/agent endpoints so a leaked mobile token cannot wipe fleet policies).
    - When `SENTINEL_ADMIN_TOKEN` is NOT set, `SENTINEL_API_TOKEN` retains Admin fallback so existing single-env VPS deployments keep working seamlessly.
  - **`agents` SQLite table:** Stores `agent_id`, `label`, nullable `network_profile_id` (`NULL` = roaming device token allowed to push snapshots for any profile, preserving Android's single global `VpsSyncConfig` vault across roaming networks; non-null = optionally pinned to a single fixed site), `token_hash` (SHA-256), `created_at`, `last_seen_at`, `revoked_at`.
  - **Scoped Agent Token allowlist:** Permitted ONLY on `POST /api/v1/sentinel/snapshots` (and alias `/telemetry`), `GET /api/v1/sentinel/policy` (and alias `/policies`), `GET /api/v1/sentinel/sync-bundle`, `GET /api/v1/sentinel/update.json`, and `GET /api/v1/sentinel/health`. Any policy write/delete, incident status write, or agent management call returns HTTP `403 Forbidden`.
  - **VPS Policy Reconciliation on Android *(Builder Call — settled)*:** Android persists `origin` (`"LOCAL"` vs `"VPS"`) and `remotePolicyId` on `firewall_rules`. Pulling `/sync-bundle` performs **authoritative reconciliation** for `origin == "VPS"` rules (adding new, toggling changed, removing deleted remote rules) while NEVER mutating or deleting `origin == "LOCAL"` user rules.

#### 5.2 Multi-Site Fleet Schema, Incidents, Cross-Site IOC Correlation & 1-RTT Sync Bundle
- **Normalized SQLite Schema (`WAL` mode):**
  - `snapshots`: add indexed columns `network_profile_id`, `network_key`, `agent_id`, `health_score`, `alert_count`, `device_count`, `received_at`; prune **per `network_profile_id`** (keep newest 200 per profile, max 20,000 total) instead of global `LIMIT 500`.
  - `incidents`: deduplicated `(network_profile_id, incident_key)` with `severity`, `title`, `first_seen_at`, `last_seen_at`, `occurrences`, `status` (`OPEN` / `ACKED` / `RESOLVED`), `acked_at`, `resolved_at`.
  - `policies`: add monotonic `revision INTEGER` auto-incremented on every create/delete/toggle so clients can sync via `since_revision` + `ETag`.
  - `fleet_iocs`: incremental cross-site IOC index tracking `(ioc_type, ioc_value) -> distinct network_profile_ids`; flags `CROSS_SITE_IOC` incident whenever the same suspicious IP/domain appears across `>= 2` profiles, plus flags `HEALTH_DRIFT` when a site's health score drops `> 2.5σ` below its rolling 7-day baseline (when `n >= 6`).
- **New/Upgraded Endpoints:**
  - `GET /api/v1/sentinel/fleet`: returns per-profile summary cards (latest health, devices, open incidents, 24h health sparkline points, last seen, cross-site IOC alerts).
  - `GET /api/v1/sentinel/incidents` & `POST /api/v1/sentinel/incidents/{id}/status` (`ACKED` / `RESOLVED`, Admin-only).
  - `POST /api/v1/sentinel/agents` & `DELETE /api/v1/sentinel/agents/{agent_id}` (Admin-only scoped token lifecycle).
  - `GET /api/v1/sentinel/sync-bundle?since_revision=N`: returns `304 Not Modified` on matching `If-None-Match` ETag, or compact JSON bundle (`revision`, `policies`, `fleet_iocs`, `update_meta`). On Android, every synced rule is re-validated locally by `FirewallDlpEngine` and never executes router/destructive commands.
  - **Cross-Site `fleet_iocs` Handling on Android *(User Decision)*:** By default, `fleet_iocs` received from `/sync-bundle` surface as **advisory IDS alerts + 1-tap "Chặn ngay" approval cards** (never silently blocking traffic). An opt-in toggle `"Tự động chặn IOC chéo chi nhánh"` (default `false`) in Settings allows power users to automatically materialize synced `fleet_iocs` as `origin = "VPS_IOC"` `BLOCK_IP`/`BLOCK_DOMAIN` rules (still overridable by local `ALLOW_*` whitelist).
  - **Web SOC Fleet Dashboard (`GET /`):** Pure HTML/CSS/inline-SVG Obsidian Glass dashboard displaying per-profile Fleet Cards with 24h SVG health sparklines, deduplicated Incidents table with Ack/Resolve controls, Policies manager, and Cross-Site IOC banner.

---

## 5. Verification & Release Gates

1. **Strict TDD Per Track:** Every bugfix and new feature writes failing tests first (red → green → refactor) before committing.
2. **Gate 1 (Fresh Automated Verification):**
   - Android JVM unit tests (`:app:testDebugUnitTest --rerun`): 100% pass across existing 177 tests + new v3.0.0 suites (target `260+` tests covering NIO TCP zero-window/half-close/RTO/IPv6, QUIC Initial SNI, JA4, CompiledFirewallIndex + Whitelist + Shield Packs, Behavioral IDS, SQLite migration/contract, Physics Wi-Fi 6E/7, Bayesian Fingerprinter, Baselines, Playbooks + safety invariants, Multi-Provider AI/SSE/Failover, Offline Remediation, and UI security/policy helpers).
   - `lintDebug` + `assembleDebug` + R8 `assembleRelease -PSENTINEL_ALLOW_LEGACY_OTA_SIGNING=true` (`lintVitalRelease` clean, APK `< 6 MB`, `apksigner` v2 verified with signer `6f8586bb...`).
   - Secret scan: `REAL_SECRET_HITS=0`, `TRACKED_APK_COUNT=0`.
   - VPS test suite (`python -W error::ResourceWarning -m unittest -v vps-server\test_server.py`): 100% pass (proxy IP isolation, scoped agent vs admin auth, per-profile retention, incidents Ack/Resolve, cross-site IOC correlation, ETag `/sync-bundle`, zero `ResourceWarning`).
3. **Gate 2 (Android 16 Emulator E2E `Medium_Phone_API_36.1`):**
   - Clean install `v2.6.1` (code 22) → seed active profile/alerts/rules → in-place `pm install -r` upgrade to R8-minified `v3.0.0` (code 23).
   - Verify lossless JSON→SQLite migration, `FLAG_SECURE`, `singleTop`, Consumer & IT Pro 2027 UI rendering, Shield Packs toggle, persistent WebView across tab switch, Profile A → unbound Profile B → Profile A isolation, `APP_FATAL_OR_ANR=0`, and clean emulator teardown (`REMAINING_EMU_PROCS=0`).
   - Clearly note simulated `AndroidWifi` coverage vs physical router/mesh/dual-stack hardware.
4. **Human Release Gate:** Pause with full Gate 1 + Gate 2 evidence before merging `feat/v3.0.0-2027-flagship` → `main`, deploying VPS `3.0.0`, pushing tag `v3.0.0`, or creating GitHub Release `v3.0.0`.

---

## 6. Decisions Left to the Builder

The builder has freedom to decide (within the constraints above):
- Exact internal helper/class/file subdivision inside each track package.
- Exact Canvas padding, stroke widths, Bezier control points, and animation spring damping ratios within the WCAG AA tokens and 48dp touch-target minimum.
- Exact SQLite column order and migration helper implementation details, provided all indexes, WAL pragmas, and lossless round-trips are preserved.
- Exact test fixture contents and curated domain list entries inside the 5 `.txt.gz` Shield Pack assets (permissive-license only, real non-empty entries, zero core OS/app/VPS endpoints).

---

## Appendix A — Authoritative Enumeration of Minor & Deferred Bugs Covered in §4

This appendix makes §4 100% self-contained (zero external audit ledger required):

### 7 Audit Minors on `df93a7c`
- **M15:** Mid-tag `<untrusted_telemetry>` truncation at `AiNetworkAnalyzer.kt:902-909` → fixed by Track 3.3 Priority-Weighted Token Budgeter.
- **M16:** IPv6-breaking `.substringBefore(":")` router host parsing at `MainViewModel.kt:1997, 2849, 4843, 6050` → fixed by Track 2.2 (`RouterAutomationEngine.extractHostFromUrlOrHost()`).
- **M17:** Unbound multicast `DatagramSocket()` in SSDP & WS-Discovery (`LanDiscoveryEngine.kt:501-589`) → fixed by Track 2.4 explicit LAN `NetworkInterface` binding.
- **M18:** Keep-Alive 550ms full-timeout banner stalls (`DeviceFingerprintEngine.kt:422-433, 572-579`) → fixed by Track 2.4 early-termination on `</title>` or `\r\n\r\n`.
- **M19:** Sequential SLA ping loop (`MainViewModel.kt:3088-3133`) → fixed by Track 2.2 parallel `coroutineScope { async }` pings.
- **M20:** Default gateway URL hardcoded HTTP (`MainViewModel.kt:625, 2956`) → fixed by Track 4.1 HTTPS-443 probe before HTTP-80 fallback.
- **M21:** Missing pre-install APK signing-cert lineage verification (`OtaUpdater.kt:191-196`) → fixed by Track 2.2 `PackageManager.GET_SIGNING_CERTIFICATES` digest match against installed package.

### 6 Deferred Minors from `v2.6.1` Final Review
- **D1:** Zero-window ACK vs window-reopen ACK ordering race (`NetSentinelVpnService.kt`) → fixed by Track 1.1 atomic zero-window state transition.
- **D2:** Out-of-order FIN flushing `dpiBuffer` before sequence check (`NetSentinelVpnService.kt`) → fixed by Track 1.1 bounded OOO reassembly + `finSeq == nextExpectedClientSeq` guard.
- **D3:** Non-HTTP plaintext protocol starting with HTTP verb waiting for `\r\n\r\n` (`DpiInspector.kt:222-241`) → fixed by Track 1.1 strict HTTP verb + space check & 180ms `INITIAL_DPI_HOLD_MS` cap.
- **D4:** RFB 3.7/3.8 split read of `1 + numTypes` bytes (`ActiveServiceExploitAuditor.kt:1105-1114`) → fixed by Track 2.4 exact `readFully` helper.
- **D5:** Duplicate SSL TOFU aggregation & URL scheme helpers across `AdminBrowserScreen.kt` / `DeviceDetailScreen.kt` → fixed by Track 4.3 shared `WebViewSecurityPolicy` helper.
- **D6:** UniFi port `443` vs `8443` mismatch (`DevicesScreen.kt:39, 962-965`) → fixed by Track 4.3 unified `8443` default + strict port `1..65535` validation.
