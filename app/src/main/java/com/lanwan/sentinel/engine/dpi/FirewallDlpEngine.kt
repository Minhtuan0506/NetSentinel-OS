package com.lanwan.sentinel.engine.dpi

import com.lanwan.sentinel.model.AlertSeverity
import com.lanwan.sentinel.model.DlpDestinationStat
import com.lanwan.sentinel.model.FirewallRule
import com.lanwan.sentinel.model.RuleType
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import kotlin.math.sqrt

/**
 * Pure-logic Compiled Firewall Rule Evaluator + Data Loss Prevention (DLP) Exfiltration
 * + Behavioral IDS (Vertical/Horizontal Scan, C2 Beaconing, Multi-Query Apex DNS Tunneling).
 */
class FirewallDlpEngine {

    data class RuleMatch(
        val blocked: Boolean,
        val matchedRule: FirewallRule? = null,
        val reason: String = ""
    )

    data class DlpEvent(
        val destination: String,
        val ip: String,
        val bytesOut: Long,
        val reason: String
    )

    data class HorizontalScanEvent(
        val srcIp: String,
        val dstPort: Int,
        val distinctTargetCount: Int,
        val sampleTargets: List<String>,
        val severity: AlertSeverity = AlertSeverity.HIGH
    )

    data class C2BeaconEvent(
        val srcIp: String,
        val dstIp: String,
        val dstPort: Int,
        val sampleCount: Int,
        val meanIatMs: Double,
        val iatCv: Double,
        val sizeCv: Double,
        val severity: AlertSeverity = AlertSeverity.HIGH
    )

    data class DnsTunnelApexEvent(
        val apexDomain: String,
        val queryCount: Int,
        val uniqueSubdomains: Int,
        val nxdomainRatio: Double,
        val txtNullCnameRatio: Double,
        val meanSubdomainEntropy: Double,
        val severity: AlertSeverity = AlertSeverity.HIGH
    )

    private data class MutableFlowStats(
        var destination: String,
        val ip: String,
        var bytesOut: Long = 0,
        var bytesIn: Long = 0,
        var packets: Long = 0,
        var alerted: Boolean = false,
        @Volatile var lastSeenMs: Long = System.currentTimeMillis()
    )

    private data class BeaconRingState(
        var lastTimestampMs: Long = -1L,
        var lastAlertedMs: Long = -1L,
        val iatRing: ArrayDeque<Long> = ArrayDeque(BEACON_RING_CAPACITY),
        val sizeRing: ArrayDeque<Int> = ArrayDeque(BEACON_RING_CAPACITY)
    )

    private data class DnsApexObs(
        val timestampMs: Long,
        val subdomainKey: String,
        val entropy: Double,
        val qType: Int,
        val isNxDomain: Boolean
    )

    private class HorizontalScanWindow(
        val targets: LinkedHashMap<String, Long> = LinkedHashMap(16, 0.75f, true),
        @Volatile var lastUpdatedMs: Long = 0L
    )

    private data class DnsApexWindow(
        val entries: ArrayDeque<DnsApexObs> = ArrayDeque(128),
        var lastAlertedMs: Long = -1L,
        @Volatile var lastUpdatedMs: Long = 0L
    )

    private class CachedRuleIndex(
        val sourceRef: List<FirewallRule>,
        val snapshot: List<FirewallRule>,
        val snapshotSize: Int,
        val compiledAtMs: Long,
        val earliestExpiryMs: Long?,
        val index: CompiledFirewallIndex
    ) {
        fun isValidFor(rules: List<FirewallRule>, nowMs: Long): Boolean {
            if (nowMs < compiledAtMs) return false
            if (earliestExpiryMs != null && nowMs >= earliestExpiryMs) return false
            if (sourceRef === rules && snapshotSize == rules.size) return true
            return snapshotSize == rules.size && snapshot == rules
        }
    }

    private val flowMap = ConcurrentHashMap<String, MutableFlowStats>()
    private val recentPortsBySrc = ConcurrentHashMap<String, MutableList<Pair<Long, Int>>>()
    private val horizontalScansBySrcPort = ConcurrentHashMap<String, HorizontalScanWindow>()
    private val beaconRings = ConcurrentHashMap<String, BeaconRingState>()
    private val dnsApexWindows = ConcurrentHashMap<String, DnsApexWindow>()

    @Volatile
    private var cachedRuleIndex: CachedRuleIndex? = null

    @Volatile
    private var compiledIndexOverride: CompiledFirewallIndex? = null

    fun setCompiledIndex(index: CompiledFirewallIndex?) {
        compiledIndexOverride = index
    }

    fun currentCompiledIndex(): CompiledFirewallIndex? = compiledIndexOverride

    fun evaluateCompiled(
        index: CompiledFirewallIndex,
        dstIp: String,
        dstPort: Int,
        hostOrSni: String
    ): RuleMatch {
        val res = index.evaluate(dstIp, dstPort, hostOrSni)
        return when (res.verdict) {
            FirewallVerdict.ALLOW_WHITELIST -> RuleMatch(
                blocked = false,
                matchedRule = index.findRuleById(res.matchedRuleId),
                reason = res.reason
            )
            FirewallVerdict.BLOCK_RULE -> RuleMatch(
                blocked = true,
                matchedRule = index.findRuleById(res.matchedRuleId),
                reason = res.reason
            )
            FirewallVerdict.BLOCK_SHIELD_PACK -> RuleMatch(
                blocked = true,
                matchedRule = null,
                reason = res.reason
            )
            FirewallVerdict.ALLOW_DEFAULT -> RuleMatch(blocked = false)
        }
    }

    @JvmOverloads
    fun evaluateRules(
        rules: List<FirewallRule>,
        dstIp: String,
        dstPort: Int,
        hostOrSni: String,
        nowMs: Long = System.currentTimeMillis()
    ): RuleMatch {
        if (rules.isEmpty()) return RuleMatch(false)
        val idx = getOrCompileIndexForRules(rules, nowMs)
        return evaluateCompiled(idx, dstIp, dstPort, hostOrSni)
    }

    private fun getOrCompileIndexForRules(rules: List<FirewallRule>, nowMs: Long): CompiledFirewallIndex {
        val current = cachedRuleIndex
        if (current != null && current.isValidFor(rules, nowMs)) {
            return current.index
        }
        synchronized(this) {
            val recheck = cachedRuleIndex
            if (recheck != null && recheck.isValidFor(rules, nowMs)) {
                return recheck.index
            }
            val snapshot = rules.toList()
            var earliestExp: Long? = null
            for (r in snapshot) {
                val exp = r.expiresAtEpochMs
                if (r.enabled && exp != null && exp > nowMs) {
                    if (earliestExp == null || exp < earliestExp) {
                        earliestExp = exp
                    }
                }
            }
            val compiled = CompiledFirewallIndex.compile(snapshot, emptyMap(), nowMs)
            cachedRuleIndex = CachedRuleIndex(
                sourceRef = rules,
                snapshot = snapshot,
                snapshotSize = snapshot.size,
                compiledAtMs = nowMs,
                earliestExpiryMs = earliestExp,
                index = compiled
            )
            return compiled
        }
    }

    fun recordFlowTraffic(
        dstIp: String,
        hostOrSni: String,
        bytesOut: Long,
        bytesIn: Long,
        thresholdMb: Int,
        nowMs: Long = System.currentTimeMillis()
    ): DlpEvent? {
        if (PacketCodec.isPrivateOrLanIp(dstIp)) return null
        val key = dstIp
        if (flowMap.size >= 2000 && !flowMap.containsKey(key)) {
            // Snapshot immutable (key, lastSeenMs) pairs BEFORE sorting so concurrent updates NEVER violate TimSort!
            val oldestKeys = flowMap.entries
                .map { it.key to it.value.lastSeenMs }
                .sortedBy { it.second }
                .take(250)
                .map { it.first }
            oldestKeys.forEach { flowMap.remove(it) }
        }
        val stat = flowMap.computeIfAbsent(key) {
            MutableFlowStats(destination = hostOrSni.ifBlank { dstIp }, ip = dstIp, lastSeenMs = nowMs)
        }
        synchronized(stat) {
            if (stat.packets > 0L && nowMs - stat.lastSeenMs > FLOW_WINDOW_RESET_MS) {
                stat.bytesOut = 0L
                stat.bytesIn = 0L
                stat.packets = 0L
                stat.alerted = false
            }
            if (hostOrSni.isNotBlank()) stat.destination = hostOrSni
            stat.bytesOut += bytesOut
            stat.bytesIn += bytesIn
            stat.packets += 1
            stat.lastSeenMs = nowMs

            val thresholdBytes = thresholdMb.coerceAtLeast(1).toLong() * 1024L * 1024L
            val ratioFloorBytes = maxOf(5L * 1024L * 1024L, thresholdBytes / 2L)
            val highOutRatio = stat.bytesOut >= ratioFloorBytes && stat.bytesOut > (stat.bytesIn + 1024L) * 5L
            if (!stat.alerted && (stat.bytesOut >= thresholdBytes || highOutRatio)) {
                stat.alerted = true
                val mb = stat.bytesOut.toDouble() / (1024.0 * 1024.0)
                val why = if (stat.bytesOut >= thresholdBytes) {
                    "Vượt ngưỡng DLP ${thresholdMb}MB gửi ra ngoài (${String.format(Locale.US, "%.2f", mb)} MB tới ${stat.destination})"
                } else {
                    "Tỷ lệ đẩy dữ liệu ra WAN bất thường (${String.format(Locale.US, "%.2f", mb)} MB out vs ${stat.bytesIn / 1024} KB in tới ${stat.destination})"
                }
                return DlpEvent(stat.destination, dstIp, stat.bytesOut, why)
            }
        }
        return null
    }

    /**
     * Backward-compatible 3-arg overload delegating to per-destination burst tracking.
     */
    fun checkPortScanBurst(srcIp: String, dstPort: Int, nowMs: Long = System.currentTimeMillis()): Boolean =
        checkPortScanBurst(srcIp = srcIp, dstIp = "", dstPort = dstPort, nowMs = nowMs)

    /**
     * Detects rapid port scanning bursts (>= 15 distinct destination ports within 5 seconds).
     * Keyed per (srcIp -> dstIp) when dstIp is provided so local VPN srcIp (10.215.0.1) tracks scans per target host.
     */
    fun checkPortScanBurst(
        srcIp: String,
        dstIp: String,
        dstPort: Int,
        nowMs: Long = System.currentTimeMillis()
    ): Boolean {
        val burstKey = if (dstIp.isNotBlank()) "$srcIp->$dstIp" else srcIp
        if (recentPortsBySrc.size >= 512 && !recentPortsBySrc.containsKey(burstKey)) {
            recentPortsBySrc.entries.removeIf { entry ->
                synchronized(entry.value) {
                    entry.value.removeAll { nowMs - it.first > 5_000L }
                    entry.value.isEmpty()
                }
            }
        }
        val list = recentPortsBySrc.computeIfAbsent(burstKey) { mutableListOf() }
        synchronized(list) {
            list.removeAll { nowMs - it.first > 5_000L }
            list.add(nowMs to dstPort)
            val distinctPorts = list.map { it.second }.toSet().size
            if (distinctPorts >= 15) {
                list.clear()
                return true
            }
        }
        return false
    }

    /**
     * Horizontal Worm Scan Matrix: tracks `(srcIp, dstPort) -> bounded Set<dstIp>` in a 10s sliding window
     * and flags HIGH when `>= 8` distinct destination hosts are probed on the same port.
     */
    fun recordHorizontalScanProbe(
        srcIp: String,
        dstIp: String,
        dstPort: Int,
        nowMs: Long = System.currentTimeMillis()
    ): HorizontalScanEvent? {
        if (srcIp.isBlank() || dstIp.isBlank() || dstPort !in 1..65535) return null
        val key = "$srcIp:$dstPort"
        ensureBoundedMapCapacity(
            map = horizontalScansBySrcPort,
            incomingKey = key,
            maxKeys = MAX_OUTER_IDS_KEYS,
            evictBatchSize = OUTER_IDS_EVICT_BATCH,
            isExpiredAndEmpty = { window ->
                synchronized(window) {
                    val iter = window.targets.entries.iterator()
                    while (iter.hasNext()) {
                        if (nowMs - iter.next().value > HORIZONTAL_SCAN_WINDOW_MS) iter.remove()
                    }
                    window.targets.isEmpty()
                }
            },
            lastUpdatedOf = { it.lastUpdatedMs }
        )
        val window = horizontalScansBySrcPort.computeIfAbsent(key) { HorizontalScanWindow(lastUpdatedMs = nowMs) }
        synchronized(window) {
            window.lastUpdatedMs = nowMs
            val targets = window.targets
            val iter = targets.entries.iterator()
            while (iter.hasNext()) {
                if (nowMs - iter.next().value > HORIZONTAL_SCAN_WINDOW_MS) {
                    iter.remove()
                }
            }
            targets[dstIp] = nowMs
            if (targets.size > MAX_HORIZONTAL_TARGETS_PER_KEY) {
                val oldest = targets.keys.firstOrNull()
                if (oldest != null) targets.remove(oldest)
            }
            if (targets.size >= HORIZONTAL_SCAN_THRESHOLD) {
                val samples = targets.keys.take(8)
                val count = targets.size
                targets.clear()
                return HorizontalScanEvent(
                    srcIp = srcIp,
                    dstPort = dstPort,
                    distinctTargetCount = count,
                    sampleTargets = samples,
                    severity = AlertSeverity.HIGH
                )
            }
        }
        return null
    }

    /**
     * C2 Beaconing Detector: per `(srcIp, dstIp, dstPort)` 32-sample IAT ring.
     * Flags when `samples >= 10`, `meanIatMs in 5_000..600_000`, `CV = sigma / mu < 0.22`,
     * and payload size `CV < 0.25`.
     */
    fun recordBeaconFlowSample(
        srcIp: String,
        dstIp: String,
        dstPort: Int,
        payloadBytes: Int,
        nowMs: Long = System.currentTimeMillis()
    ): C2BeaconEvent? {
        if (srcIp.isBlank() || dstIp.isBlank() || dstPort !in 1..65535 || payloadBytes < 0) return null
        val key = "$srcIp->$dstIp:$dstPort"
        if (beaconRings.size >= 1024 && !beaconRings.containsKey(key)) {
            val oldest = beaconRings.entries
                .map { it.key to it.value.lastTimestampMs }
                .sortedBy { it.second }
                .take(128)
            for ((k, _) in oldest) beaconRings.remove(k)
        }
        val state = beaconRings.computeIfAbsent(key) { BeaconRingState() }
        synchronized(state) {
            if (state.sizeRing.size >= BEACON_RING_CAPACITY) {
                state.sizeRing.removeFirst()
            }
            state.sizeRing.addLast(payloadBytes)

            val prevTs = state.lastTimestampMs
            state.lastTimestampMs = nowMs
            if (prevTs >= 0L && nowMs > prevTs) {
                val iat = nowMs - prevTs
                if (state.iatRing.size >= BEACON_RING_CAPACITY) {
                    state.iatRing.removeFirst()
                }
                state.iatRing.addLast(iat)
            }

            if (state.iatRing.size < BEACON_MIN_SAMPLES) return null
            if (state.lastAlertedMs >= 0L && nowMs - state.lastAlertedMs < BEACON_ALERT_COOLDOWN_MS) return null

            val iatCount = state.iatRing.size.toDouble()
            var iatSum = 0.0
            for (v in state.iatRing) iatSum += v.toDouble()
            val meanIat = iatSum / iatCount
            if (meanIat < BEACON_MIN_IAT_MS || meanIat > BEACON_MAX_IAT_MS) return null

            var iatVar = 0.0
            for (v in state.iatRing) {
                val d = v.toDouble() - meanIat
                iatVar += d * d
            }
            val iatCv = sqrt(iatVar / iatCount) / meanIat
            if (iatCv >= BEACON_MAX_IAT_CV) return null

            val sizeCount = state.sizeRing.size.toDouble()
            var sizeSum = 0.0
            for (s in state.sizeRing) sizeSum += s.toDouble()
            val meanSize = sizeSum / sizeCount
            val sizeCv = if (meanSize > 0.0) {
                var sizeVar = 0.0
                for (s in state.sizeRing) {
                    val d = s.toDouble() - meanSize
                    sizeVar += d * d
                }
                sqrt(sizeVar / sizeCount) / meanSize
            } else {
                0.0
            }
            if (sizeCv >= BEACON_MAX_SIZE_CV) return null

            state.lastAlertedMs = nowMs
            return C2BeaconEvent(
                srcIp = srcIp,
                dstIp = dstIp,
                dstPort = dstPort,
                sampleCount = state.iatRing.size,
                meanIatMs = meanIat,
                iatCv = iatCv,
                sizeCv = sizeCv,
                severity = AlertSeverity.HIGH
            )
        }
    }

    /**
     * Multi-Query Apex DNS Tunneling Detector: 10-minute sliding window per apex domain (`eTLD+1`),
     * tracking unique subdomain cardinality (`>= 25`), NXDOMAIN ratio (`>= 0.35`),
     * TXT/NULL/CNAME ratio (`>= 0.40`), and mean subdomain Shannon entropy (`>= 3.6`).
     */
    fun recordDnsApexObservation(
        qName: String,
        qType: Int,
        isNxDomain: Boolean = false,
        nowMs: Long = System.currentTimeMillis()
    ): DnsTunnelApexEvent? {
        val (apex, subKey, subEntropyStr) = splitApexAndSubdomain(qName) ?: return null
        ensureBoundedMapCapacity(
            map = dnsApexWindows,
            incomingKey = apex,
            maxKeys = MAX_OUTER_IDS_KEYS,
            evictBatchSize = OUTER_IDS_EVICT_BATCH,
            isExpiredAndEmpty = { window ->
                synchronized(window) {
                    pruneDnsWindow(window, nowMs)
                    window.entries.isEmpty()
                }
            },
            lastUpdatedOf = { it.lastUpdatedMs }
        )
        val window = dnsApexWindows.computeIfAbsent(apex) { DnsApexWindow(lastUpdatedMs = nowMs) }
        synchronized(window) {
            window.lastUpdatedMs = nowMs
            pruneDnsWindow(window, nowMs)
            val entropy = if (subEntropyStr.isNotEmpty()) DpiInspector.shannonEntropy(subEntropyStr) else 0.0
            if (window.entries.size >= MAX_DNS_OBS_PER_APEX) {
                window.entries.removeFirst()
            }
            window.entries.addLast(
                DnsApexObs(
                    timestampMs = nowMs,
                    subdomainKey = subKey,
                    entropy = entropy,
                    qType = qType,
                    isNxDomain = isNxDomain
                )
            )

            val total = window.entries.size
            if (total < DNS_TUNNEL_MIN_UNIQUE_SUBDOMAINS) return null
            if (window.lastAlertedMs >= 0L && nowMs - window.lastAlertedMs < DNS_TUNNEL_ALERT_COOLDOWN_MS) return null

            val uniqueSubs = HashSet<String>(total)
            var nxCount = 0
            var txtNullCnameCount = 0
            var entropySum = 0.0
            var entropySamples = 0
            for (obs in window.entries) {
                if (obs.subdomainKey.isNotEmpty()) {
                    uniqueSubs.add(obs.subdomainKey)
                    entropySum += obs.entropy
                    entropySamples++
                }
                if (obs.isNxDomain) nxCount++
                if (obs.qType == 16 || obs.qType == 10 || obs.qType == 5) {
                    txtNullCnameCount++
                }
            }
            val uniqueCount = uniqueSubs.size
            if (uniqueCount < DNS_TUNNEL_MIN_UNIQUE_SUBDOMAINS || entropySamples == 0) return null

            val nxRatio = nxCount.toDouble() / total.toDouble()
            val txtNullCnameRatio = txtNullCnameCount.toDouble() / total.toDouble()
            val meanEntropy = entropySum / entropySamples.toDouble()

            if (meanEntropy >= DNS_TUNNEL_MIN_MEAN_ENTROPY &&
                (nxRatio >= DNS_TUNNEL_MIN_NX_RATIO || txtNullCnameRatio >= DNS_TUNNEL_MIN_TXT_RATIO)
            ) {
                window.lastAlertedMs = nowMs
                window.entries.clear()
                return DnsTunnelApexEvent(
                    apexDomain = apex,
                    queryCount = total,
                    uniqueSubdomains = uniqueCount,
                    nxdomainRatio = nxRatio,
                    txtNullCnameRatio = txtNullCnameRatio,
                    meanSubdomainEntropy = meanEntropy,
                    severity = AlertSeverity.HIGH
                )
            }
        }
        return null
    }

    private inline fun <V> ensureBoundedMapCapacity(
        map: ConcurrentHashMap<String, V>,
        incomingKey: String,
        maxKeys: Int,
        evictBatchSize: Int,
        crossinline isExpiredAndEmpty: (V) -> Boolean,
        crossinline lastUpdatedOf: (V) -> Long
    ) {
        if (map.size < maxKeys || map.containsKey(incomingKey)) return
        map.entries.removeIf { entry -> isExpiredAndEmpty(entry.value) }
        if (map.size < maxKeys) return
        val toEvict = maxOf(evictBatchSize, map.size - maxKeys + 1)
        val oldestKeys = map.entries
            .map { it.key to lastUpdatedOf(it.value) }
            .sortedBy { it.second }
            .take(toEvict)
        for ((k, _) in oldestKeys) {
            map.remove(k)
        }
    }

    internal fun horizontalScanMapSize(): Int = horizontalScansBySrcPort.size

    internal fun dnsApexWindowMapSize(): Int = dnsApexWindows.size

    private fun pruneDnsWindow(window: DnsApexWindow, nowMs: Long) {
        while (window.entries.isNotEmpty() && nowMs - window.entries.first().timestampMs > DNS_APEX_WINDOW_MS) {
            window.entries.removeFirst()
        }
    }

    fun snapshotDlpStats(): List<DlpDestinationStat> =
        flowMap.values.map { st ->
            synchronized(st) {
                DlpDestinationStat(
                    destination = st.destination,
                    ip = st.ip,
                    bytesOut = st.bytesOut,
                    bytesIn = st.bytesIn,
                    packetCount = st.packets,
                    flaggedExfil = st.alerted,
                    lastSeenMs = st.lastSeenMs
                )
            }
        }.sortedByDescending { it.bytesOut }

    fun reset() {
        flowMap.clear()
        recentPortsBySrc.clear()
        horizontalScansBySrcPort.clear()
        beaconRings.clear()
        dnsApexWindows.clear()
        cachedRuleIndex = null
        compiledIndexOverride = null
    }

    companion object {
        const val FLOW_WINDOW_RESET_MS = 10L * 60_000L
        const val MAX_OUTER_IDS_KEYS = 512
        private const val OUTER_IDS_EVICT_BATCH = 64
        const val HORIZONTAL_SCAN_WINDOW_MS = 10_000L
        const val HORIZONTAL_SCAN_THRESHOLD = 8
        private const val MAX_HORIZONTAL_TARGETS_PER_KEY = 64
        const val BEACON_RING_CAPACITY = 32
        const val BEACON_MIN_SAMPLES = 10
        const val BEACON_MIN_IAT_MS = 5_000.0
        const val BEACON_MAX_IAT_MS = 600_000.0
        const val BEACON_MAX_IAT_CV = 0.22
        const val BEACON_MAX_SIZE_CV = 0.25
        private const val BEACON_ALERT_COOLDOWN_MS = 15L * 60_000L
        const val DNS_APEX_WINDOW_MS = 10L * 60_000L
        const val DNS_TUNNEL_MIN_UNIQUE_SUBDOMAINS = 25
        const val DNS_TUNNEL_MIN_NX_RATIO = 0.35
        const val DNS_TUNNEL_MIN_TXT_RATIO = 0.40
        const val DNS_TUNNEL_MIN_MEAN_ENTROPY = 3.6
        private const val DNS_TUNNEL_ALERT_COOLDOWN_MS = 5L * 60_000L
        private const val MAX_DNS_OBS_PER_APEX = 512

        private val TWO_PART_PUBLIC_SUFFIXES = setOf(
            "co.uk", "org.uk", "ac.uk", "gov.uk",
            "com.vn", "net.vn", "org.vn", "edu.vn", "gov.vn", "info.vn",
            "com.au", "net.au", "org.au", "co.jp", "ne.jp", "or.jp",
            "com.br", "com.sg", "co.kr", "com.cn", "com.tw", "co.nz"
        )

        internal fun splitApexAndSubdomain(qName: String): Triple<String, String, String>? {
            val clean = normalizeDomain(qName)
            if (clean.isEmpty()) return null
            val labels = clean.split('.').filter { it.isNotEmpty() }
            if (labels.size < 2) return null
            val lastTwo = "${labels[labels.size - 2]}.${labels[labels.size - 1]}"
            val apexLabelCount = if (labels.size >= 3 && lastTwo in TWO_PART_PUBLIC_SUFFIXES) 3 else 2
            val apex = labels.takeLast(apexLabelCount).joinToString(".")
            val subLabels = labels.dropLast(apexLabelCount)
            val subKey = subLabels.joinToString(".")
            val entropyInput = subLabels.joinToString("")
            return Triple(apex, subKey, entropyInput)
        }

        private fun normalizeDomain(raw: String): String =
            DpiInspector.stripHostPort(raw).trim().lowercase(Locale.ROOT).removeSuffix(".")

        private fun matchesNormalizedDomain(pattern: String, normalizedDomain: String): Boolean {
            val p = normalizeDomain(pattern)
            if (p.isEmpty() || normalizedDomain.isEmpty()) return false
            if (p.startsWith("*.")) {
                val base = p.substring(2)
                if (base.isEmpty()) return false
                return normalizedDomain == base || normalizedDomain.endsWith(".$base")
            }
            return normalizedDomain == p || normalizedDomain.endsWith(".$p")
        }

        fun matchesDomain(pattern: String, domain: String): Boolean {
            val d = normalizeDomain(domain)
            return matchesNormalizedDomain(pattern, d)
        }

        fun matchesPort(ruleValue: String, port: Int): Boolean {
            if (port !in 1..65535) return false
            val tokens = ruleValue.split(",", ";", " ").map { it.trim() }.filter { it.isNotEmpty() }
            for (token in tokens) {
                if (token.contains("-")) {
                    val parts = token.split("-")
                    if (parts.size == 2) {
                        val a = parts[0].trim().toIntOrNull() ?: continue
                        val b = parts[1].trim().toIntOrNull() ?: continue
                        if (port in minOf(a, b)..maxOf(a, b)) return true
                    }
                } else if (token.toIntOrNull() == port) {
                    return true
                }
            }
            return false
        }

        private fun matchesCidrPreparsed(cleanRule: String, targetIpInt: Int?): Boolean {
            val target = targetIpInt ?: return false
            val parts = cleanRule.split("/")
            if (parts.size != 2) return false
            val prefix = parts[1].toIntOrNull() ?: return false
            if (prefix !in 0..32) return false
            val net = ipv4ToInt(parts[0]) ?: return false
            val mask = if (prefix == 0) 0 else (-1 shl (32 - prefix))
            return (net and mask) == (target and mask)
        }

        fun matchesIpOrCidr(ruleValue: String, targetIp: String): Boolean {
            val clean = ruleValue.trim()
            val cleanTarget = targetIp.trim()
            if (clean.isEmpty() || cleanTarget.isEmpty()) return false
            if (clean.contains(':') || cleanTarget.contains(':')) {
                return matchesIpv6OrMappedCidr(clean, cleanTarget)
            }
            if (!clean.contains("/")) {
                val ruleInt = ipv4ToInt(clean)
                val targetInt = ipv4ToInt(cleanTarget)
                return if (ruleInt != null && targetInt != null) ruleInt == targetInt else clean == cleanTarget
            }
            return matchesCidrPreparsed(clean, ipv4ToInt(cleanTarget))
        }

        private fun matchesIpv6OrMappedCidr(cleanRule: String, cleanTarget: String): Boolean {
            val slashIdx = cleanRule.indexOf('/')
            val ruleAddr = if (slashIdx >= 0) cleanRule.substring(0, slashIdx).trim() else cleanRule
            val targetV6 = CompiledFirewallIndex.parseIpv6ToHiLo(cleanTarget)
            if (!ruleAddr.contains(':')) {
                // IPv4 rule vs IPv4-mapped IPv6 target (::ffff:a.b.c.d)
                if (targetV6 != null && targetV6.first == 0L && (targetV6.second ushr 32) == 0xFFFFL) {
                    val mappedV4 = (targetV6.second and 0xFFFFFFFFL).toInt()
                    return if (slashIdx < 0) {
                        ipv4ToInt(ruleAddr) == mappedV4
                    } else {
                        matchesCidrPreparsed(cleanRule, mappedV4)
                    }
                }
                return false
            }
            val ruleV6 = CompiledFirewallIndex.parseIpv6ToHiLo(ruleAddr) ?: return false
            val prefix = if (slashIdx < 0) 128 else {
                cleanRule.substring(slashIdx + 1).trim().toIntOrNull() ?: return false
            }
            if (prefix !in 0..128) return false
            val effectiveTarget = targetV6 ?: run {
                val v4 = ipv4ToInt(cleanTarget) ?: return false
                0L to (0xFFFF00000000L or (v4.toLong() and 0xFFFFFFFFL))
            }
            return when {
                prefix == 0 -> true
                prefix <= 64 -> {
                    val mask = -1L shl (64 - prefix)
                    (ruleV6.first and mask) == (effectiveTarget.first and mask)
                }
                else -> {
                    val mask = -1L shl (128 - prefix)
                    ruleV6.first == effectiveTarget.first &&
                        ((ruleV6.second and mask) == (effectiveTarget.second and mask))
                }
            }
        }

        private fun ipv4ToInt(ip: String): Int? {
            val b = PacketCodec.parseIpv4Bytes(ip) ?: return null
            return ((b[0].toInt() and 0xFF) shl 24) or
                ((b[1].toInt() and 0xFF) shl 16) or
                ((b[2].toInt() and 0xFF) shl 8) or
                (b[3].toInt() and 0xFF)
        }
    }
}
