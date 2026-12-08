package com.lanwan.sentinel.engine.dpi

import com.lanwan.sentinel.model.DlpDestinationStat
import com.lanwan.sentinel.model.FirewallRule
import com.lanwan.sentinel.model.RuleType
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

/**
 * Pure-logic Firewall Rule Evaluator + Data Loss Prevention (DLP) Exfiltration & Port-Scan Detector.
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

    private data class MutableFlowStats(
        var destination: String,
        val ip: String,
        var bytesOut: Long = 0,
        var bytesIn: Long = 0,
        var packets: Long = 0,
        var alerted: Boolean = false,
        @Volatile var lastSeenMs: Long = System.currentTimeMillis()
    )

    private val flowMap = ConcurrentHashMap<String, MutableFlowStats>()
    private val recentPortsBySrc = ConcurrentHashMap<String, MutableList<Pair<Long, Int>>>()

    fun evaluateRules(
        rules: List<FirewallRule>,
        dstIp: String,
        dstPort: Int,
        hostOrSni: String
    ): RuleMatch {
        if (rules.isEmpty()) return RuleMatch(false)
        val normalizedDomain = if (hostOrSni.isNotBlank()) normalizeDomain(hostOrSni) else ""
        var parsedTargetIpInit = false
        var parsedTargetIp: Int? = null

        for (rule in rules) {
            if (!rule.enabled) continue
            val matchedAllow = when (rule.type) {
                RuleType.ALLOW_IP -> matchesIpOrCidr(rule.value, dstIp)
                RuleType.ALLOW_DOMAIN -> normalizedDomain.isNotEmpty() && matchesNormalizedDomain(rule.value, normalizedDomain)
                else -> false
            }
            if (matchedAllow) {
                return RuleMatch(false, rule, "Cho phép theo Whitelist ${rule.value}: ${rule.description}")
            }
        }

        for (rule in rules) {
            if (!rule.enabled) continue
            when (rule.type) {
                RuleType.ALLOW_IP, RuleType.ALLOW_DOMAIN -> Unit
                RuleType.BLOCK_PORT -> {
                    if (matchesPort(rule.value, dstPort)) {
                        return RuleMatch(true, rule, "Chặn bởi luật cổng ${rule.value}: ${rule.description}")
                    }
                }
                RuleType.BLOCK_IP -> {
                    val clean = rule.value.trim()
                    val matched = if (!clean.contains("/")) {
                        clean == dstIp
                    } else {
                        if (!parsedTargetIpInit) {
                            parsedTargetIp = ipv4ToInt(dstIp)
                            parsedTargetIpInit = true
                        }
                        matchesCidrPreparsed(clean, parsedTargetIp)
                    }
                    if (matched) {
                        return RuleMatch(true, rule, "Chặn bởi luật IP/CIDR ${rule.value}: ${rule.description}")
                    }
                }
                RuleType.BLOCK_DOMAIN -> {
                    if (normalizedDomain.isNotEmpty() && matchesNormalizedDomain(rule.value, normalizedDomain)) {
                        return RuleMatch(true, rule, "Chặn bởi luật tên miền ${rule.value}: ${rule.description}")
                    }
                }
            }
        }
        return RuleMatch(false)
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
    }

    companion object {
        const val FLOW_WINDOW_RESET_MS = 10L * 60_000L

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
            if (!clean.contains("/")) {
                return clean == targetIp
            }
            return matchesCidrPreparsed(clean, ipv4ToInt(targetIp))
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
