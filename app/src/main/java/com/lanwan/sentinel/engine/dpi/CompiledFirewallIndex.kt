package com.lanwan.sentinel.engine.dpi

import com.lanwan.sentinel.model.FirewallRule
import com.lanwan.sentinel.model.RuleType
import com.lanwan.sentinel.model.ShieldPackId
import java.util.BitSet
import java.util.Locale

enum class FirewallVerdict {
    ALLOW_WHITELIST,
    BLOCK_RULE,
    BLOCK_SHIELD_PACK,
    ALLOW_DEFAULT
}

data class FirewallMatchResult(
    val verdict: FirewallVerdict,
    val matchedRuleId: String = "",
    val matchedPackId: ShieldPackId? = null,
    val reason: String = ""
) {
    val isBlocked: Boolean
        get() = verdict == FirewallVerdict.BLOCK_RULE || verdict == FirewallVerdict.BLOCK_SHIELD_PACK
}

/**
 * Compiled, immutable, thread-safe firewall lookup engine supporting O(L) reversed-label
 * domain trie matching, binary Patricia/radix IPv4 (32-bit) & IPv6 (128-bit) CIDR tries,
 * and 65,536-bit port matching with strict whitelist precedence.
 */
class CompiledFirewallIndex private constructor(
    private val allowDomainTrie: ReversedDomainTrie<FirewallRule>,
    private val allowIpV4Trie: Ipv4PatriciaTrie,
    private val allowIpV6Trie: Ipv6PatriciaTrie,
    private val blockDomainTrie: ReversedDomainTrie<FirewallRule>,
    private val blockIpV4Trie: Ipv4PatriciaTrie,
    private val blockIpV6Trie: Ipv6PatriciaTrie,
    private val blockPortBits: BitSet,
    private val blockPortRules: HashMap<Int, FirewallRule>,
    private val shieldPackTrie: ReversedDomainTrie<ShieldPackId>,
    val ruleCount: Int,
    val domainCount: Int,
    private val ruleLookup: Map<String, FirewallRule>
) {

    fun findRuleById(ruleId: String): FirewallRule? =
        if (ruleId.isEmpty()) null else ruleLookup[ruleId]

    fun evaluateDomainOnly(domain: String?): FirewallMatchResult =
        evaluate(dstIp = "", dstPort = 0, domain = domain)

    fun evaluate(dstIp: String, dstPort: Int, domain: String?): FirewallMatchResult {
        val cleanIp = dstIp.trim()
        var ipv4Init = false
        var ipv4Val: Int? = null
        var ipv6Init = false
        var ipv6Hi = 0L
        var ipv6Lo = 0L
        var ipv6Valid = false

        fun getIpv4(): Int? {
            if (!ipv4Init) {
                ipv4Init = true
                if (cleanIp.isNotEmpty() && !cleanIp.contains(':')) {
                    ipv4Val = parseIpv4ToInt(cleanIp)
                }
            }
            return ipv4Val
        }

        fun parseIpv6IfNeeded(): Boolean {
            if (!ipv6Init) {
                ipv6Init = true
                if (cleanIp.contains(':')) {
                    val parsed = parseIpv6ToHiLo(cleanIp)
                    if (parsed != null) {
                        ipv6Valid = true
                        ipv6Hi = parsed.first
                        ipv6Lo = parsed.second
                    }
                }
            }
            return ipv6Valid
        }

        val normalizedDomain = if (!domain.isNullOrBlank()) normalizeDomain(domain) else ""

        // 1. Whitelist (ALLOW_IP / ALLOW_DOMAIN) ALWAYS overrides BLOCK_* rules and Shield Packs
        if (!allowIpV4Trie.isEmpty) {
            val v4 = getIpv4()
            if (v4 != null) {
                allowIpV4Trie.match(v4)?.let { rule ->
                    return FirewallMatchResult(
                        verdict = FirewallVerdict.ALLOW_WHITELIST,
                        matchedRuleId = rule.id,
                        reason = "Cho phép theo Whitelist ${rule.value}: ${rule.description}"
                    )
                }
            } else if (parseIpv6IfNeeded() && isIpv4MappedIpv6(ipv6Hi, ipv6Lo)) {
                allowIpV4Trie.match((ipv6Lo and 0xFFFFFFFFL).toInt())?.let { rule ->
                    return FirewallMatchResult(
                        verdict = FirewallVerdict.ALLOW_WHITELIST,
                        matchedRuleId = rule.id,
                        reason = "Cho phép theo Whitelist ${rule.value}: ${rule.description}"
                    )
                }
            }
        }
        if (!allowIpV6Trie.isEmpty && parseIpv6IfNeeded()) {
            allowIpV6Trie.match(ipv6Hi, ipv6Lo)?.let { rule ->
                return FirewallMatchResult(
                    verdict = FirewallVerdict.ALLOW_WHITELIST,
                    matchedRuleId = rule.id,
                    reason = "Cho phép theo Whitelist ${rule.value}: ${rule.description}"
                )
            }
        }
        if (normalizedDomain.isNotEmpty() && !allowDomainTrie.isEmpty) {
            allowDomainTrie.match(normalizedDomain)?.let { rule ->
                return FirewallMatchResult(
                    verdict = FirewallVerdict.ALLOW_WHITELIST,
                    matchedRuleId = rule.id,
                    reason = "Cho phép theo Whitelist ${rule.value}: ${rule.description}"
                )
            }
        }

        // 2. Active BLOCK_* rules (port BitSet -> IPv4/IPv6 Patricia -> Domain trie)
        if (dstPort in 1..65535 && blockPortBits.get(dstPort)) {
            val rule = blockPortRules[dstPort]
            if (rule != null) {
                return FirewallMatchResult(
                    verdict = FirewallVerdict.BLOCK_RULE,
                    matchedRuleId = rule.id,
                    reason = "Chặn bởi luật cổng ${rule.value}: ${rule.description}"
                )
            }
        }
        if (!blockIpV4Trie.isEmpty) {
            val v4 = getIpv4()
            if (v4 != null) {
                blockIpV4Trie.match(v4)?.let { rule ->
                    return FirewallMatchResult(
                        verdict = FirewallVerdict.BLOCK_RULE,
                        matchedRuleId = rule.id,
                        reason = "Chặn bởi luật IP/CIDR ${rule.value}: ${rule.description}"
                    )
                }
            } else if (parseIpv6IfNeeded() && isIpv4MappedIpv6(ipv6Hi, ipv6Lo)) {
                blockIpV4Trie.match((ipv6Lo and 0xFFFFFFFFL).toInt())?.let { rule ->
                    return FirewallMatchResult(
                        verdict = FirewallVerdict.BLOCK_RULE,
                        matchedRuleId = rule.id,
                        reason = "Chặn bởi luật IP/CIDR ${rule.value}: ${rule.description}"
                    )
                }
            }
        }
        if (!blockIpV6Trie.isEmpty && parseIpv6IfNeeded()) {
            blockIpV6Trie.match(ipv6Hi, ipv6Lo)?.let { rule ->
                return FirewallMatchResult(
                    verdict = FirewallVerdict.BLOCK_RULE,
                    matchedRuleId = rule.id,
                    reason = "Chặn bởi luật IP/CIDR ${rule.value}: ${rule.description}"
                )
            }
        }
        if (normalizedDomain.isNotEmpty() && !blockDomainTrie.isEmpty) {
            blockDomainTrie.match(normalizedDomain)?.let { rule ->
                return FirewallMatchResult(
                    verdict = FirewallVerdict.BLOCK_RULE,
                    matchedRuleId = rule.id,
                    reason = "Chặn bởi luật tên miền ${rule.value}: ${rule.description}"
                )
            }
        }

        // 3. Enabled Shield Packs
        if (normalizedDomain.isNotEmpty() && !shieldPackTrie.isEmpty) {
            shieldPackTrie.match(normalizedDomain)?.let { packId ->
                return FirewallMatchResult(
                    verdict = FirewallVerdict.BLOCK_SHIELD_PACK,
                    matchedPackId = packId,
                    reason = "Chặn bởi Khiên ${packId.labelVi} ($normalizedDomain)"
                )
            }
        }

        // 4. Default allow
        return DEFAULT_ALLOW_RESULT
    }

    private class DomainNode<V>(
        var value: V? = null,
        var children: HashMap<String, DomainNode<V>>? = null
    )

    private class ReversedDomainTrie<V> {
        private val root = DomainNode<V>()
        var size: Int = 0
            private set

        val isEmpty: Boolean get() = size == 0

        fun insert(pattern: String, value: V): Boolean {
            val clean = normalizeDomainPattern(pattern) ?: return false
            var cur = root
            var end = clean.length
            var insertedLabels = 0
            while (end > 0) {
                val dot = clean.lastIndexOf('.', end - 1)
                val label = clean.substring(dot + 1, end)
                if (label.isEmpty()) return false
                var children = cur.children
                if (children == null) {
                    children = HashMap(2)
                    cur.children = children
                }
                var next = children[label]
                if (next == null) {
                    next = DomainNode()
                    children[label] = next
                }
                cur = next
                insertedLabels++
                end = dot
            }
            if (insertedLabels == 0) return false
            if (cur.value == null) {
                cur.value = value
                size++
            }
            return true
        }

        fun match(normalizedDomain: String): V? {
            if (normalizedDomain.isEmpty() || root.children == null) return null
            var cur: DomainNode<V> = root
            var end = normalizedDomain.length
            while (end > 0) {
                val dot = normalizedDomain.lastIndexOf('.', end - 1)
                val label = normalizedDomain.substring(dot + 1, end)
                if (label.isEmpty()) return null
                val next = cur.children?.get(label) ?: return null
                next.value?.let { return it }
                cur = next
                end = dot
            }
            return null
        }
    }

    private class Ipv4Node(
        val key: Int,
        val prefixLen: Int,
        var rule: FirewallRule? = null,
        var child0: Ipv4Node? = null,
        var child1: Ipv4Node? = null
    )

    private class Ipv4PatriciaTrie {
        private val root = Ipv4Node(0, 0)
        var count: Int = 0
            private set

        val isEmpty: Boolean get() = count == 0

        fun insert(ip: Int, prefixLen: Int, rule: FirewallRule) {
            if (prefixLen !in 0..32) return
            val masked = maskIpv4(ip, prefixLen)
            count++
            if (prefixLen == 0) {
                if (root.rule == null) root.rule = rule
                return
            }
            var parent = root
            while (true) {
                val branchBit = bitAt4(masked, parent.prefixLen)
                val child = if (branchBit == 0) parent.child0 else parent.child1
                if (child == null) {
                    val leaf = Ipv4Node(masked, prefixLen, rule)
                    if (branchBit == 0) parent.child0 = leaf else parent.child1 = leaf
                    return
                }
                val common = commonPrefix4(masked, prefixLen, child.key, child.prefixLen)
                if (common == child.prefixLen && common == prefixLen) {
                    if (child.rule == null) child.rule = rule
                    return
                }
                if (common == child.prefixLen && common < prefixLen) {
                    parent = child
                    continue
                }
                // Split child at common prefix length
                val splitKey = maskIpv4(masked, common)
                val split = Ipv4Node(
                    key = splitKey,
                    prefixLen = common,
                    rule = if (prefixLen == common) rule else null
                )
                if (bitAt4(child.key, common) == 0) split.child0 = child else split.child1 = child
                if (prefixLen > common) {
                    val leaf = Ipv4Node(masked, prefixLen, rule)
                    if (bitAt4(masked, common) == 0) split.child0 = leaf else split.child1 = leaf
                }
                if (branchBit == 0) parent.child0 = split else parent.child1 = split
                return
            }
        }

        fun match(ip: Int): FirewallRule? {
            var best: FirewallRule? = root.rule
            var cur = if (bitAt4(ip, 0) == 0) root.child0 else root.child1
            while (cur != null) {
                val mask = if (cur.prefixLen == 0) 0 else (-1 shl (32 - cur.prefixLen))
                if (((ip xor cur.key) and mask) != 0) break
                cur.rule?.let { best = it }
                if (cur.prefixLen == 32) break
                cur = if (bitAt4(ip, cur.prefixLen) == 0) cur.child0 else cur.child1
            }
            return best
        }

        private fun maskIpv4(ip: Int, prefixLen: Int): Int =
            if (prefixLen == 0) 0 else ip and (-1 shl (32 - prefixLen))

        private fun bitAt4(ip: Int, index: Int): Int =
            (ip ushr (31 - index)) and 1

        private fun commonPrefix4(a: Int, aLen: Int, b: Int, bLen: Int): Int {
            val maxLen = minOf(aLen, bLen)
            val xor = a xor b
            return if (xor == 0) maxLen else minOf(maxLen, Integer.numberOfLeadingZeros(xor))
        }
    }

    private class Ipv6Node(
        val keyHi: Long,
        val keyLo: Long,
        val prefixLen: Int,
        var rule: FirewallRule? = null,
        var child0: Ipv6Node? = null,
        var child1: Ipv6Node? = null
    )

    private class Ipv6PatriciaTrie {
        private val root = Ipv6Node(0L, 0L, 0)
        var count: Int = 0
            private set

        val isEmpty: Boolean get() = count == 0

        fun insert(hi: Long, lo: Long, prefixLen: Int, rule: FirewallRule) {
            if (prefixLen !in 0..128) return
            val (maskedHi, maskedLo) = maskIpv6(hi, lo, prefixLen)
            count++
            if (prefixLen == 0) {
                if (root.rule == null) root.rule = rule
                return
            }
            var parent = root
            while (true) {
                val branchBit = bitAt6(maskedHi, maskedLo, parent.prefixLen)
                val child = if (branchBit == 0) parent.child0 else parent.child1
                if (child == null) {
                    val leaf = Ipv6Node(maskedHi, maskedLo, prefixLen, rule)
                    if (branchBit == 0) parent.child0 = leaf else parent.child1 = leaf
                    return
                }
                val common = commonPrefix6(maskedHi, maskedLo, prefixLen, child.keyHi, child.keyLo, child.prefixLen)
                if (common == child.prefixLen && common == prefixLen) {
                    if (child.rule == null) child.rule = rule
                    return
                }
                if (common == child.prefixLen && common < prefixLen) {
                    parent = child
                    continue
                }
                val (splitHi, splitLo) = maskIpv6(maskedHi, maskedLo, common)
                val split = Ipv6Node(
                    keyHi = splitHi,
                    keyLo = splitLo,
                    prefixLen = common,
                    rule = if (prefixLen == common) rule else null
                )
                if (bitAt6(child.keyHi, child.keyLo, common) == 0) split.child0 = child else split.child1 = child
                if (prefixLen > common) {
                    val leaf = Ipv6Node(maskedHi, maskedLo, prefixLen, rule)
                    if (bitAt6(maskedHi, maskedLo, common) == 0) split.child0 = leaf else split.child1 = leaf
                }
                if (branchBit == 0) parent.child0 = split else parent.child1 = split
                return
            }
        }

        fun match(hi: Long, lo: Long): FirewallRule? {
            var best: FirewallRule? = root.rule
            var cur = if (bitAt6(hi, lo, 0) == 0) root.child0 else root.child1
            while (cur != null) {
                if (!matchesPrefix6(hi, lo, cur.keyHi, cur.keyLo, cur.prefixLen)) break
                cur.rule?.let { best = it }
                if (cur.prefixLen == 128) break
                cur = if (bitAt6(hi, lo, cur.prefixLen) == 0) cur.child0 else cur.child1
            }
            return best
        }

        private fun maskIpv6(hi: Long, lo: Long, prefixLen: Int): Pair<Long, Long> = when {
            prefixLen == 0 -> 0L to 0L
            prefixLen <= 64 -> (hi and (-1L shl (64 - prefixLen))) to 0L
            else -> hi to (lo and (-1L shl (128 - prefixLen)))
        }

        private fun matchesPrefix6(hi: Long, lo: Long, keyHi: Long, keyLo: Long, prefixLen: Int): Boolean = when {
            prefixLen == 0 -> true
            prefixLen <= 64 -> ((hi xor keyHi) ushr (64 - prefixLen)) == 0L
            else -> hi == keyHi && ((lo xor keyLo) ushr (128 - prefixLen)) == 0L
        }

        private fun bitAt6(hi: Long, lo: Long, index: Int): Int =
            if (index < 64) ((hi ushr (63 - index)) and 1L).toInt()
            else ((lo ushr (127 - index)) and 1L).toInt()

        private fun commonPrefix6(
            aHi: Long,
            aLo: Long,
            aLen: Int,
            bHi: Long,
            bLo: Long,
            bLen: Int
        ): Int {
            val maxLen = minOf(aLen, bLen)
            val xorHi = aHi xor bHi
            if (xorHi != 0L) {
                return minOf(maxLen, java.lang.Long.numberOfLeadingZeros(xorHi))
            }
            if (maxLen <= 64) return maxLen
            val xorLo = aLo xor bLo
            return if (xorLo == 0L) maxLen else minOf(maxLen, 64 + java.lang.Long.numberOfLeadingZeros(xorLo))
        }
    }

    companion object {
        private val DEFAULT_ALLOW_RESULT = FirewallMatchResult(FirewallVerdict.ALLOW_DEFAULT)

        val EMPTY: CompiledFirewallIndex by lazy { compile(emptyList(), emptyMap(), 0L) }

        fun compile(
            rules: List<FirewallRule>,
            packDomains: Map<ShieldPackId, Set<String>>,
            nowMs: Long = System.currentTimeMillis()
        ): CompiledFirewallIndex {
            val allowDomainTrie = ReversedDomainTrie<FirewallRule>()
            val allowIpV4Trie = Ipv4PatriciaTrie()
            val allowIpV6Trie = Ipv6PatriciaTrie()
            val blockDomainTrie = ReversedDomainTrie<FirewallRule>()
            val blockIpV4Trie = Ipv4PatriciaTrie()
            val blockIpV6Trie = Ipv6PatriciaTrie()
            val blockPortBits = BitSet(65536)
            val blockPortRules = HashMap<Int, FirewallRule>()
            val shieldPackTrie = ReversedDomainTrie<ShieldPackId>()
            val ruleLookup = HashMap<String, FirewallRule>(rules.size * 2 + 1)

            var activeRuleCount = 0
            for (rule in rules) {
                if (!rule.enabled) continue
                val exp = rule.expiresAtEpochMs
                if (exp != null && exp <= nowMs) continue
                activeRuleCount++
                ruleLookup[rule.id] = rule

                when (rule.type) {
                    RuleType.ALLOW_DOMAIN -> allowDomainTrie.insert(rule.value, rule)
                    RuleType.BLOCK_DOMAIN -> blockDomainTrie.insert(rule.value, rule)
                    RuleType.ALLOW_IP -> insertIpOrCidr(rule.value, rule, allowIpV4Trie, allowIpV6Trie)
                    RuleType.BLOCK_IP -> insertIpOrCidr(rule.value, rule, blockIpV4Trie, blockIpV6Trie)
                    RuleType.BLOCK_PORT -> parsePortSpec(rule.value) { port ->
                        blockPortBits.set(port)
                        blockPortRules.putIfAbsent(port, rule)
                    }
                }
            }

            var totalDomains = allowDomainTrie.size + blockDomainTrie.size
            for (packId in ShieldPackId.entries) {
                val domains = packDomains[packId] ?: continue
                for (dom in domains) {
                    if (shieldPackTrie.insert(dom, packId)) {
                        totalDomains++
                    }
                }
            }

            return CompiledFirewallIndex(
                allowDomainTrie = allowDomainTrie,
                allowIpV4Trie = allowIpV4Trie,
                allowIpV6Trie = allowIpV6Trie,
                blockDomainTrie = blockDomainTrie,
                blockIpV4Trie = blockIpV4Trie,
                blockIpV6Trie = blockIpV6Trie,
                blockPortBits = blockPortBits,
                blockPortRules = blockPortRules,
                shieldPackTrie = shieldPackTrie,
                ruleCount = activeRuleCount,
                domainCount = totalDomains,
                ruleLookup = ruleLookup
            )
        }

        private fun insertIpOrCidr(
            value: String,
            rule: FirewallRule,
            v4Trie: Ipv4PatriciaTrie,
            v6Trie: Ipv6PatriciaTrie
        ) {
            val clean = value.trim()
            if (clean.isEmpty()) return
            val slashIdx = clean.indexOf('/')
            if (slashIdx < 0) {
                if (clean.contains(':')) {
                    parseIpv6ToHiLo(clean)?.let { (hi, lo) -> v6Trie.insert(hi, lo, 128, rule) }
                } else {
                    parseIpv4ToInt(clean)?.let { ip -> v4Trie.insert(ip, 32, rule) }
                }
                return
            }
            val addrPart = clean.substring(0, slashIdx).trim()
            val prefix = clean.substring(slashIdx + 1).trim().toIntOrNull() ?: return
            if (addrPart.contains(':')) {
                if (prefix in 0..128) {
                    parseIpv6ToHiLo(addrPart)?.let { (hi, lo) -> v6Trie.insert(hi, lo, prefix, rule) }
                }
            } else {
                if (prefix in 0..32) {
                    parseIpv4ToInt(addrPart)?.let { ip -> v4Trie.insert(ip, prefix, rule) }
                }
            }
        }

        private inline fun parsePortSpec(spec: String, onPort: (Int) -> Unit) {
            val tokens = spec.split(',', ';', ' ')
            for (rawTok in tokens) {
                val token = rawTok.trim()
                if (token.isEmpty()) continue
                val dashIdx = token.indexOf('-')
                if (dashIdx > 0) {
                    val a = token.substring(0, dashIdx).trim().toIntOrNull() ?: continue
                    val b = token.substring(dashIdx + 1).trim().toIntOrNull() ?: continue
                    val lo = minOf(a, b).coerceIn(1, 65535)
                    val hi = maxOf(a, b).coerceIn(1, 65535)
                    if (a in 1..65535 && b in 1..65535) {
                        for (p in lo..hi) onPort(p)
                    }
                } else {
                    val p = token.toIntOrNull() ?: continue
                    if (p in 1..65535) onPort(p)
                }
            }
        }

        internal fun normalizeDomain(raw: String): String {
            var s = DpiInspector.stripHostPort(raw).trim()
            if (s.isEmpty()) return ""
            s = s.lowercase(Locale.ROOT)
            while (s.endsWith('.')) s = s.dropLast(1)
            while (s.startsWith('.')) s = s.drop(1)
            return s
        }

        internal fun normalizeDomainPattern(pattern: String): String? {
            var s = normalizeDomain(pattern)
            if (s.startsWith("*.")) s = s.substring(2)
            while (s.startsWith('.')) s = s.drop(1)
            if (s.isEmpty() || s == "*" || s.contains("..")) return null
            return s
        }

        private fun isIpv4MappedIpv6(hi: Long, lo: Long): Boolean =
            hi == 0L && (lo ushr 32) == 0xFFFFL

        internal fun parseIpv4ToInt(ip: String): Int? {
            val b = PacketCodec.parseIpv4Bytes(ip) ?: return null
            return ((b[0].toInt() and 0xFF) shl 24) or
                ((b[1].toInt() and 0xFF) shl 16) or
                ((b[2].toInt() and 0xFF) shl 8) or
                (b[3].toInt() and 0xFF)
        }

        internal fun parseIpv6ToHiLo(rawIp: String): Pair<Long, Long>? {
            var s = rawIp.trim()
            if (s.startsWith('[') && s.endsWith(']') && s.length > 2) {
                s = s.substring(1, s.length - 1)
            }
            val zoneIdx = s.indexOf('%')
            if (zoneIdx >= 0) s = s.substring(0, zoneIdx)
            if (s.isEmpty() || !s.contains(':')) return null

            val doubleColonIdx = s.indexOf("::")
            if (doubleColonIdx >= 0 && s.indexOf("::", doubleColonIdx + 2) >= 0) return null

            val leftPart: String
            val rightPart: String
            if (doubleColonIdx >= 0) {
                leftPart = s.substring(0, doubleColonIdx)
                rightPart = s.substring(doubleColonIdx + 2)
            } else {
                leftPart = s
                rightPart = ""
            }

            fun parseSide(side: String): List<Int>? {
                if (side.isEmpty()) return emptyList()
                val tokens = side.split(':')
                val out = ArrayList<Int>(tokens.size + 1)
                for (i in tokens.indices) {
                    val tok = tokens[i]
                    if (tok.isEmpty()) return null
                    if (tok.contains('.')) {
                        if (i != tokens.lastIndex) return null
                        val v4 = PacketCodec.parseIpv4Bytes(tok) ?: return null
                        out += ((v4[0].toInt() and 0xFF) shl 8) or (v4[1].toInt() and 0xFF)
                        out += ((v4[2].toInt() and 0xFF) shl 8) or (v4[3].toInt() and 0xFF)
                    } else {
                        if (tok.length > 4) return null
                        val v = tok.toIntOrNull(16) ?: return null
                        if (v !in 0..0xFFFF) return null
                        out += v
                    }
                }
                return out
            }

            val leftGroups = parseSide(leftPart) ?: return null
            val rightGroups = parseSide(rightPart) ?: return null
            if (doubleColonIdx < 0) {
                if (leftGroups.size != 8) return null
            } else {
                if (leftGroups.size + rightGroups.size >= 8) return null
            }

            val groups = IntArray(8)
            for (i in leftGroups.indices) groups[i] = leftGroups[i]
            val rightStart = 8 - rightGroups.size
            for (i in rightGroups.indices) groups[rightStart + i] = rightGroups[i]

            var hi = 0L
            for (i in 0..3) hi = (hi shl 16) or (groups[i].toLong() and 0xFFFFL)
            var lo = 0L
            for (i in 4..7) lo = (lo shl 16) or (groups[i].toLong() and 0xFFFFL)
            return hi to lo
        }
    }
}
