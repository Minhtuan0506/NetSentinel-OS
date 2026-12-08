package com.lanwan.sentinel.engine.dpi

import android.content.Context
import com.lanwan.sentinel.model.FirewallRule
import com.lanwan.sentinel.model.ShieldPackId
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.InputStream
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicReference
import java.util.zip.GZIPInputStream

/**
 * Loads offline gzipped Shield Pack domain lists and maintains an atomic
 * [CompiledFirewallIndex] snapshot for lock-free packet evaluation.
 */
class ShieldPackManager(
    private val openAssetStream: (String) -> InputStream?
) {

    private val packCache = ConcurrentHashMap<ShieldPackId, Set<String>>()
    private val indexRef = AtomicReference(CompiledFirewallIndex.EMPTY)

    fun loadPackDomains(id: ShieldPackId): Set<String> {
        packCache[id]?.let { return it }
        val loaded = LinkedHashSet<String>()
        val stream = runCatching { openAssetStream(id.assetFileName) }.getOrNull()
        if (stream != null) {
            runCatching {
                GZIPInputStream(stream).bufferedReader(Charsets.UTF_8).use { reader ->
                    reader.forEachLine { rawLine ->
                        val domain = sanitizePackDomainLine(rawLine) ?: return@forEachLine
                        if (!isProtectedCoreDomain(domain)) {
                            loaded.add(domain)
                        }
                    }
                }
            }
        }
        val immutable = if (loaded.isEmpty()) emptySet() else java.util.Collections.unmodifiableSet(loaded)
        val prev = packCache.putIfAbsent(id, immutable)
        return prev ?: immutable
    }

    fun getPackDomainCount(id: ShieldPackId): Int = loadPackDomains(id).size

    fun rebuildIndex(
        rules: List<FirewallRule>,
        activePacks: Set<ShieldPackId>,
        nowMs: Long = System.currentTimeMillis()
    ): CompiledFirewallIndex {
        val packMap = HashMap<ShieldPackId, Set<String>>(activePacks.size)
        for (packId in activePacks) {
            val domains = loadPackDomains(packId)
            if (domains.isNotEmpty()) {
                packMap[packId] = domains
            }
        }
        val compiled = CompiledFirewallIndex.compile(rules, packMap, nowMs)
        indexRef.set(compiled)
        return compiled
    }

    suspend fun rebuildIndexAsync(
        rules: List<FirewallRule>,
        activePacks: Set<ShieldPackId>,
        nowMs: Long = System.currentTimeMillis()
    ): CompiledFirewallIndex = withContext(Dispatchers.Default) {
        rebuildIndex(rules, activePacks, nowMs)
    }

    fun currentIndex(): CompiledFirewallIndex = indexRef.get()

    companion object {
        private val CORE_ALLOWLIST_DOMAINS = setOf(
            "soc.tuannguyenminh.com",
            "tuannguyenminh.com",
            "9r.nobihome.vn",
            "nobihome.vn",
            "github.com",
            "githubusercontent.com",
            "googleapis.com",
            "google.com",
            "gstatic.com",
            "apple.com",
            "icloud.com",
            "android.com",
            "cloudflare.com",
            "microsoft.com",
            "live.com",
            "windowsupdate.com"
        )

        private val DOMAIN_LABEL_REGEX =
            Regex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")

        fun fromContext(context: Context?): ShieldPackManager =
            ShieldPackManager { assetFileName ->
                if (context == null) null
                else runCatching { context.assets.open("shield_packs/$assetFileName") }.getOrNull()
            }

        internal fun sanitizePackDomainLine(rawLine: String): String? {
            var line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("!") ||
                line.startsWith("//") || line.startsWith(";")
            ) {
                return null
            }
            val commentIdx = line.indexOf('#')
            if (commentIdx >= 0) {
                line = line.substring(0, commentIdx).trim()
            }
            if (line.isEmpty()) return null
            // Support both plain domain lines and "0.0.0.0 domain" / "127.0.0.1 domain" hosts entries
            val parts = line.split(Regex("\\s+"))
            var candidate = when {
                parts.size >= 2 && (parts[0] == "0.0.0.0" || parts[0] == "127.0.0.1" || parts[0] == "::" || parts[0] == "::1") ->
                    parts[1]
                parts.size == 1 -> parts[0]
                else -> return null
            }
            candidate = candidate.trim().lowercase(Locale.ROOT)
            if (candidate.startsWith("*.")) candidate = candidate.substring(2)
            while (candidate.endsWith('.')) candidate = candidate.dropLast(1)
            while (candidate.startsWith('.')) candidate = candidate.drop(1)
            if (candidate.length !in 4..253) return null
            if (!DOMAIN_LABEL_REGEX.matches(candidate)) return null
            if (PacketCodec.parseIpv4Bytes(candidate) != null) return null
            return candidate
        }

        internal fun isProtectedCoreDomain(domain: String): Boolean {
            val d = domain.lowercase(Locale.ROOT)
            for (core in CORE_ALLOWLIST_DOMAINS) {
                if (d == core || d.endsWith(".$core") || core.endsWith(".$d")) {
                    return true
                }
            }
            return false
        }
    }
}
