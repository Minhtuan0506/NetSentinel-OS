package com.lanwan.sentinel.engine.dpi

import android.content.Context
import com.lanwan.sentinel.model.FirewallRule
import com.lanwan.sentinel.model.ShieldPackId
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.InputStream
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import java.util.zip.GZIPInputStream

/**
 * Loads offline gzipped Shield Pack domain lists and maintains an atomic
 * [CompiledFirewallIndex] snapshot for lock-free packet evaluation.
 */
class ShieldPackManager(
    private val openAssetStream: (String) -> InputStream?
) {

    private data class PendingRebuild(
        val seq: Long,
        val rules: List<FirewallRule>,
        val activePacks: Set<ShieldPackId>,
        val nowMs: Long,
        val onRebuilt: (CompiledFirewallIndex) -> Unit
    )

    private val packCache = ConcurrentHashMap<ShieldPackId, Set<String>>()
    private val indexRef = AtomicReference(CompiledFirewallIndex.EMPTY)
    private val latestAppliedSeq = AtomicLong(0L)
    private val nextBuildSeq = AtomicLong(0L)
    private val pendingAsyncRebuild = AtomicReference<PendingRebuild?>(null)
    private val rebuildWorkerActive = AtomicBoolean(false)
    private val rebuildExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "NetSentinel-ShieldIdx").apply { isDaemon = true }
    }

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
        val seq = nextBuildSeq.incrementAndGet()
        val compiled = compileIndexInternal(rules, activePacks, nowMs)
        publishIfLatest(seq, compiled)
        return compiled
    }

    suspend fun rebuildIndexAsync(
        rules: List<FirewallRule>,
        activePacks: Set<ShieldPackId>,
        nowMs: Long = System.currentTimeMillis()
    ): CompiledFirewallIndex = withContext(Dispatchers.Default) {
        rebuildIndex(rules, activePacks, nowMs)
    }

    /**
     * Coalescing off-thread async index rebuild for non-blocking callers such as the VPN NIO reactor.
     */
    fun rebuildIndexAsync(
        rules: List<FirewallRule>,
        activePacks: Set<ShieldPackId>,
        nowMs: Long = System.currentTimeMillis(),
        onRebuilt: (CompiledFirewallIndex) -> Unit
    ) {
        val seq = nextBuildSeq.incrementAndGet()
        pendingAsyncRebuild.set(
            PendingRebuild(
                seq = seq,
                rules = rules.toList(),
                activePacks = activePacks.toSet(),
                nowMs = nowMs,
                onRebuilt = onRebuilt
            )
        )
        if (rebuildWorkerActive.compareAndSet(false, true)) {
            runCatching {
                rebuildExecutor.execute { drainPendingRebuilds() }
            }.onFailure {
                rebuildWorkerActive.set(false)
            }
        }
    }

    private fun drainPendingRebuilds() {
        try {
            while (true) {
                val req = pendingAsyncRebuild.getAndSet(null)
                if (req == null) {
                    rebuildWorkerActive.set(false)
                    if (pendingAsyncRebuild.get() != null && rebuildWorkerActive.compareAndSet(false, true)) {
                        continue
                    }
                    break
                }
                val compiled = compileIndexInternal(req.rules, req.activePacks, req.nowMs)
                publishIfLatest(req.seq, compiled)
                runCatching { req.onRebuilt(compiled) }
            }
        } catch (t: Throwable) {
            rebuildWorkerActive.set(false)
            throw t
        }
    }

    private fun compileIndexInternal(
        rules: List<FirewallRule>,
        activePacks: Set<ShieldPackId>,
        nowMs: Long
    ): CompiledFirewallIndex {
        val packMap = HashMap<ShieldPackId, Set<String>>(activePacks.size)
        for (packId in activePacks) {
            val domains = loadPackDomains(packId)
            if (domains.isNotEmpty()) {
                packMap[packId] = domains
            }
        }
        return CompiledFirewallIndex.compile(rules, packMap, nowMs)
    }

    private fun publishIfLatest(seq: Long, compiled: CompiledFirewallIndex) {
        while (true) {
            val currentSeq = latestAppliedSeq.get()
            if (seq < currentSeq) return
            if (latestAppliedSeq.compareAndSet(currentSeq, seq)) {
                indexRef.set(compiled)
                return
            }
        }
    }

    fun currentIndex(): CompiledFirewallIndex = indexRef.get()

    companion object {
        private val WHITESPACE_REGEX = Regex("\\s+")

        private val CORE_ALLOWLIST_SUBTREE_DOMAINS = setOf(
            "soc.tuannguyenminh.com",
            "tuannguyenminh.com",
            "9r.nobihome.vn",
            "nobihome.vn",
            "github.com",
            "githubusercontent.com"
        )

        // Exact functional hostnames protected without wildcarding vendor tracker/ads subdomains
        // (so e.g. adservice.google.com, analytics.google.com, telemetry.microsoft.com remain blockable).
        private val CORE_ALLOWLIST_EXACT_DOMAINS = setOf(
            "google.com",
            "www.google.com",
            "accounts.google.com",
            "mail.google.com",
            "drive.google.com",
            "play.google.com",
            "googleapis.com",
            "www.googleapis.com",
            "gstatic.com",
            "www.gstatic.com",
            "connectivitycheck.gstatic.com",
            "apple.com",
            "www.apple.com",
            "idmsa.apple.com",
            "captive.apple.com",
            "icloud.com",
            "www.icloud.com",
            "android.com",
            "www.android.com",
            "cloudflare.com",
            "www.cloudflare.com",
            "one.one.one.one",
            "microsoft.com",
            "www.microsoft.com",
            "login.microsoftonline.com",
            "live.com",
            "www.live.com",
            "login.live.com",
            "windowsupdate.com",
            "www.windowsupdate.com",
            "update.microsoft.com"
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
            val parts = line.split(WHITESPACE_REGEX)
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
            val d = domain.lowercase(Locale.ROOT).trim().trimEnd('.')
            if (d.isEmpty()) return false
            if (d in CORE_ALLOWLIST_EXACT_DOMAINS) return true
            for (core in CORE_ALLOWLIST_SUBTREE_DOMAINS) {
                if (d == core || d.endsWith(".$core")) {
                    return true
                }
            }
            return false
        }
    }
}
