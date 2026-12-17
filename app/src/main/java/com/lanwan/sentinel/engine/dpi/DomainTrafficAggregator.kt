package com.lanwan.sentinel.engine.dpi

import com.lanwan.sentinel.model.DomainTrafficStat
import com.lanwan.sentinel.model.ShieldPackId
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/**
 * Lock-free per-profile domain telemetry aggregator tracking DNS queries, SNI/HTTP traffic bytes,
 * blocked counts, and Shield Pack attribution with strict profile isolation.
 */
class DomainTrafficAggregator {

    private class MutableDomainCounter(val domain: String) {
        val queryCount = AtomicLong(0L)
        val bytesOut = AtomicLong(0L)
        val bytesIn = AtomicLong(0L)
        val blockedCount = AtomicLong(0L)
        val lastSeenMs = AtomicLong(0L)

        @Volatile
        var categoryPackId: String = ""

        fun toStat(): DomainTrafficStat = DomainTrafficStat(
            domain = domain,
            queryCount = queryCount.get(),
            bytesOut = bytesOut.get(),
            bytesIn = bytesIn.get(),
            blockedCount = blockedCount.get(),
            categoryPackId = categoryPackId,
            lastSeenMs = lastSeenMs.get()
        )
    }

    private val perProfile = ConcurrentHashMap<String, ConcurrentHashMap<String, MutableDomainCounter>>()

    @JvmOverloads
    fun record(
        profileId: String,
        domain: String,
        bytesOut: Long = 0L,
        bytesIn: Long = 0L,
        blocked: Boolean = false,
        packId: ShieldPackId? = null,
        nowMs: Long = System.currentTimeMillis(),
        countQuery: Boolean = true
    ) {
        if (profileId.isBlank() || domain.isBlank()) return
        val normalized = CompiledFirewallIndex.normalizeDomain(domain)
        if (normalized.isEmpty()) return

        val profileMap = perProfile.computeIfAbsent(profileId) { ConcurrentHashMap() }
        if (profileMap.size >= MAX_TRACKED_DOMAINS_PER_PROFILE && !profileMap.containsKey(normalized)) {
            trimOldestEntries(profileMap)
        }

        val counter = profileMap.computeIfAbsent(normalized) { MutableDomainCounter(normalized) }
        if (countQuery) counter.queryCount.incrementAndGet()
        if (bytesOut > 0L) counter.bytesOut.addAndGet(bytesOut)
        if (bytesIn > 0L) counter.bytesIn.addAndGet(bytesIn)
        if (blocked) counter.blockedCount.incrementAndGet()
        if (packId != null) {
            counter.categoryPackId = packId.name
        }
        counter.lastSeenMs.accumulateAndGet(nowMs, Math::max)
    }

    fun snapshot(profileId: String, limit: Int = DEFAULT_SNAPSHOT_LIMIT): List<DomainTrafficStat> {
        if (profileId.isBlank() || limit <= 0) return emptyList()
        val profileMap = perProfile[profileId] ?: return emptyList()
        return profileMap.values
            .map { it.toStat() }
            .sortedWith(
                compareByDescending<DomainTrafficStat> { it.bytesOut + it.bytesIn }
                    .thenByDescending { it.queryCount }
                    .thenByDescending { it.blockedCount }
                    .thenByDescending { it.lastSeenMs }
            )
            .take(limit)
    }

    fun seedProfile(profileId: String, stats: List<DomainTrafficStat>) {
        if (profileId.isBlank() || stats.isEmpty()) return
        val profileMap = perProfile.computeIfAbsent(profileId) { ConcurrentHashMap() }
        for (st in stats) {
            if (profileMap.size >= MAX_TRACKED_DOMAINS_PER_PROFILE) break
            val normalized = CompiledFirewallIndex.normalizeDomain(st.domain)
            if (normalized.isEmpty()) continue
            profileMap.computeIfAbsent(normalized) {
                MutableDomainCounter(normalized).apply {
                    queryCount.set(st.queryCount.coerceAtLeast(0L))
                    bytesOut.set(st.bytesOut.coerceAtLeast(0L))
                    bytesIn.set(st.bytesIn.coerceAtLeast(0L))
                    blockedCount.set(st.blockedCount.coerceAtLeast(0L))
                    categoryPackId = st.categoryPackId
                    lastSeenMs.set(st.lastSeenMs.coerceAtLeast(0L))
                }
            }
        }
    }

    fun clearProfile(profileId: String) {
        if (profileId.isBlank()) return
        perProfile.remove(profileId)
    }

    private fun trimOldestEntries(profileMap: ConcurrentHashMap<String, MutableDomainCounter>) {
        val victims = profileMap.entries
            .map { it.key to it.value.lastSeenMs.get() }
            .sortedBy { it.second }
            .take(EVICT_BATCH_SIZE)
        for ((key, _) in victims) {
            profileMap.remove(key)
        }
    }

    companion object {
        const val DEFAULT_SNAPSHOT_LIMIT = 500
        private const val MAX_TRACKED_DOMAINS_PER_PROFILE = 2000
        private const val EVICT_BATCH_SIZE = 400
    }
}
