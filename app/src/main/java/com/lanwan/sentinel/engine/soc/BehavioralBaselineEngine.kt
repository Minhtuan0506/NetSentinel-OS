package com.lanwan.sentinel.engine.soc

import com.lanwan.sentinel.model.AlertSeverity
import com.lanwan.sentinel.model.DeviceBehaviorRecord
import com.lanwan.sentinel.model.HourlyTrendBucket
import com.lanwan.sentinel.model.NetworkDevice
import com.lanwan.sentinel.model.PlaybookTriggerType
import com.lanwan.sentinel.model.ProfileBaseline
import com.lanwan.sentinel.model.RiskLevel
import com.lanwan.sentinel.model.RunningStat
import java.time.Instant
import java.time.ZoneId
import java.util.Locale
import kotlin.math.abs
import kotlin.math.roundToInt
import kotlin.math.sqrt

/**
 * Per-profile behavioral & network latency baseline engine (v3.0.0).
 *
 * Uses O(1) Welford mean/variance + EWMA tracking, enforces a 10-sample warmup window,
 * requires 3 consecutive anomalous ticks (`> mean + 2.5 * stddev`) to eliminate transient spikes,
 * maintains 24h/7d [DeviceBehaviorRecord] presence bitmasks & a 48h [HourlyTrendBucket] ring,
 * and flags unexpected untrusted new arrivals during local off-hours (`00:00..05:30`).
 */
object BehavioralBaselineEngine {

    const val WARMUP_SAMPLES: Long = 10L
    const val REQUIRED_CONSECUTIVE_TICKS: Int = 3
    const val SIGMA_THRESHOLD: Double = 2.5
    private const val OFF_HOURS_BITMASK: Int = 0x3F // local hours 00..05
    private const val MAX_DEVICE_BEHAVIORS: Int = 256
    private const val MAX_TREND_BUCKETS: Int = 48

    data class BaselineAnomaly(
        val metricKey: String,
        val severity: AlertSeverity,
        val title: String,
        val detail: String,
        val triggerType: PlaybookTriggerType?
    )

    data class BaselineUpdateResult(
        val updatedBaseline: ProfileBaseline,
        val anomalies: List<BaselineAnomaly>
    )

    fun updateRunningStat(stat: RunningStat, value: Double, alpha: Double = 0.15): RunningStat {
        if (!value.isFinite()) return stat
        val safeAlpha = alpha.coerceIn(0.01, 1.0)
        val nextCount = stat.count + 1L
        val delta = value - stat.mean
        val nextMean = stat.mean + delta / nextCount.toDouble()
        val delta2 = value - nextMean
        val nextM2 = (stat.m2 + delta * delta2).coerceAtLeast(0.0)
        val nextEwma = if (stat.count == 0L) value else safeAlpha * value + (1.0 - safeAlpha) * stat.ewma
        return RunningStat(
            count = nextCount,
            mean = nextMean,
            m2 = nextM2,
            ewma = nextEwma
        )
    }

    fun stddev(stat: RunningStat): Double {
        if (stat.count < 2L || stat.m2 <= 0.0) return 0.0
        return sqrt((stat.m2 / (stat.count - 1L).toDouble()).coerceAtLeast(0.0))
    }

    internal fun isLocallyAdministeredUnicastMac(rawMac: String): Boolean {
        val norm = rawMac.trim().uppercase(Locale.ROOT).replace('-', ':')
        val firstOctet = norm.substringBefore(':').takeIf { it.length == 2 }?.toIntOrNull(16) ?: return false
        return (firstOctet and 0x01) == 0 && (firstOctet and 0x02) != 0
    }

    private fun isRecognizableHostname(rawHostname: String, deviceIp: String): Boolean {
        val h = rawHostname.trim()
        if (h.isBlank()) return false
        val low = h.lowercase(Locale.ROOT)
        if (low == deviceIp.trim().lowercase(Locale.ROOT)) return false
        if (low == "unknown" || low.startsWith("unknown")) return false
        return true
    }

    fun recordSample(
        baseline: ProfileBaseline?,
        profileId: String,
        wanGatewayRttMs: Double,
        internetRttMs: Double,
        lossPct: Double,
        onlineCount: Int,
        wifiUtilPct: Double,
        devices: List<NetworkDevice>,
        healthScore: Int,
        blockedDelta: Long,
        nowMs: Long = System.currentTimeMillis()
    ): BaselineUpdateResult {
        val current = baseline?.takeIf { it.profileId.isBlank() || it.profileId == profileId }
            ?: ProfileBaseline(profileId = profileId)

        val anomalies = mutableListOf<BaselineAnomaly>()
        val nextStreaks = LinkedHashMap(current.consecutiveAnomalyTicks)

        val zdt = Instant.ofEpochMilli(nowMs).atZone(ZoneId.systemDefault())
        val hour = zdt.hour
        val minute = zdt.minute
        val dowBit = 1 shl (zdt.dayOfWeek.value - 1).coerceIn(0, 6)
        val hourBit = 1 shl hour.coerceIn(0, 23)
        val isOffHoursWindow = (hour in 0..4) || (hour == 5 && minute <= 30)

        fun evaluateNumericMetric(
            key: String,
            stat: RunningStat,
            sample: Double,
            minAllowed: Double,
            minStdFloor: Double,
            triggerType: PlaybookTriggerType?,
            severityOverride: AlertSeverity? = null,
            titleBuilder: (Double, Double) -> String,
            detailBuilder: (Double, Double, Double) -> String
        ): RunningStat {
            if (!sample.isFinite() || sample < minAllowed) return stat
            if (stat.count < WARMUP_SAMPLES) {
                nextStreaks[key] = 0
                val clampedSample = if (stat.count >= 2L) {
                    val baseCenter = maxOf(stat.mean, stat.ewma)
                    val baseStd = maxOf(stddev(stat), minStdFloor)
                    minOf(sample, baseCenter + 4.0 * baseStd).coerceAtLeast(minAllowed)
                } else {
                    sample
                }
                return updateRunningStat(stat, clampedSample)
            }
            val welfordStd = stddev(stat)
            val ewmaDiff = abs(stat.ewma - stat.mean)
            val blendedVar = 0.5 * (welfordStd * welfordStd) + 0.5 * (ewmaDiff * ewmaDiff)
            val effectiveStd = maxOf(welfordStd, sqrt(blendedVar), minStdFloor)
            val center = 0.65 * stat.ewma + 0.35 * stat.mean
            val threshold = center + SIGMA_THRESHOLD * effectiveStd
            return if (sample > threshold) {
                val streak = (nextStreaks[key] ?: 0) + 1
                nextStreaks[key] = streak
                if (streak >= REQUIRED_CONSECUTIVE_TICKS) {
                    val computedSeverity = severityOverride ?: if (sample > center + 4.0 * effectiveStd) {
                        AlertSeverity.CRITICAL
                    } else {
                        AlertSeverity.HIGH
                    }
                    anomalies += BaselineAnomaly(
                        metricKey = key,
                        severity = computedSeverity,
                        title = titleBuilder(sample, center),
                        detail = detailBuilder(sample, center, threshold),
                        triggerType = triggerType
                    )
                }
                // Hold baseline stats steady during active anomaly streak so spikes cannot mask themselves
                stat
            } else {
                nextStreaks[key] = 0
                updateRunningStat(stat, sample)
            }
        }

        val nextGwRtt = evaluateNumericMetric(
            key = "wanGatewayRtt",
            stat = current.wanGatewayRtt,
            sample = wanGatewayRttMs,
            minAllowed = 0.0,
            minStdFloor = maxOf(5.0, current.wanGatewayRtt.mean * 0.15),
            triggerType = PlaybookTriggerType.WAN_LATENCY_DRIFT,
            titleBuilder = { v, m -> "Độ trễ Gateway LAN tăng bất thường (${v.roundToInt()}ms vs nền ${m.roundToInt()}ms)" },
            detailBuilder = { v, m, thr ->
                String.format(Locale.US, "Gateway RTT=%.1fms vượt ngưỡng 2.5σ (%.1fms, trung bình nền %.1fms) trong 3 chu kỳ liên tiếp.", v, thr, m)
            }
        )

        val nextInternetRtt = evaluateNumericMetric(
            key = "internetRtt",
            stat = current.internetRtt,
            sample = internetRttMs,
            minAllowed = 0.0,
            minStdFloor = maxOf(10.0, current.internetRtt.mean * 0.15),
            triggerType = PlaybookTriggerType.WAN_LATENCY_DRIFT,
            titleBuilder = { v, m -> "Suy hao độ trễ WAN kéo dài (${v.roundToInt()}ms vs nền ${m.roundToInt()}ms)" },
            detailBuilder = { v, m, thr ->
                String.format(Locale.US, "Internet RTT=%.1fms vượt ngưỡng 2.5σ (%.1fms, trung bình nền %.1fms) trong 3 chu kỳ liên tiếp.", v, thr, m)
            }
        )

        val nextLoss = evaluateNumericMetric(
            key = "packetLossPct",
            stat = current.packetLossPct,
            sample = lossPct.coerceIn(0.0, 100.0),
            minAllowed = 0.0,
            minStdFloor = 2.0,
            triggerType = PlaybookTriggerType.WAN_LATENCY_DRIFT,
            titleBuilder = { v, m -> "Tỷ lệ mất gói WAN tăng cao (${String.format(Locale.US, "%.1f", v)}% vs ${String.format(Locale.US, "%.1f", m)}%)" },
            detailBuilder = { v, m, thr ->
                String.format(Locale.US, "Mất gói WAN=%.1f%% vượt ngưỡng %.1f%% (nền %.1f%%) trong 3 chu kỳ liên tiếp.", v, thr, m)
            }
        )

        val nextOnline = evaluateNumericMetric(
            key = "onlineDeviceCount",
            stat = current.onlineDeviceCount,
            sample = onlineCount.toDouble(),
            minAllowed = 0.0,
            minStdFloor = 1.5,
            triggerType = if (isOffHoursWindow) PlaybookTriggerType.ROGUE_DEVICE_OFF_HOURS else null,
            severityOverride = if (isOffHoursWindow) null else AlertSeverity.WARNING,
            titleBuilder = { v, m -> "Số lượng thiết bị online tăng đột biến (${v.roundToInt()} vs nền ${m.roundToInt()})" },
            detailBuilder = { v, m, thr ->
                String.format(Locale.US, "Đang có %.0f thiết bị online, vượt ngưỡng %.1f (nền %.1f) trong 3 chu kỳ liên tiếp.", v, thr, m)
            }
        )

        val nextWifiUtil = evaluateNumericMetric(
            key = "wifiUtilPct",
            stat = current.wifiUtilPct,
            sample = wifiUtilPct,
            minAllowed = 0.0,
            minStdFloor = 5.0,
            triggerType = PlaybookTriggerType.WAN_LATENCY_DRIFT,
            titleBuilder = { v, m -> "Nhiễu / tải kênh Wi-Fi tăng bất thường (${v.roundToInt()}% vs nền ${m.roundToInt()}%)" },
            detailBuilder = { v, m, thr ->
                String.format(Locale.US, "QBSS airtime=%.1f%% vượt ngưỡng %.1f%% (nền %.1f%%) trong 3 chu kỳ liên tiếp.", v, thr, m)
            }
        )

        val nextBehaviors = LinkedHashMap(current.deviceBehaviors)
        for (dev in devices) {
            if (!dev.isOnline) continue
            val key = dev.uniqueKey
            val prevRec = nextBehaviors[key]
            val cleanHost = dev.hostname.trim()
            val recognizableHost = isRecognizableHostname(cleanHost, dev.ip)
            val hostLeaseKey = if (recognizableHost) "host:${cleanHost.lowercase(Locale.ROOT)}" else ""
            val ipLeaseKey = dev.ip.trim().takeIf { it.isNotBlank() }?.let { "ip:$it" }.orEmpty()
            val hasPriorHostOrIpHistory = (hostLeaseKey.isNotEmpty() && (current.deviceBehaviors[hostLeaseKey]?.seenCount ?: 0L) > 0L) ||
                (recognizableHost && ipLeaseKey.isNotEmpty() && (current.deviceBehaviors[ipLeaseKey]?.seenCount ?: 0L) > 0L) ||
                (dev.stableFingerprintKey.isNotBlank() && (current.deviceBehaviors["fp:${dev.stableFingerprintKey.trim().lowercase(Locale.ROOT)}"]?.seenCount ?: 0L) > 0L)
            val hasDhcpLeaseHistory = recognizableHost && (
                dev.discoveredServices.any { it.contains("dhcp", true) || it.contains("lease", true) } ||
                    dev.identityEvidence.any { it.contains("dhcp", true) || it.contains("lease", true) }
                )
            val hasSuspiciousPortsOrTraffic = dev.riskLevel.weight >= RiskLevel.HIGH.weight ||
                dev.openPorts.any { it.risk.weight >= RiskLevel.HIGH.weight } ||
                dev.detectedFaults.isNotEmpty() ||
                dev.riskReasons.isNotEmpty()
            val randomizedMacWithHistory = isLocallyAdministeredUnicastMac(dev.mac) &&
                (hasPriorHostOrIpHistory || hasDhcpLeaseHistory || (prevRec != null && prevRec.seenCount > 0L)) &&
                !hasSuspiciousPortsOrTraffic

            if (isOffHoursWindow && !dev.isTrusted && !dev.isGateway && !dev.isLocalDevice && !randomizedMacWithHistory) {
                val neverSeenOffHours = prevRec == null || (prevRec.hourlyPresenceBitmask and OFF_HOURS_BITMASK) == 0
                if (neverSeenOffHours) {
                    anomalies += BaselineAnomaly(
                        metricKey = "rogue_off_hours_$key",
                        severity = AlertSeverity.HIGH,
                        title = "Thiết bị lạ '${dev.displayName}' kết nối vào giờ khuya (${String.format(Locale.US, "%02d:%02d", hour, minute)})",
                        detail = "IP ${dev.ip} • MAC ${dev.mac.ifBlank { "ẩn" }} (${dev.vendor}) chưa từng xuất hiện trong khung 00:00–05:30.",
                        triggerType = PlaybookTriggerType.ROGUE_DEVICE_OFF_HOURS
                    )
                }
            }

            val mergedPorts = ((prevRec?.typicalPorts ?: emptyList()) + dev.openPorts.map { it.port })
                .distinct()
                .sorted()
                .take(32)
            val updatedRec = DeviceBehaviorRecord(
                mac = dev.mac.ifBlank { key },
                hourlyPresenceBitmask = (prevRec?.hourlyPresenceBitmask ?: 0) or hourBit,
                dayOfWeekBitmask = (prevRec?.dayOfWeekBitmask ?: 0) or dowBit,
                seenCount = (prevRec?.seenCount ?: 0L) + 1L,
                typicalPorts = mergedPorts,
                lastSeenMs = nowMs
            )
            nextBehaviors[key] = updatedRec
            if (hostLeaseKey.isNotEmpty()) {
                val prevHost = nextBehaviors[hostLeaseKey]
                nextBehaviors[hostLeaseKey] = updatedRec.copy(
                    hourlyPresenceBitmask = (prevHost?.hourlyPresenceBitmask ?: 0) or hourBit,
                    dayOfWeekBitmask = (prevHost?.dayOfWeekBitmask ?: 0) or dowBit,
                    seenCount = (prevHost?.seenCount ?: 0L) + 1L
                )
            }
            if (ipLeaseKey.isNotEmpty() && recognizableHost) {
                val prevIp = nextBehaviors[ipLeaseKey]
                nextBehaviors[ipLeaseKey] = updatedRec.copy(
                    hourlyPresenceBitmask = (prevIp?.hourlyPresenceBitmask ?: 0) or hourBit,
                    dayOfWeekBitmask = (prevIp?.dayOfWeekBitmask ?: 0) or dowBit,
                    seenCount = (prevIp?.seenCount ?: 0L) + 1L
                )
            }
            if (dev.stableFingerprintKey.isNotBlank()) {
                val fpKey = "fp:${dev.stableFingerprintKey.trim().lowercase(Locale.ROOT)}"
                val prevFp = nextBehaviors[fpKey]
                nextBehaviors[fpKey] = updatedRec.copy(
                    hourlyPresenceBitmask = (prevFp?.hourlyPresenceBitmask ?: 0) or hourBit,
                    dayOfWeekBitmask = (prevFp?.dayOfWeekBitmask ?: 0) or dowBit,
                    seenCount = (prevFp?.seenCount ?: 0L) + 1L
                )
            }
        }
        val boundedBehaviors = if (nextBehaviors.size > MAX_DEVICE_BEHAVIORS) {
            nextBehaviors.entries
                .sortedWith(
                    compareBy<Map.Entry<String, DeviceBehaviorRecord>> {
                        it.key.startsWith("host:") || it.key.startsWith("ip:") || it.key.startsWith("fp:")
                    }.thenByDescending { it.value.lastSeenMs }
                )
                .take(MAX_DEVICE_BEHAVIORS)
                .associate { it.key to it.value }
        } else {
            nextBehaviors
        }

        val hourEpoch = nowMs / 3_600_000L
        val rttForBucket = when {
            internetRttMs.isFinite() && internetRttMs >= 0.0 -> internetRttMs
            wanGatewayRttMs.isFinite() && wanGatewayRttMs >= 0.0 -> wanGatewayRttMs
            else -> 0.0
        }
        val safeHealth = healthScore.coerceIn(0, 100)
        val safeBlockedDelta = blockedDelta.coerceAtLeast(0L)
        val bucketMap = LinkedHashMap<Long, HourlyTrendBucket>()
        current.trendBuckets.forEach { bucketMap[it.hourEpoch] = it }
        val prevBucket = bucketMap[hourEpoch]
        bucketMap[hourEpoch] = if (prevBucket == null) {
            HourlyTrendBucket(
                hourEpoch = hourEpoch,
                avgHealthScore = safeHealth,
                avgWanRttMs = rttForBucket,
                blockedCount = safeBlockedDelta
            )
        } else {
            HourlyTrendBucket(
                hourEpoch = hourEpoch,
                avgHealthScore = (prevBucket.avgHealthScore * 0.7 + safeHealth * 0.3).roundToInt().coerceIn(0, 100),
                avgWanRttMs = when {
                    rttForBucket <= 0.0 -> prevBucket.avgWanRttMs
                    prevBucket.avgWanRttMs <= 0.0 -> rttForBucket
                    else -> prevBucket.avgWanRttMs * 0.7 + rttForBucket * 0.3
                },
                blockedCount = prevBucket.blockedCount + safeBlockedDelta
            )
        }
        val nextBuckets = bucketMap.values
            .sortedBy { it.hourEpoch }
            .takeLast(MAX_TREND_BUCKETS)

        val updated = current.copy(
            profileId = profileId,
            wanGatewayRtt = nextGwRtt,
            internetRtt = nextInternetRtt,
            packetLossPct = nextLoss,
            onlineDeviceCount = nextOnline,
            wifiUtilPct = nextWifiUtil,
            consecutiveAnomalyTicks = nextStreaks,
            deviceBehaviors = boundedBehaviors,
            trendBuckets = nextBuckets,
            updatedAtMs = nowMs
        )
        return BaselineUpdateResult(updatedBaseline = updated, anomalies = anomalies)
    }
}
