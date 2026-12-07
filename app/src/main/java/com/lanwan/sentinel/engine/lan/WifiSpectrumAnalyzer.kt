package com.lanwan.sentinel.engine.lan

import android.Manifest
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.location.LocationManager
import android.net.wifi.ScanResult
import android.net.wifi.WifiManager
import android.os.Build
import android.os.SystemClock
import androidx.core.content.ContextCompat
import com.lanwan.sentinel.data.OuiDatabase
import com.lanwan.sentinel.model.ChannelCongestionInfo
import com.lanwan.sentinel.model.WifiApRecord
import com.lanwan.sentinel.model.WifiScanSnapshot
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Wi-Fi RF Spectrum, Access Point Security & Channel Overlap Analyzer.
 * Handles Android Wi-Fi scan throttling, awaits SCAN_RESULTS_AVAILABLE_ACTION, checks real beacon age,
 * computes true IEEE 802.11 2.4/5/6 GHz spectrum intervals (centerFreq0/1 & bonded blocks),
 * and never crashes when permissions or Location are disabled.
 */
object WifiSpectrumAnalyzer {

    private const val CHANNEL_WIDTH_320MHZ_COMPAT = 5

    @Suppress("DEPRECATION")
    suspend fun scanWifiEnvironment(context: Context, currentBssid: String = ""): WifiScanSnapshot =
        withContext(Dispatchers.IO) {
            val hasFine = ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.ACCESS_FINE_LOCATION
            ) == PackageManager.PERMISSION_GRANTED

            if (!hasFine) {
                return@withContext WifiScanSnapshot(
                    scannedAtMs = System.currentTimeMillis(),
                    isStaleWarning = true,
                    permissionGranted = false,
                    statusNote = "Chưa cấp quyền Vị trí chính xác (ACCESS_FINE_LOCATION) — Android yêu cầu quyền này để đọc danh sách AP Wi-Fi/Mesh."
                )
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val lm = context.applicationContext.getSystemService(Context.LOCATION_SERVICE) as? LocationManager
                val locEnabled = runCatching { lm?.isLocationEnabled ?: true }.getOrDefault(true)
                if (!locEnabled) {
                    return@withContext WifiScanSnapshot(
                        scannedAtMs = System.currentTimeMillis(),
                        isStaleWarning = true,
                        permissionGranted = false,
                        statusNote = "Dịch vụ Vị trí (Location/GPS) trên Android đang TẮT — hãy bật Vị trí để quét sóng Wi-Fi và cụm Mesh."
                    )
                }
            }

            val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
                ?: return@withContext WifiScanSnapshot(statusNote = "Thiết bị không có WifiManager")

            val appCtx = context.applicationContext
            val scanDone = CompletableDeferred<Boolean>()
            val receiver = object : BroadcastReceiver() {
                override fun onReceive(ctx: Context?, intent: Intent?) {
                    val updated = intent?.getBooleanExtra(WifiManager.EXTRA_RESULTS_UPDATED, false) ?: false
                    scanDone.complete(updated)
                }
            }

            var receiverRegistered = false
            var triggerAccepted = false
            var scanCallbackUpdated = false
            try {
                runCatching {
                    val filter = IntentFilter(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION)
                    ContextCompat.registerReceiver(appCtx, receiver, filter, ContextCompat.RECEIVER_EXPORTED)
                    receiverRegistered = true
                }
                triggerAccepted = runCatching { wm.startScan() }.getOrDefault(false)
                if (triggerAccepted && receiverRegistered) {
                    scanCallbackUpdated = withTimeoutOrNull(2500L) { scanDone.await() } ?: false
                }
            } catch (e: CancellationException) {
                throw e
            } finally {
                if (receiverRegistered) {
                    runCatching { appCtx.unregisterReceiver(receiver) }
                }
            }

            val rawResults: List<ScanResult> = try {
                wm.scanResults.orEmpty()
            } catch (_: SecurityException) {
                return@withContext WifiScanSnapshot(
                    scannedAtMs = System.currentTimeMillis(),
                    isStaleWarning = true,
                    permissionGranted = false,
                    statusNote = "Hệ thống từ chối truy cập Wi-Fi ScanResults — hãy cấp quyền Vị trí chính xác + bật GPS/Location trên Android."
                )
            }

            val now = System.currentTimeMillis()
            val nowBootUs = runCatching { SystemClock.elapsedRealtimeNanos() / 1000L }.getOrDefault(0L)
            val newestBeaconAgeMs = computeNewestBeaconAgeMs(rawResults.map { it.timestamp }, nowBootUs)

            val aps = rawResults.map { sr ->
                val ssid = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    sr.wifiSsid?.toString()?.trim('"').orEmpty()
                } else {
                    sr.SSID.orEmpty()
                }
                val bssid = sr.BSSID.orEmpty().uppercase()
                val (vendor, _) = OuiDatabase.lookup(bssid)
                val (band, ch) = frequencyToBandAndChannel(sr.frequency)
                val widthMhz = when (sr.channelWidth) {
                    ScanResult.CHANNEL_WIDTH_20MHZ -> 20
                    ScanResult.CHANNEL_WIDTH_40MHZ -> 40
                    ScanResult.CHANNEL_WIDTH_80MHZ -> 80
                    ScanResult.CHANNEL_WIDTH_160MHZ, ScanResult.CHANNEL_WIDTH_80MHZ_PLUS_MHZ -> 160
                    CHANNEL_WIDTH_320MHZ_COMPAT -> 320
                    else -> 20
                }
                val rawCaps = sr.capabilities.orEmpty()
                val stdTag = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    when (sr.wifiStandard) {
                        ScanResult.WIFI_STANDARD_11BE -> "[WI-FI 7/11BE]"
                        ScanResult.WIFI_STANDARD_11AX -> if (band == "6 GHz") "[WI-FI 6E/11AX]" else "[WI-FI 6/11AX]"
                        ScanResult.WIFI_STANDARD_11AC -> "[WI-FI 5/11AC]"
                        ScanResult.WIFI_STANDARD_11N -> "[WI-FI 4/11N]"
                        else -> ""
                    }
                } else ""
                val ieTags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    runCatching {
                        val ies = sr.informationElements.orEmpty()
                        val ids = ies.map { it.id }.toSet()
                        val ie127 = ies.firstOrNull { it.id == 127 }?.bytes
                        // IEEE 802.11-2020 §9.4.2.26: 802.11v BSS Transition is Bit 19 (octet 2, mask 0x08) of Extended Capabilities IE 127
                        val supports11v = ie127 != null && ie127.remaining() >= 3 &&
                            ((ie127.get(ie127.position() + 2).toInt() and 0x08) != 0)
                        buildString {
                            if (54 in ids) append("[802.11R]") // Mobility Domain IE
                            if (70 in ids) append("[802.11K]") // RM Enabled Capabilities IE
                            if (supports11v) append("[802.11V]") // Real 802.11v BSS Transition bit
                        }
                    }.getOrDefault("")
                } else ""
                val caps = "$rawCaps$stdTag$ieTags"
                val (secSummary, insecure) = classifyWifiSecurity(rawCaps)
                WifiApRecord(
                    ssid = ssid,
                    bssid = bssid,
                    vendor = vendor,
                    rssiDbm = sr.level,
                    frequencyMhz = sr.frequency,
                    channel = ch,
                    band = band,
                    channelWidthMhz = widthMhz,
                    capabilities = caps,
                    securitySummary = secSummary,
                    isInsecure = insecure,
                    isCurrentAp = currentBssid.isNotBlank() && bssid.equals(currentBssid, ignoreCase = true),
                    centerFreq0Mhz = sr.centerFreq0,
                    centerFreq1Mhz = sr.centerFreq1
                )
            }
            val dedupedAps = deduplicateAccessPoints(aps)

            val analysis = analyzeChannelOverlap(dedupedAps)
            val (isStale, note) = evaluateScanStaleness(
                triggerAccepted = triggerAccepted,
                receiverRegistered = receiverRegistered,
                scanCallbackUpdated = scanCallbackUpdated,
                newestBeaconAgeMs = newestBeaconAgeMs,
                apCount = dedupedAps.size,
                insecureCount = dedupedAps.count { it.isInsecure }
            )

            WifiScanSnapshot(
                scannedAtMs = now,
                isStaleWarning = isStale,
                permissionGranted = true,
                statusNote = note,
                accessPoints = dedupedAps,
                congestion = analysis.first,
                recommended24Channel = analysis.second,
                recommended5Channel = analysis.third
            )
        }

    fun computeNewestBeaconAgeMs(timestampsUs: List<Long>, nowBootUs: Long): Long? {
        if (nowBootUs <= 0L || timestampsUs.isEmpty()) return null
        return timestampsUs
            .mapNotNull { ts -> if (ts > 0L) ((nowBootUs - ts) / 1000L).coerceAtLeast(0L) else null }
            .minOrNull()
    }

    fun evaluateScanStaleness(
        triggerAccepted: Boolean,
        receiverRegistered: Boolean,
        scanCallbackUpdated: Boolean,
        newestBeaconAgeMs: Long?,
        apCount: Int,
        insecureCount: Int
    ): Pair<Boolean, String> {
        val isStale = !triggerAccepted || (
            newestBeaconAgeMs != null && (
                (receiverRegistered && !scanCallbackUpdated && newestBeaconAgeMs > 15_000L) ||
                    newestBeaconAgeMs > 30_000L
                )
            )
        val agePart = newestBeaconAgeMs
            ?.let { (it / 1000L).coerceAtLeast(0L) }
            ?.takeIf { it > 0L }
            ?.let { "tuổi ${it}s, " }
            .orEmpty()
        val note = when {
            apCount == 0 -> "Android trả về 0 AP (kiểm tra đã bật Wi-Fi và Dịch vụ Vị trí/GPS trên máy chưa)."
            isStale -> "Đang hiển thị dữ liệu Wi-Fi cache từ Android (${agePart}giới hạn tần suất quét 4 lần/2 phút) — $apCount AP."
            else -> "Quét trực tiếp thành công: $apCount AP ($insecureCount AP bảo mật yếu/Mở)."
        }
        return isStale to note
    }

    /**
     * Deduplicates repeated BSSID beacons returned by Android WifiManager, keeping the strongest RSSI entry.
     * Prevents Compose LazyColumn duplicate-key crashes on mesh/multi-beacon environments.
     */
    fun deduplicateAccessPoints(raw: List<WifiApRecord>): List<WifiApRecord> {
        val byKey = LinkedHashMap<String, WifiApRecord>()
        for (ap in raw.sortedByDescending { it.rssiDbm }) {
            val k = ap.bssid.ifBlank { "${ap.ssid}_${ap.frequencyMhz}_${ap.channel}" }
            if (!byKey.containsKey(k)) {
                byKey[k] = ap
            }
        }
        return byKey.values.toList()
    }

    fun frequencyToBandAndChannel(freqMhz: Int): Pair<String, Int> = when {
        freqMhz == 2484 -> "2.4 GHz" to 14
        freqMhz in 2412..2472 -> "2.4 GHz" to ((freqMhz - 2407) / 5)
        freqMhz in 5160..5885 -> "5 GHz" to ((freqMhz - 5000) / 5)
        freqMhz == 5935 -> "6 GHz" to 2
        freqMhz in 5955..7115 -> "6 GHz" to ((freqMhz - 5950) / 5)
        else -> "Khác" to 0
    }

    fun classifyWifiSecurity(capabilities: String): Pair<String, Boolean> {
        val u = capabilities.uppercase()
        return when {
            u.contains("SAE") || u.contains("WPA3") -> "WPA3 (Mạnh)" to false
            u.contains("OWE") -> "OWE (Enhanced Open)" to false
            u.contains("WPA2") && u.contains("EAP") -> "WPA2-Enterprise" to false
            u.contains("WPA2") || u.contains("RSN") -> {
                if (u.contains("WPS")) "WPA2 + WPS (Nên tắt WPS)" to true
                else "WPA2-PSK" to false
            }
            u.contains("WPA") -> "WPA cũ (Yếu)" to true
            u.contains("WEP") -> "WEP (Rất yếu - Dễ phá)" to true
            else -> "OPEN (Không mã hóa!)" to true
        }
    }

    /**
     * Computes true IEEE 802.11 RF spectrum interval(s) `[lowMhz..highMhz]` for an AP.
     * Uses Android's `centerFreq0Mhz`/`centerFreq1Mhz` when available, otherwise derives standard
     * IEEE 802.11n/ac/ax/be bonded block centers from primary `frequencyMhz` + `channelWidthMhz`.
     */
    fun rfSpectrumIntervals(ap: WifiApRecord): List<IntRange> {
        val freq = ap.frequencyMhz
        if (freq <= 0) return emptyList()
        val width = ap.channelWidthMhz.coerceIn(20, 320)

        // Explicit 80+80 MHz non-contiguous segments
        if (ap.centerFreq0Mhz > 0 && ap.centerFreq1Mhz > 0) {
            return listOf(
                (ap.centerFreq0Mhz - 40)..(ap.centerFreq0Mhz + 40),
                (ap.centerFreq1Mhz - 40)..(ap.centerFreq1Mhz + 40)
            )
        }

        // Explicit centerFreq0Mhz within matching band
        val c0 = ap.centerFreq0Mhz
        val validC0 = when {
            freq in 2412..2484 -> c0 in 2412..2484
            freq in 5160..5885 -> c0 in 5160..5885
            freq in 5925..7125 -> c0 in 5925..7125
            else -> false
        }
        if (validC0) {
            val half = width / 2
            return listOf((c0 - half)..(c0 + half))
        }

        // Fallback derivation when centerFreq0Mhz == 0
        if (freq in 2412..2484) {
            val effW = if (width >= 40) 40 else 20
            val half = effW / 2
            return listOf((freq - half)..(freq + half))
        }

        if (freq in 5160..5885) {
            val ch = (freq - 5000) / 5
            val center = derive5GhzBlockCenter(ch, width) ?: freq
            val half = width / 2
            return listOf((center - half)..(center + half))
        }

        if (freq == 5935) {
            return listOf(5925..5945)
        }

        if (freq in 5955..7115) {
            val effW = when {
                width >= 320 -> 320
                width >= 160 -> 160
                width >= 80 -> 80
                width >= 40 -> 40
                else -> 20
            }
            val blockIdx = ((freq - 5945).coerceAtLeast(0)) / effW
            val lo = 5945 + blockIdx * effW
            return listOf(lo..(lo + effW))
        }

        val half = width / 2
        return listOf((freq - half)..(freq + half))
    }

    private fun derive5GhzBlockCenter(ch: Int, widthMhz: Int): Int? = when (widthMhz) {
        40 -> when (ch) {
            36, 40 -> 5190
            44, 48 -> 5230
            52, 56 -> 5270
            60, 64 -> 5310
            100, 104 -> 5510
            108, 112 -> 5550
            116, 120 -> 5590
            124, 128 -> 5630
            132, 136 -> 5670
            140, 144 -> 5710
            149, 153 -> 5755
            157, 161 -> 5795
            165, 169 -> 5835
            else -> null
        }
        80 -> when (ch) {
            in 36..48 -> 5210
            in 52..64 -> 5290
            in 100..112 -> 5530
            in 116..128 -> 5610
            in 132..144 -> 5690
            in 149..161 -> 5775
            in 165..177 -> 5855
            else -> null
        }
        160 -> when (ch) {
            in 36..64 -> 5250
            in 100..128 -> 5570
            in 149..177 -> 5815
            else -> null
        }
        else -> null
    }

    /**
     * Strict interior RF overlap check: `[5170..5250]` and `[5250..5330]` touch at boundary 5250 MHz
     * and do NOT overlap, while `[5170..5250]` and `[5230..5250]` share 20 MHz and DO overlap.
     */
    fun intervalsOverlap(a: List<IntRange>, b: List<IntRange>): Boolean {
        for (ra in a) {
            for (rb in b) {
                if (ra.first < rb.last && rb.first < ra.last) return true
            }
        }
        return false
    }

    fun analyzeChannelOverlap(aps: List<WifiApRecord>): Triple<List<ChannelCongestionInfo>, Int, Int> {
        val congestion = mutableListOf<ChannelCongestionInfo>()

        val ap24 = aps.filter { it.band == "2.4 GHz" && it.channel in 1..14 }
        val nonOverlap24 = listOf(1, 6, 11)
        var best24 = 1
        var best24Score = Int.MAX_VALUE

        for (ch in nonOverlap24) {
            val candFreq = if (ch == 14) 2484 else 2407 + ch * 5
            val candRange = listOf((candFreq - 10)..(candFreq + 10))
            val exact = ap24.count { it.channel == ch }
            val overlap = ap24.count { it.channel != ch && intervalsOverlap(candRange, rfSpectrumIntervals(it)) }
            val strongest = ap24.filter { it.channel == ch || intervalsOverlap(candRange, rfSpectrumIntervals(it)) }
                .maxOfOrNull { it.rssiDbm } ?: -100
            congestion += ChannelCongestionInfo("2.4 GHz", ch, exact, overlap, strongest)
            val score = exact * 10 + overlap * 6 + (strongest + 100) / 8
            if (score < best24Score) {
                best24Score = score
                best24 = ch
            }
        }

        val ap5 = aps.filter { it.band == "5 GHz" && it.channel > 0 }
        val common5 = listOf(36, 40, 44, 48, 149, 153, 157, 161)
        var best5 = 36
        var best5Score = Int.MAX_VALUE
        for (ch in common5) {
            val candFreq = 5000 + ch * 5
            val candRange = listOf((candFreq - 10)..(candFreq + 10))
            val exact = ap5.count { it.channel == ch }
            val overlap = ap5.count { it.channel != ch && intervalsOverlap(candRange, rfSpectrumIntervals(it)) }
            val strongest = ap5.filter { it.channel == ch || intervalsOverlap(candRange, rfSpectrumIntervals(it)) }
                .maxOfOrNull { it.rssiDbm } ?: -100
            if (exact > 0 || overlap > 0 || ch in listOf(36, 44, 149, 157)) {
                congestion += ChannelCongestionInfo("5 GHz", ch, exact, overlap, strongest)
            }
            val score = exact * 10 + overlap * 7 + (strongest + 100) / 10
            if (score < best5Score) {
                best5Score = score
                best5 = ch
            }
        }

        return Triple(congestion, best24, best5)
    }
}
