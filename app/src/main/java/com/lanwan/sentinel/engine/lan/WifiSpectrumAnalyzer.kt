package com.lanwan.sentinel.engine.lan

import android.Manifest
import android.annotation.SuppressLint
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
import androidx.annotation.RequiresApi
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
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import kotlin.math.abs
import kotlin.math.log10
import kotlin.math.pow
import kotlin.math.roundToInt

data class ChannelCandidateScore(
    val channel: Int,
    val centerFreqMhz: Int,
    val widthMhz: Int,
    val lowMhz: Int,
    val highMhz: Int,
    val interferenceMw: Double,
    val sinrDb: Double,
    val overlappingApCount: Int,
    val isDfs: Boolean = false,
    val isPsc: Boolean = false,
    val gridLabel: String = ""
)

data class ChannelRecommendationResult(
    val band: String,
    val widthMhz: Int,
    val recommendedChannel: Int,
    val recommendedCenterFreqMhz: Int,
    val recommendedLowMhz: Int,
    val recommendedHighMhz: Int,
    val gridLabel: String = "",
    val estimatedSinrDb: Double = 0.0,
    val interferenceMw: Double = 0.0,
    val candidates: List<ChannelCandidateScore> = emptyList(),
    val rationale: String = ""
)

/**
 * Wi-Fi RF Spectrum, Access Point Security & Channel Overlap Analyzer.
 * Handles Android Wi-Fi scan throttling, awaits SCAN_RESULTS_AVAILABLE_ACTION, checks real beacon age,
 * computes true IEEE 802.11 2.4/5/6 GHz spectrum intervals (centerFreq0/1 & bonded blocks),
 * and never crashes when permissions or Location are disabled.
 */
object WifiSpectrumAnalyzer {

    @Volatile
    private var passiveScanCallback: Any? = null

    @Volatile
    private var passiveCachedScanResults: List<ScanResult> = emptyList()

    @Volatile
    private var passiveCacheUpdatedAtMs: Long = 0L

    private fun hasWifiScanPermissions(context: Context): Boolean {
        val hasFine = ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.ACCESS_FINE_LOCATION
        ) == PackageManager.PERMISSION_GRANTED
        val hasNearby = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.NEARBY_WIFI_DEVICES
            ) == PackageManager.PERMISSION_GRANTED
        } else {
            true
        }
        return hasFine && hasNearby
    }

    /**
     * Registers an Android 11+ (API 30+) passive `WifiManager.ScanResultsCallback` to capture
     * OS/system-initiated Wi-Fi scan updates without consuming foreground scan quota.
     */
    @SuppressLint("MissingPermission")
    fun registerPassiveScanResultsCallback(context: Context): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return false
        if (!hasWifiScanPermissions(context)) return false
        if (passiveScanCallback != null) return true
        val appCtx = context.applicationContext
        val wm = appCtx.getSystemService(Context.WIFI_SERVICE) as? WifiManager ?: return false
        return registerPassiveScanResultsCallbackApi30(appCtx, wm)
    }

    @RequiresApi(Build.VERSION_CODES.R)
    @SuppressLint("MissingPermission")
    private fun registerPassiveScanResultsCallbackApi30(appCtx: Context, wm: WifiManager): Boolean {
        return runCatching {
            val cb = object : WifiManager.ScanResultsCallback() {
                override fun onScanResultsAvailable() {
                    if (!hasWifiScanPermissions(appCtx)) return
                    runCatching {
                        val results = wm.scanResults.orEmpty()
                        if (results.isNotEmpty()) {
                            passiveCachedScanResults = results
                            passiveCacheUpdatedAtMs = System.currentTimeMillis()
                        }
                    }
                }
            }
            wm.registerScanResultsCallback(ContextCompat.getMainExecutor(appCtx), cb)
            passiveScanCallback = cb
            true
        }.getOrDefault(false)
    }

    fun unregisterPassiveScanResultsCallback(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return
        val cb = passiveScanCallback ?: return
        val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
        if (wm != null) {
            unregisterPassiveScanResultsCallbackApi30(wm, cb)
        }
        passiveScanCallback = null
    }

    @RequiresApi(Build.VERSION_CODES.R)
    private fun unregisterPassiveScanResultsCallbackApi30(wm: WifiManager, cb: Any) {
        (cb as? WifiManager.ScanResultsCallback)?.let {
            runCatching { wm.unregisterScanResultsCallback(it) }
        }
    }

    fun getPassiveCachedScanResults(): Pair<List<ScanResult>, Long> =
        passiveCachedScanResults to passiveCacheUpdatedAtMs

    /**
     * Decodes Android 13+ `WifiSsid.getBytes()` strictly as UTF-8 so non-ASCII/Vietnamese SSIDs
     * never render as hex strings, falling back cleanly to `.toString().trim('"')`.
     */
    fun decodeSsidBytes(bytes: ByteArray?, fallbackToString: String?): String {
        if (bytes != null && bytes.isNotEmpty()) {
            val trimmedZeroes = bytes.dropLastWhile { it == 0.toByte() }.toByteArray()
            if (trimmedZeroes.isEmpty()) return ""
            val utf8Decoded = runCatching {
                val decoder = Charsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                decoder.decode(ByteBuffer.wrap(trimmedZeroes)).toString().trim()
            }.getOrNull()
            if (!utf8Decoded.isNullOrBlank() && !utf8Decoded.equals("<unknown ssid>", ignoreCase = true)) {
                return utf8Decoded
            }
        }
        val fb = fallbackToString.orEmpty().trim().trim('"').trim()
        return if (fb.equals("<unknown ssid>", ignoreCase = true)) "" else fb
    }

    @Suppress("DEPRECATION")
    suspend fun scanWifiEnvironment(context: Context, currentBssid: String = ""): WifiScanSnapshot =
        withContext(Dispatchers.IO) {
            val hasFine = ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.ACCESS_FINE_LOCATION
            ) == PackageManager.PERMISSION_GRANTED
            val hasNearby = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                ContextCompat.checkSelfPermission(
                    context,
                    Manifest.permission.NEARBY_WIFI_DEVICES
                ) == PackageManager.PERMISSION_GRANTED
            } else true

            if (!hasFine || !hasNearby) {
                return@withContext WifiScanSnapshot(
                    scannedAtMs = System.currentTimeMillis(),
                    isStaleWarning = true,
                    permissionGranted = false,
                    statusNote = "Chưa cấp quyền Vị trí chính xác / Thiết bị Wi-Fi lân cận (ACCESS_FINE_LOCATION & NEARBY_WIFI_DEVICES) — Android yêu cầu để đọc danh sách AP Wi-Fi/Mesh."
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
            registerPassiveScanResultsCallback(appCtx)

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
                    ContextCompat.registerReceiver(appCtx, receiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
                    receiverRegistered = true
                }
                triggerAccepted = runCatching { wm.startScan() }.getOrDefault(false)
                if (triggerAccepted && receiverRegistered) {
                    // Tri-band (2.4 + 5 + 6 GHz) passive PSC dwells need up to ~4.5s on modern chipsets
                    scanCallbackUpdated = withTimeoutOrNull(4500L) { scanDone.await() } ?: false
                }
            } catch (e: CancellationException) {
                throw e
            } finally {
                if (receiverRegistered) {
                    runCatching { appCtx.unregisterReceiver(receiver) }
                }
            }

            val directResults: List<ScanResult> = try {
                wm.scanResults.orEmpty()
            } catch (_: SecurityException) {
                return@withContext WifiScanSnapshot(
                    scannedAtMs = System.currentTimeMillis(),
                    isStaleWarning = true,
                    permissionGranted = false,
                    statusNote = "Hệ thống từ chối truy cập Wi-Fi ScanResults — hãy cấp quyền Vị trí chính xác + Thiết bị Wi-Fi lân cận và bật GPS/Location."
                )
            }
            if (directResults.isNotEmpty()) {
                passiveCachedScanResults = directResults
                passiveCacheUpdatedAtMs = System.currentTimeMillis()
            }
            val rawResults = directResults.ifEmpty { passiveCachedScanResults }

            val now = System.currentTimeMillis()
            val nowBootUs = runCatching { SystemClock.elapsedRealtimeNanos() / 1000L }.getOrDefault(0L)
            val newestBeaconAgeMs = computeNewestBeaconAgeMs(rawResults.map { it.timestamp }, nowBootUs)

            val aps = rawResults.map { sr ->
                val ssid = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    val wSsid = sr.wifiSsid
                    decodeSsidBytes(
                        bytes = runCatching { wSsid?.bytes }.getOrNull(),
                        fallbackToString = wSsid?.toString() ?: sr.SSID
                    )
                } else {
                    sr.SSID.orEmpty().trim('"').let {
                        if (it.equals("<unknown ssid>", ignoreCase = true)) "" else it
                    }
                }
                val bssid = sr.BSSID.orEmpty().uppercase()
                val (vendor, _) = OuiDatabase.lookup(bssid)
                val (band, ch) = frequencyToBandAndChannel(sr.frequency)
                val widthMhz = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                    sr.channelWidth == ScanResult.CHANNEL_WIDTH_320MHZ
                ) {
                    320
                } else {
                    when (sr.channelWidth) {
                        ScanResult.CHANNEL_WIDTH_20MHZ -> 20
                        ScanResult.CHANNEL_WIDTH_40MHZ -> 40
                        ScanResult.CHANNEL_WIDTH_80MHZ -> 80
                        ScanResult.CHANNEL_WIDTH_160MHZ, ScanResult.CHANNEL_WIDTH_80MHZ_PLUS_MHZ -> 160
                        else -> 20
                    }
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
                var qbssStationCount: Int? = null
                var qbssUtilPct: Int? = null
                var mleMldMac = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    runCatching {
                        sr.apMldMacAddress?.toString()?.trim()?.uppercase()
                            ?.takeIf { OuiDatabase.normalizeMac(it).length == 17 && it != "00:00:00:00:00:00" }
                    }.getOrNull().orEmpty()
                } else ""
                val ieTags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    runCatching {
                        val ies = sr.informationElements.orEmpty()
                        val ids = ies.map { it.id }.toSet()
                        val ie11Bytes = ies.firstOrNull { it.id == 11 }?.bytes?.let { readByteBufferBytes(it) }
                        if (ie11Bytes != null) {
                            parseQbssLoadIe(ie11Bytes)?.let { (staCount, utilPct) ->
                                qbssStationCount = staCount
                                qbssUtilPct = utilPct
                            }
                        }
                        if (mleMldMac.isBlank()) {
                            for (ie in ies) {
                                if (ie.id == 255) {
                                    val bytes = readByteBufferBytes(ie.bytes) ?: continue
                                    val isMleExt107 = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                                        ie.idExt == 107
                                    } else {
                                        bytes.isNotEmpty() && (bytes[0].toInt() and 0xFF) == 107
                                    }
                                    if (isMleExt107) {
                                        val mld = parseMleMldMac(bytes)
                                        if (!mld.isNullOrBlank()) {
                                            mleMldMac = mld
                                            break
                                        }
                                    }
                                }
                            }
                        }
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
                    centerFreq1Mhz = sr.centerFreq1,
                    qbssUtilizationPct = qbssUtilPct,
                    qbssStationCount = qbssStationCount,
                    mleMldMac = mleMldMac
                )
            }
            val dedupedAps = deduplicateAccessPoints(aps)

            val analysis = analyzeChannelOverlap(dedupedAps)
            val best6 = recommend6GhzChannel(dedupedAps)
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
                recommended5Channel = analysis.third,
                recommended6GhzChannel = best6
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

        // Explicit 80+80 MHz non-contiguous segments (only when width is 160 / 80+80 and centers are distinct in band)
        if (ap.channelWidthMhz == 160 &&
            ap.centerFreq0Mhz > 0 &&
            ap.centerFreq1Mhz > 0 &&
            ap.centerFreq1Mhz != ap.centerFreq0Mhz &&
            abs(ap.centerFreq1Mhz - ap.centerFreq0Mhz) >= 80 &&
            isCenterFreqValidForBand(freq, ap.centerFreq0Mhz) &&
            isCenterFreqValidForBand(freq, ap.centerFreq1Mhz)
        ) {
            return listOf(
                (ap.centerFreq0Mhz - 40)..(ap.centerFreq0Mhz + 40),
                (ap.centerFreq1Mhz - 40)..(ap.centerFreq1Mhz + 40)
            )
        }

        // Explicit centerFreq0Mhz within matching band
        val c0 = ap.centerFreq0Mhz
        val validC0 = isCenterFreqValidForBand(freq, c0)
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
            if (effW == 320 && freq > 6905) {
                return listOf(6745..7065)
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
        for (ch in listOf(1, 6, 11)) {
            val candFreq = if (ch == 14) 2484 else 2407 + ch * 5
            val candRange = listOf((candFreq - 10)..(candFreq + 10))
            val exact = ap24.count { it.channel == ch }
            val overlap = ap24.count { it.channel != ch && intervalsOverlap(candRange, rfSpectrumIntervals(it)) }
            val strongest = ap24.filter { it.channel == ch || intervalsOverlap(candRange, rfSpectrumIntervals(it)) }
                .maxOfOrNull { it.rssiDbm } ?: -100
            congestion += ChannelCongestionInfo("2.4 GHz", ch, exact, overlap, strongest)
        }
        val best24 = computeSinrMwChannelPlan(aps, "2.4 GHz", 20).recommendedChannel

        val ap5 = aps.filter { it.band == "5 GHz" && it.channel > 0 }
        val common5 = listOf(36, 40, 44, 48, 149, 153, 157, 161)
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
        }
        val best5 = computeSinrMwChannelPlan(aps, "5 GHz", 20).recommendedChannel

        return Triple(congestion, best24, best5)
    }

    /** Recommends optimal 6 GHz PSC/non-overlapping channel based on 6 GHz SINR spectrum occupancy. */
    fun recommend6GhzChannel(aps: List<WifiApRecord>, widthMhz: Int = 80): Int =
        computeSinrMwChannelPlan(aps, "6 GHz", widthMhz).recommendedChannel

    private fun isCenterFreqValidForBand(primaryFreqMhz: Int, centerFreqMhz: Int): Boolean = when {
        primaryFreqMhz in 2412..2484 -> centerFreqMhz in 2412..2484
        primaryFreqMhz in 5160..5885 -> centerFreqMhz in 5160..5885
        primaryFreqMhz in 5925..7125 -> centerFreqMhz in 5925..7125
        else -> false
    }

    private fun readByteBufferBytes(bb: ByteBuffer?): ByteArray? {
        if (bb == null) return null
        val dup = bb.duplicate()
        val out = ByteArray(dup.remaining())
        dup.get(out)
        return out
    }

    /**
     * Parses IEEE 802.11e QBSS Load Element (Element ID `11`) into `(stationCount, utilizationPct 0..100)`.
     * Accepts either the 3..5-byte IE information field or a 7-byte TLV (`[11, 5, ...]`).
     */
    fun parseQbssLoadIe(payload: ByteArray): Pair<Int, Int>? {
        val offset = when {
            payload.size == 7 && (payload[0].toInt() and 0xFF) == 11 && (payload[1].toInt() and 0xFF) == 5 -> 2
            payload.size in 3..5 -> 0
            else -> return null
        }
        val stationCount = (payload[offset].toInt() and 0xFF) or
            ((payload[offset + 1].toInt() and 0xFF) shl 8)
        val rawUtil = payload[offset + 2].toInt() and 0xFF
        val utilPct = (rawUtil * 100.0 / 255.0).roundToInt().coerceIn(0, 100)
        return stationCount to utilPct
    }

    /**
     * Parses IEEE 802.11be Wi-Fi 7 Basic Multi-Link Element (`ID=255, Ext=107`) into its MLD MAC string.
     * Supports raw Android `idExt`-stripped payload, `Ext=107`-prefixed payload, and full `[255, len, 107, ...]` TLV.
     */
    fun parseMleMldMac(payload: ByteArray): String? {
        if (payload.size < 9) return null
        val mlCtrlOffset = when {
            payload.size >= 12 &&
                (payload[0].toInt() and 0xFF) == 255 &&
                (payload[2].toInt() and 0xFF) == 107 &&
                (payload[1].toInt() and 0xFF) in 9..(payload.size - 2) -> 3
            (payload[0].toInt() and 0xFF) == 107 -> 1
            (payload[0].toInt() and 0x07) == 0 -> 0
            else -> return null
        }
        if (payload.size < mlCtrlOffset + 9) return null
        val mlType = payload[mlCtrlOffset].toInt() and 0x07
        if (mlType != 0) return null
        val commonInfoLen = payload[mlCtrlOffset + 2].toInt() and 0xFF
        if (commonInfoLen < 7) return null
        val macOff = mlCtrlOffset + 3
        val firstOctet = payload[macOff].toInt() and 0xFF
        if ((firstOctet and 0x01) != 0) return null // MLD MAC is strictly unicast
        val mac = (0..5).joinToString(":") { i -> "%02X".format(payload[macOff + i].toInt() and 0xFF) }
        if (mac == "00:00:00:00:00:00" || mac == "FF:FF:FF:FF:FF:FF") return null
        return mac
    }

    private data class CandidateChannelBlock(
        val primaryChannel: Int,
        val centerFreqMhz: Int,
        val widthMhz: Int,
        val lowMhz: Int,
        val highMhz: Int,
        val isDfs: Boolean = false,
        val isPsc: Boolean = false,
        val gridLabel: String = "",
        val candidatePscs: List<Int> = emptyList()
    )

    private val SIX_GHZ_PSC_CHANNELS = (0..13).map { 5 + it * 16 }

    /**
     * Physics-based mW-domain SINR channel planner (`P_mW = 10^(RSSI/10)`) integrating fractional
     * spectral overlap across 20/40/80/160/320 MHz candidate blocks for 2.4 GHz, 5 GHz (with mild
     * DFS penalty), and 6 GHz (PSC + IEEE 802.11be `320-1`/`320-2` overlapping grids).
     */
    fun computeSinrMwChannelPlan(
        aps: List<WifiApRecord>,
        band: String,
        widthMhz: Int
    ): ChannelRecommendationResult {
        val normBand = normalizeBandLabel(band)
        val effectiveWidth = when (normBand) {
            "2.4 GHz" -> if (widthMhz >= 40) 40 else 20
            "5 GHz" -> when {
                widthMhz >= 160 -> 160
                widthMhz >= 80 -> 80
                widthMhz >= 40 -> 40
                else -> 20
            }
            else -> when {
                widthMhz >= 320 -> 320
                widthMhz >= 160 -> 160
                widthMhz >= 80 -> 80
                widthMhz >= 40 -> 40
                else -> 20
            }
        }
        val bandAps = aps.filter { normalizeBandLabel(it.band) == normBand && it.frequencyMhz > 0 }
        val blocks = buildCandidateBlocks(normBand, effectiveWidth)
        val signalMw = 1e-6 // Reference -60 dBm client RSSI
        val noiseDbm = -174.0 + 10.0 * log10(effectiveWidth * 1_000_000.0) + 5.0
        val noiseMw = 10.0.pow(noiseDbm / 10.0)

        val scored = blocks.map { blk ->
            var interferenceMw = 0.0
            var overlapCount = 0
            for (ap in bandAps) {
                val apIntervals = rfSpectrumIntervals(ap)
                var overlappedMhz = 0
                for (iv in apIntervals) {
                    val o = (minOf(blk.highMhz, iv.last) - maxOf(blk.lowMhz, iv.first)).coerceAtLeast(0)
                    overlappedMhz += o
                }
                if (overlappedMhz <= 0) continue
                val overlapFrac = (overlappedMhz.toDouble() / effectiveWidth.toDouble()).coerceIn(0.0, 1.0)
                val apPowerMw = 10.0.pow(ap.rssiDbm.coerceIn(-120, -10) / 10.0)
                val qbssWeight = ap.qbssUtilizationPct?.let { u ->
                    0.25 + 1.5 * (u.coerceIn(0, 100) / 100.0)
                } ?: 1.0
                interferenceMw += apPowerMw * overlapFrac * qbssWeight
                overlapCount++
            }
            val rawSinrDb = 10.0 * log10(signalMw / (noiseMw + interferenceMw))
            val effectiveSinrDb = rawSinrDb -
                (if (blk.isDfs) 3.0 else 0.0) +
                (if (blk.isPsc) 0.5 else 0.0)
            val chosenPrimary = if (blk.candidatePscs.size > 1) {
                pickCleanestPscInBlock(blk.candidatePscs, bandAps)
            } else {
                blk.primaryChannel
            }
            blk to ChannelCandidateScore(
                channel = chosenPrimary,
                centerFreqMhz = blk.centerFreqMhz,
                widthMhz = blk.widthMhz,
                lowMhz = blk.lowMhz,
                highMhz = blk.highMhz,
                interferenceMw = interferenceMw,
                sinrDb = effectiveSinrDb,
                overlappingApCount = overlapCount,
                isDfs = blk.isDfs,
                isPsc = blk.isPsc,
                gridLabel = blk.gridLabel
            )
        }

        val bestPair = scored.maxWithOrNull(
            compareBy<Pair<CandidateChannelBlock, ChannelCandidateScore>> { it.second.sinrDb }
                .thenBy { -it.second.interferenceMw }
                .thenBy { !it.second.isDfs }
                .thenBy { it.second.isPsc }
                .thenBy { -it.second.channel }
        ) ?: return ChannelRecommendationResult(
            band = normBand,
            widthMhz = effectiveWidth,
            recommendedChannel = when (normBand) {
                "2.4 GHz" -> 1
                "6 GHz" -> 5
                else -> 36
            },
            recommendedCenterFreqMhz = 0,
            recommendedLowMhz = 0,
            recommendedHighMhz = 0
        )

        val winner = bestPair.second
        val rationale = buildString {
            append("mW SINR=${"%.1f".format(winner.sinrDb)} dB")
            append(", I=${"%.2e".format(winner.interferenceMw)} mW")
            append(" (${winner.overlappingApCount} overlapping APs)")
            if (winner.gridLabel.isNotBlank()) append(" [${winner.gridLabel}]")
            if (winner.isPsc) append(" [PSC]")
            if (winner.isDfs) append(" [DFS -3dB]")
        }
        return ChannelRecommendationResult(
            band = normBand,
            widthMhz = effectiveWidth,
            recommendedChannel = winner.channel,
            recommendedCenterFreqMhz = winner.centerFreqMhz,
            recommendedLowMhz = winner.lowMhz,
            recommendedHighMhz = winner.highMhz,
            gridLabel = winner.gridLabel,
            estimatedSinrDb = winner.sinrDb,
            interferenceMw = winner.interferenceMw,
            candidates = scored.map { it.second },
            rationale = rationale
        )
    }

    private fun pickCleanestPscInBlock(pscs: List<Int>, bandAps: List<WifiApRecord>): Int {
        var bestPsc = pscs.first()
        var lowestInterference = Double.MAX_VALUE
        for (psc in pscs) {
            val f = 5950 + psc * 5
            val lo = f - 10
            val hi = f + 10
            var mw = 0.0
            for (ap in bandAps) {
                val overlap = rfSpectrumIntervals(ap).sumOf { iv ->
                    (minOf(hi, iv.last) - maxOf(lo, iv.first)).coerceAtLeast(0)
                }
                if (overlap > 0) {
                    mw += 10.0.pow(ap.rssiDbm.coerceIn(-120, -10) / 10.0) * (overlap / 20.0)
                }
            }
            if (mw < lowestInterference) {
                lowestInterference = mw
                bestPsc = psc
            }
        }
        return bestPsc
    }

    private fun normalizeBandLabel(raw: String): String {
        val u = raw.trim().uppercase()
        return when {
            u.contains("2.4") -> "2.4 GHz"
            u.contains("6") -> "6 GHz"
            else -> "5 GHz"
        }
    }

    private fun buildCandidateBlocks(
        band: String,
        widthMhz: Int
    ): List<CandidateChannelBlock> {
        return when (band) {
            "2.4 GHz" -> {
                if (widthMhz >= 40) {
                    listOf(
                        CandidateChannelBlock(1, 2422, 40, 2402, 2442),
                        CandidateChannelBlock(6, 2437, 40, 2417, 2457),
                        CandidateChannelBlock(11, 2452, 40, 2432, 2472)
                    )
                } else {
                    listOf(1, 6, 11).map { ch ->
                        val f = 2407 + ch * 5
                        CandidateChannelBlock(ch, f, 20, f - 10, f + 10)
                    }
                }
            }
            "5 GHz" -> when (widthMhz) {
                160 -> listOf(
                    CandidateChannelBlock(36, 5250, 160, 5170, 5330, isDfs = true),
                    CandidateChannelBlock(100, 5570, 160, 5490, 5650, isDfs = true),
                    CandidateChannelBlock(149, 5815, 160, 5735, 5895, isDfs = false)
                )
                80 -> listOf(
                    CandidateChannelBlock(36, 5210, 80, 5170, 5250, isDfs = false),
                    CandidateChannelBlock(149, 5775, 80, 5735, 5815, isDfs = false),
                    CandidateChannelBlock(52, 5290, 80, 5250, 5330, isDfs = true),
                    CandidateChannelBlock(100, 5530, 80, 5490, 5570, isDfs = true),
                    CandidateChannelBlock(116, 5610, 80, 5570, 5650, isDfs = true),
                    CandidateChannelBlock(132, 5690, 80, 5650, 5730, isDfs = true)
                )
                40 -> listOf(
                    CandidateChannelBlock(36, 5190, 40, 5170, 5210, isDfs = false),
                    CandidateChannelBlock(44, 5230, 40, 5210, 5250, isDfs = false),
                    CandidateChannelBlock(149, 5755, 40, 5735, 5775, isDfs = false),
                    CandidateChannelBlock(157, 5795, 40, 5775, 5815, isDfs = false),
                    CandidateChannelBlock(52, 5270, 40, 5250, 5290, isDfs = true),
                    CandidateChannelBlock(60, 5310, 40, 5290, 5330, isDfs = true),
                    CandidateChannelBlock(100, 5510, 40, 5490, 5530, isDfs = true),
                    CandidateChannelBlock(108, 5550, 40, 5530, 5570, isDfs = true),
                    CandidateChannelBlock(116, 5590, 40, 5570, 5610, isDfs = true),
                    CandidateChannelBlock(124, 5630, 40, 5610, 5650, isDfs = true),
                    CandidateChannelBlock(132, 5670, 40, 5650, 5690, isDfs = true),
                    CandidateChannelBlock(140, 5710, 40, 5690, 5730, isDfs = true)
                )
                else -> {
                    val nonDfs = listOf(36, 40, 44, 48, 149, 153, 157, 161, 165)
                    val dfs = listOf(52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144)
                    nonDfs.map { ch ->
                        val f = 5000 + ch * 5
                        CandidateChannelBlock(ch, f, 20, f - 10, f + 10, isDfs = false)
                    } + dfs.map { ch ->
                        val f = 5000 + ch * 5
                        CandidateChannelBlock(ch, f, 20, f - 10, f + 10, isDfs = true)
                    }
                }
            }
            else -> when (widthMhz) {
                320 -> listOf(
                    // IEEE 802.11be 320-1 grid (CH 31, 95, 159)
                    CandidateChannelBlock(5, 6105, 320, 5945, 6265, isPsc = true, gridLabel = "320-1", candidatePscs = listOf(5, 21, 37, 53)),
                    CandidateChannelBlock(69, 6425, 320, 6265, 6585, isPsc = true, gridLabel = "320-1", candidatePscs = listOf(69, 85, 101, 117)),
                    CandidateChannelBlock(133, 6745, 320, 6585, 6905, isPsc = true, gridLabel = "320-1", candidatePscs = listOf(133, 149, 165, 181)),
                    // IEEE 802.11be 320-2 grid (CH 63, 127, 191)
                    CandidateChannelBlock(37, 6265, 320, 6105, 6425, isPsc = true, gridLabel = "320-2", candidatePscs = listOf(37, 53, 69, 85)),
                    CandidateChannelBlock(101, 6585, 320, 6425, 6745, isPsc = true, gridLabel = "320-2", candidatePscs = listOf(101, 117, 133, 149)),
                    CandidateChannelBlock(165, 6905, 320, 6745, 7065, isPsc = true, gridLabel = "320-2", candidatePscs = listOf(165, 181, 197, 213))
                )
                160 -> (0..6).map { k ->
                    val lo = 5945 + k * 160
                    val pscA = 5 + k * 32
                    val pscB = pscA + 16
                    CandidateChannelBlock(
                        primaryChannel = pscA,
                        centerFreqMhz = lo + 80,
                        widthMhz = 160,
                        lowMhz = lo,
                        highMhz = lo + 160,
                        isPsc = true,
                        candidatePscs = listOf(pscA, pscB)
                    )
                }
                80 -> SIX_GHZ_PSC_CHANNELS.mapIndexed { k, psc ->
                    val lo = 5945 + k * 80
                    CandidateChannelBlock(psc, lo + 40, 80, lo, lo + 80, isPsc = true)
                }
                40 -> (0..28).map { k ->
                    val lo = 5945 + k * 40
                    val primaryCh = if (k <= 26 && k % 2 == 0) {
                        5 + (k / 2) * 16
                    } else {
                        1 + k * 8
                    }
                    val isPsc = primaryCh in SIX_GHZ_PSC_CHANNELS
                    CandidateChannelBlock(primaryCh, lo + 20, 40, lo, lo + 40, isPsc = isPsc)
                }
                else -> SIX_GHZ_PSC_CHANNELS.map { psc ->
                    val f = 5950 + psc * 5
                    CandidateChannelBlock(psc, f, 20, f - 10, f + 10, isPsc = true)
                }
            }
        }
    }
}
