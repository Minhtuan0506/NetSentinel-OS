package com.lanwan.sentinel.engine.lan

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.net.wifi.ScanResult
import android.net.wifi.WifiManager
import android.os.Build
import androidx.core.content.ContextCompat
import com.lanwan.sentinel.data.OuiDatabase
import com.lanwan.sentinel.model.ChannelCongestionInfo
import com.lanwan.sentinel.model.WifiApRecord
import com.lanwan.sentinel.model.WifiScanSnapshot
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlin.math.abs

/**
 * Wi-Fi RF Spectrum, Access Point Security & Channel Overlap Analyzer.
 * Handles Android Wi-Fi scan throttling, reports stale data clearly, never crashes when permissions are denied.
 */
object WifiSpectrumAnalyzer {

    @Suppress("DEPRECATION")
    suspend fun scanWifiEnvironment(context: Context, currentBssid: String = ""): WifiScanSnapshot =
        withContext(Dispatchers.IO) {
            val hasFine = ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
            val hasNearby = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                ContextCompat.checkSelfPermission(context, Manifest.permission.NEARBY_WIFI_DEVICES) == PackageManager.PERMISSION_GRANTED
            } else false

            if (!hasFine && !hasNearby) {
                return@withContext WifiScanSnapshot(
                    scannedAtMs = System.currentTimeMillis(),
                    isStaleWarning = true,
                    permissionGranted = false,
                    statusNote = "Chưa cấp quyền Vị trí / Thiết bị Wi-Fi lân cận — dữ liệu quét AP bị giới hạn bởi Android (các tính năng khác vẫn hoạt động bình thường)."
                )
            }

            val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
                ?: return@withContext WifiScanSnapshot(statusNote = "Thiết bị không có WifiManager")

            val triggerAccepted = runCatching { wm.startScan() }.getOrDefault(false)
            val rawResults: List<ScanResult> = try {
                wm.scanResults.orEmpty()
            } catch (_: SecurityException) {
                return@withContext WifiScanSnapshot(
                    scannedAtMs = System.currentTimeMillis(),
                    isStaleWarning = true,
                    permissionGranted = false,
                    statusNote = "Hệ thống từ chối truy cập Wi-Fi ScanResults — hãy cấp quyền Vị trí + bật GPS/Location trên Android."
                )
            }

            val now = System.currentTimeMillis()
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
                    isCurrentAp = currentBssid.isNotBlank() && bssid.equals(currentBssid, ignoreCase = true)
                )
            }
            val dedupedAps = deduplicateAccessPoints(aps)

            val analysis = analyzeChannelOverlap(dedupedAps)
            val note = when {
                dedupedAps.isEmpty() -> "Android trả về 0 AP (kiểm tra đã bật Wi-Fi và Dịch vụ Vị trí/GPS trên máy chưa)."
                !triggerAccepted -> "Đang hiển thị dữ liệu Wi-Fi cache từ Android (bị giới hạn tần suất quét 4 lần/2 phút) — ${dedupedAps.size} AP."
                else -> "Quét trực tiếp thành công: ${dedupedAps.size} AP (${dedupedAps.count { it.isInsecure }} AP bảo mật yếu/Mở)."
            }

            WifiScanSnapshot(
                scannedAtMs = now,
                isStaleWarning = !triggerAccepted,
                permissionGranted = true,
                statusNote = note,
                accessPoints = dedupedAps,
                congestion = analysis.first,
                recommended24Channel = analysis.second,
                recommended5Channel = analysis.third
            )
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
        freqMhz in 5955..7115 -> "6 GHz" to ((freqMhz - 5950) / 5)
        else -> "Khác" to 0
    }

    fun classifyWifiSecurity(capabilities: String): Pair<String, Boolean> {
        val u = capabilities.uppercase()
        return when {
            u.contains("SAE") || u.contains("WPA3") -> "WPA3 (Mạnh)" to false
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

    fun analyzeChannelOverlap(aps: List<WifiApRecord>): Triple<List<ChannelCongestionInfo>, Int, Int> {
        val congestion = mutableListOf<ChannelCongestionInfo>()

        val ap24 = aps.filter { it.band == "2.4 GHz" && it.channel in 1..14 }
        val nonOverlap24 = listOf(1, 6, 11)
        var best24 = 1
        var best24Score = Int.MAX_VALUE

        for (ch in nonOverlap24) {
            val exact = ap24.count { it.channel == ch }
            val overlap = ap24.count { abs(it.channel - ch) in 1..3 }
            val strongest = ap24.filter { abs(it.channel - ch) <= 3 }.maxOfOrNull { it.rssiDbm } ?: -100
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
            val exact = ap5.count { it.channel == ch }
            val overlap = ap5.count { it.channel != ch && abs(it.channel - ch) <= 4 && it.channelWidthMhz >= 40 }
            val strongest = ap5.filter { it.channel == ch }.maxOfOrNull { it.rssiDbm } ?: -100
            if (exact > 0 || ch in listOf(36, 44, 149, 157)) {
                congestion += ChannelCongestionInfo("5 GHz", ch, exact, overlap, strongest)
            }
            val score = exact * 10 + overlap * 5 + (strongest + 100) / 10
            if (score < best5Score) {
                best5Score = score
                best5 = ch
            }
        }

        return Triple(congestion, best24, best5)
    }
}
