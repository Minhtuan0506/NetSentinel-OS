package com.lanwan.sentinel.engine.lan

import com.lanwan.sentinel.data.OuiDatabase
import com.lanwan.sentinel.model.*
import kotlin.math.abs

/**
 * Enterprise Wi-Fi Mesh Topology, Multi-Node Backhaul & Roaming Analyzer (v2.4).
 *
 * Pure deterministic analysis of observed Wi-Fi scan records + discovered LAN devices:
 * 1) Clusters multi-band radios (2.4 / 5 / 6 GHz) into physical Mesh Nodes via OUI + sequential MAC block matching.
 * 2) Correlates each Mesh Node with its LAN IP/MAC (Gateway/Mesh/AP device) so IT engineers can audit & manage every node.
 * 3) Detects Sticky Clients (phone stuck on a weak node while a much stronger sibling node is nearby).
 * 4) Detects Mesh Backhaul / Co-Channel self-interference across nodes sharing the same SSID.
 * 5) Inspects 802.11r (Fast Transition), 802.11k/v, Wi-Fi 4/5/6/6E/7 standards, and flags Rogue / Evil Twin Mesh APs.
 */
object MeshNetworkAnalyzer {

    fun analyzeMeshTopology(
        localNet: LocalNetworkSnapshot,
        wifiScan: WifiScanSnapshot,
        devices: List<NetworkDevice>,
        roamingHistory: List<RoamingEvent> = emptyList()
    ): MeshTopologyReport {
        val now = System.currentTimeMillis()
        val allAps = wifiScan.accessPoints
        if (allAps.isEmpty()) {
            return MeshTopologyReport(
                analyzedAtMs = now,
                ssid = localNet.wifiSsid,
                isMeshDetected = false,
                fastRoamingSummary = "Chưa có dữ liệu quét sóng Wi-Fi — bật Vị trí & quét lại để kiểm tra Mesh.",
                recommendations = listOf("Cấp quyền Vị trí và bấm Quét Wi-Fi / Mesh để phát hiện tất cả các cục Mesh phát sóng.")
            )
        }

        // Determine target SSID: currently connected Wi-Fi SSID first, else the multi-BSSID SSID with strongest RSSI
        val targetSsid = localNet.wifiSsid.trim().takeIf { it.isNotBlank() && !it.equals("<unknown ssid>", true) }
            ?: allAps.filter { it.ssid.isNotBlank() }
                .groupBy { it.ssid }
                .values
                .sortedWith(compareByDescending<List<WifiApRecord>> { it.size }.thenByDescending { it.maxOf { ap -> ap.rssiDbm } })
                .firstOrNull()
                ?.firstOrNull()?.ssid.orEmpty()

        if (targetSsid.isBlank()) {
            return MeshTopologyReport(
                analyzedAtMs = now,
                ssid = "",
                isMeshDetected = false,
                fastRoamingSummary = "Chưa xác định tên SSID để phân tích cụm Mesh."
            )
        }

        val clusterAps = allAps.filter { it.ssid.equals(targetSsid, ignoreCase = true) }
        if (clusterAps.isEmpty()) {
            return MeshTopologyReport(
                analyzedAtMs = now,
                ssid = targetSsid,
                isMeshDetected = false,
                fastRoamingSummary = "Không tìm thấy AP nào phát sóng SSID '$targetSsid' trong phiên quét gần nhất."
            )
        }

        // Cluster radios belonging to the same physical Mesh Node (same OUI + sequential MAC distance <= 16)
        val physicalGroups = mutableListOf<MutableList<WifiApRecord>>()
        for (ap in clusterAps.sortedBy { it.bssid }) {
            val matchedGroup = physicalGroups.firstOrNull { grp ->
                grp.any { existing -> areRadiosSamePhysicalNode(existing.bssid, ap.bssid) }
            }
            if (matchedGroup != null) {
                matchedGroup += ap
            } else {
                physicalGroups += mutableListOf(ap)
            }
        }

        // Identify dominant security & OUI cluster to catch Evil Twin / Rogue Mesh nodes
        val dominantSecFamily = clusterAps
            .groupingBy { normalizeSecurityFamily(it.securitySummary) }
            .eachCount()
            .maxByOrNull { it.value }?.key.orEmpty()
        val clusterOuis = clusterAps.mapNotNull { macOuiPrefix(it.bssid) }.groupingBy { it }.eachCount()
        val dominantOui = clusterOuis.maxByOrNull { it.value }?.key.orEmpty()

        val gwMacNorm = OuiDatabase.normalizeMac(localNet.gatewayMac)
        val connectedBssidNorm = OuiDatabase.normalizeMac(localNet.wifiBssid)

        val nodes = physicalGroups.mapIndexed { idx, radios ->
            val sortedRadios = radios.sortedByDescending { it.rssiDbm }
            val best = sortedRadios.first()
            val hasCurrent = radios.any {
                it.isCurrentAp || (connectedBssidNorm.isNotBlank() && OuiDatabase.normalizeMac(it.bssid) == connectedBssidNorm)
            }

            // Correlate Mesh Node radio BSSID to a LAN NetworkDevice (exact or near-MAC <= 16, or gateway match)
            val matchedDev = devices.firstOrNull { d ->
                d.mac.isNotBlank() && radios.any { r -> areRadiosSamePhysicalNode(d.mac, r.bssid, maxDelta = 24) }
            } ?: if (gwMacNorm.isNotBlank() && radios.any { r -> areRadiosSamePhysicalNode(gwMacNorm, r.bssid, maxDelta = 24) }) {
                devices.firstOrNull { it.isGateway }
            } else null

            val isMain = matchedDev?.isGateway == true ||
                (gwMacNorm.isNotBlank() && radios.any { r -> areRadiosSamePhysicalNode(gwMacNorm, r.bssid, maxDelta = 24) })

            val capsAll = radios.joinToString(" ") { it.capabilities.uppercase() }
            val has11r = capsAll.contains("FT/") || capsAll.contains("FT-") || capsAll.contains("802.11R")
            val has11k = capsAll.contains("802.11K") || capsAll.contains("RRM")
            val has11v = capsAll.contains("802.11V") || capsAll.contains("BTM")
            val stdLabel = extractHighestWifiStandard(capsAll, radios)

            val secMismatch = physicalGroups.size >= 2 &&
                radios.any { normalizeSecurityFamily(it.securitySummary) != dominantSecFamily }
            val openRogue = dominantSecFamily != "OPEN" && radios.any { normalizeSecurityFamily(it.securitySummary) == "OPEN" }
            val suspectedRogue = openRogue || (secMismatch && dominantOui.isNotBlank() && macOuiPrefix(best.bssid) != dominantOui)

            val role = when {
                suspectedRogue -> "AP Nghi giả mạo (Rogue)"
                isMain -> "Node Chính (Main Router)"
                physicalGroups.size == 1 -> "AP Đơn (Single Router)"
                else -> "Node Vệ tinh #${idx + 1}"
            }

            val cleanVendor = best.vendor.takeIf { !it.startsWith("Không xác định") }
                ?: matchedDev?.vendor?.takeIf { !it.startsWith("Không xác định") }
                ?: best.vendor
            val nodeLabel = matchedDev?.displayName?.takeIf { it.isNotBlank() && !it.startsWith("Không xác định") }
                ?: "${cleanVendor.substringBefore(" (")} • ${best.bssid.takeLast(8)}"

            MeshNodeInfo(
                nodeId = "mesh_${idx + 1}_${best.bssid.replace(":", "").takeLast(6)}",
                label = nodeLabel,
                vendor = cleanVendor,
                role = role,
                primaryBssid = best.bssid,
                radios = sortedRadios,
                matchedLanIp = matchedDev?.ip.orEmpty(),
                matchedLanMac = matchedDev?.mac.orEmpty(),
                bestRssiDbm = best.rssiDbm,
                bands = radios.map { it.band }.distinct().sorted(),
                channels = radios.map { it.channel }.filter { it > 0 }.distinct().sorted(),
                supports80211r = has11r,
                supports80211k = has11k,
                supports80211v = has11v,
                wifiStandardLabel = stdLabel,
                isCurrentConnected = hasCurrent,
                suspectedRogue = suspectedRogue
            )
        }.sortedWith(
            compareByDescending<MeshNodeInfo> { it.role.startsWith("Node Chính") }
                .thenByDescending { it.isCurrentConnected }
                .thenByDescending { it.bestRssiDbm }
        )

        val validNodes = nodes.filter { !it.suspectedRogue }
        val isMesh = validNodes.size >= 2 ||
            devices.any { it.category == DeviceCategory.MESH_NODE } ||
            roamingHistory.any { it.ssid.equals(targetSsid, ignoreCase = true) }

        val connectedNode = nodes.firstOrNull { it.isCurrentConnected }
        val connectedRadioRssi = connectedNode?.radios?.firstOrNull {
            it.isCurrentAp || (connectedBssidNorm.isNotBlank() && OuiDatabase.normalizeMac(it.bssid) == connectedBssidNorm)
        }?.rssiDbm
        val connectedRssi = connectedRadioRssi ?: localNet.rssiDbm.takeIf { it < 0 } ?: connectedNode?.bestRssiDbm ?: 0
        val strongestNode = validNodes.maxByOrNull { it.bestRssiDbm }
        val strongestRssi = strongestNode?.bestRssiDbm ?: 0

        val stickyDelta = if (connectedNode != null && strongestNode != null &&
            connectedNode.nodeId != strongestNode.nodeId &&
            connectedRssi < 0 && strongestRssi < 0
        ) {
            (strongestRssi - connectedRssi).coerceAtLeast(0)
        } else 0
        val stickyDetected = stickyDelta >= 12 && connectedRssi <= -68

        // Count self-interference per overlapping radio pair across distinct mesh nodes using true frequency-span overlap (2.4/5/6GHz)
        var overlapCount = 0
        for (i in validNodes.indices) {
            for (j in i + 1 until validNodes.size) {
                val rA = validNodes[i].radios
                val rB = validNodes[j].radios
                for (a in rA) {
                    for (b in rB) {
                        val overlaps = if (a.band != b.band) false
                        else if (a.frequencyMhz > 0 && b.frequencyMhz > 0) {
                            val span = ((a.channelWidthMhz.coerceAtLeast(20) + b.channelWidthMhz.coerceAtLeast(20)) / 2)
                            abs(a.frequencyMhz - b.frequencyMhz) < span
                        } else if (a.channel > 0 && b.channel > 0) {
                            if (a.band == "2.4 GHz") abs(a.channel - b.channel) <= 3 else a.channel == b.channel
                        } else false
                        if (overlaps) overlapCount++
                    }
                }
            }
        }

        val rogueCount = nodes.count { it.suspectedRogue }
        val weakNodes = validNodes.filter { it.bestRssiDbm in -120..-78 }
        val singleBand24Only = validNodes.filter { it.bands == listOf("2.4 GHz") }
        val anyFastRoaming = validNodes.any { it.supports80211r }

        val issues = mutableListOf<String>()
        val recs = mutableListOf<String>()
        var roamingScore = 100
        var healthScore = 100

        if (rogueCount > 0) {
            healthScore -= 35
            issues += "NGUY HIỂM: Phát hiện $rogueCount AP phát trùng SSID '$targetSsid' nhưng khác chuẩn mã hóa/OUI (nghi giả mạo Evil Twin Mesh!)."
            recs += "Kiểm tra ngay BSSID nghi giả mạo trong danh sách Node bên dưới; bật WPA3/WPA2-AES đồng nhất trên toàn bộ cụm Mesh."
        }
        if (stickyDetected && connectedNode != null && strongestNode != null) {
            roamingScore -= 28
            healthScore -= 18
            issues += "Phát hiện Sticky Client: điện thoại đang bám Node yếu (${connectedNode.label}, ${connectedRssi}dBm) trong khi Node gần hơn (${strongestNode.label}) mạnh tới ${strongestRssi}dBm (chênh +${stickyDelta}dB)."
            recs += "Bật Fast Roaming (802.11r/k/v) và hạ ngưỡng Min-RSSI (-70 đến -72 dBm) hoặc giảm nhẹ công suất phát 2.4GHz trên các Node Mesh."
        }
        if (isMesh && overlapCount > 0) {
            healthScore -= (overlapCount * 9).coerceAtMost(25)
            issues += "Các Node Mesh đang phát trùng kênh nhau ($overlapCount cặp trùng kênh), gây tự nhiễu đồng kênh và giảm băng thông."
            recs += "Phân kênh không chồng cho các Node gần nhau (2.4GHz: luân phiên CH 1 / 6 / 11; 5GHz: tách CH 36–48 và CH 149–161) hoặc dùng Ethernet Backhaul."
        }
        if (weakNodes.isNotEmpty() && isMesh) {
            healthScore -= 12
            issues += "${weakNodes.size} Node Mesh có tín hiệu yếu (< -78 dBm) tại vị trí đo — vùng phủ sóng có điểm lõm."
            recs += "Dời Node Vệ tinh lại gần Node Chính hơn 2–4m (đặt nơi thoáng, tránh tường bê tông dày) hoặc kéo dây LAN (Ethernet Backhaul) giữa các Node."
        }
        if (isMesh && !anyFastRoaming) {
            roamingScore -= 12
            recs += "Khuyến nghị bật chuẩn chuyển vùng nhanh 802.11r / Fast Roaming trong app quản lý Mesh (Deco/UniFi/AiMesh/Viettel/VNPT) để di chuyển giữa các tầng không rớt cuộc gọi."
        }
        if (isMesh && singleBand24Only.isNotEmpty()) {
            healthScore -= 8
            issues += "${singleBand24Only.size} Node chỉ phát băng tần 2.4 GHz (dễ nhiễu, tốc độ thấp hơn 5 GHz)."
        }

        if (recs.isEmpty()) {
            recs += if (isMesh) {
                "Hệ thống Wi-Fi Mesh ($targetSsid) đang phân bố tốt với ${validNodes.size} Node và ${clusterAps.size} radio phát sóng."
            } else {
                "Đang hoạt động với 1 AP đơn ('$targetSsid'). Nếu nhà nhiều tầng có góc sóng yếu (< -75 dBm), hãy cân nhắc lắp thêm Node Mesh có dây LAN Backhaul."
            }
        }

        val roamingText = buildString {
            append(if (isMesh) "Cụm Mesh ${validNodes.size} Node (${clusterAps.size} radio)" else "1 AP đơn (${clusterAps.size} radio)")
            append(" • 802.11r: ${if (anyFastRoaming) "BẬT" else "Chưa thấy"}")
            if (stickyDetected) append(" • STICKY CLIENT (+${stickyDelta}dB)")
            if (roamingHistory.isNotEmpty()) append(" • Đã roaming ${roamingHistory.size} lần")
        }

        return MeshTopologyReport(
            analyzedAtMs = now,
            ssid = targetSsid,
            isMeshDetected = isMesh,
            nodeCount = validNodes.size,
            radioCount = clusterAps.size,
            nodes = nodes,
            connectedNodeId = connectedNode?.nodeId.orEmpty(),
            connectedRssiDbm = connectedRssi,
            strongestNodeId = strongestNode?.nodeId.orEmpty(),
            strongestRssiDbm = strongestRssi,
            stickyClientDetected = stickyDetected,
            stickyClientDeltaDbm = stickyDelta,
            backhaulOverlapCount = overlapCount,
            rogueMeshCount = rogueCount,
            roamingScore = roamingScore.coerceIn(0, 100),
            meshHealthScore = healthScore.coerceIn(0, 100),
            fastRoamingSummary = roamingText,
            issues = issues,
            recommendations = recs
        )
    }

    /**
     * Checks whether two MACs/BSSIDs belong to the same physical multi-radio Mesh/Router unit.
     * Vendors assign sequential MACs across Ethernet, 2.4GHz, 5GHz, 6GHz, and Guest/Backhaul SSIDs
     * (either identical first 3 octets + numeric difference <= maxDelta, OR identical last 5 octets
     * with locally-administered bit flipped on the first octet — e.g. TP-Link Deco / UniFi / ASUS).
     */
    fun areRadiosSamePhysicalNode(macA: String, macB: String, maxDelta: Int = 16): Boolean {
        val a = macToLong(macA) ?: return false
        val b = macToLong(macB) ?: return false
        if (a == b) return true
        // Case 1: Same OUI (top 24 bits) and sequential lower 24 bits within maxDelta
        if ((a ushr 24) == (b ushr 24) && abs(a - b) <= maxDelta.toLong()) return true
        // Case 2: Virtual BSSID masking first octet (supports universal+LAA AND dual-LAA multi-BSSID slots on Deco/UniFi/Omada/OpenWrt)
        val lowA = a and 0x00FFFFFFFFFFL
        val lowB = b and 0x00FFFFFFFFFFL
        val topA = (a ushr 40).toInt()
        val topB = (b ushr 40).toInt()
        val eitherLocallyAdmin = ((topA and 0x02) != 0) || ((topB and 0x02) != 0)
        if (abs(lowA - lowB) <= maxDelta.toLong() && ((topA xor topB) and 0x01) == 0 && eitherLocallyAdmin) {
            return true
        }
        return false
    }

    fun macToLong(mac: String): Long? {
        val hex = mac.uppercase().replace(":", "").replace("-", "").trim()
        if (hex.length != 12) return null
        return hex.toLongOrNull(16)
    }

    private fun macOuiPrefix(mac: String): String? {
        val n = OuiDatabase.normalizeMac(mac)
        return if (n.length >= 8) n.substring(0, 8) else null
    }

    private fun normalizeSecurityFamily(summary: String): String {
        val u = summary.uppercase()
        return when {
            u.contains("OPEN") -> "OPEN"
            u.contains("WEP") -> "WEP"
            u.contains("WPA3") -> "WPA2/3"
            u.contains("WPA2") -> "WPA2/3"
            u.contains("WPA") -> "WPA"
            else -> "OTHER"
        }
    }

    private fun extractHighestWifiStandard(capsUpper: String, radios: List<WifiApRecord>): String {
        return when {
            capsUpper.contains("WI-FI 7") || capsUpper.contains("11BE") -> "Wi-Fi 7 (802.11be)"
            capsUpper.contains("WI-FI 6E") || radios.any { it.band == "6 GHz" } -> "Wi-Fi 6E (6 GHz)"
            capsUpper.contains("WI-FI 6") || capsUpper.contains("11AX") -> "Wi-Fi 6 (802.11ax)"
            capsUpper.contains("WI-FI 5") || capsUpper.contains("11AC") || radios.any { it.channelWidthMhz >= 80 } -> "Wi-Fi 5 (802.11ac)"
            capsUpper.contains("WI-FI 4") || capsUpper.contains("11N") -> "Wi-Fi 4 (802.11n)"
            else -> if (radios.any { it.band == "5 GHz" }) "Dual-Band 5GHz" else "2.4 GHz"
        }
    }
}
