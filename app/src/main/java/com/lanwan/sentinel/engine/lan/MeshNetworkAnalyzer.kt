package com.lanwan.sentinel.engine.lan

import com.lanwan.sentinel.data.OuiDatabase
import com.lanwan.sentinel.model.*
import kotlin.math.abs

/**
 * Enterprise Wi-Fi Mesh Topology, Multi-Node Backhaul & Roaming Analyzer (v2.6.1).
 *
 * Pure deterministic analysis of observed Wi-Fi scan records + discovered LAN devices:
 * 1) Clusters multi-band radios (2.4 / 5 / 6 GHz) into physical Mesh Nodes using anchor-based MAC proximity
 *    with strict physical-radio constraints (no same-2.4GHz or same-(band,channel) merging, no transitive chaining).
 * 2) Correlates each Mesh Node to at most ONE closest LAN IP/MAC and selects a SINGLE Main Router node.
 * 3) Detects Sticky Clients (phone stuck on a weak node while a much stronger sibling node is nearby).
 * 4) Detects Mesh Backhaul / Co-Channel self-interference using true IEEE 802.11 spectrum intervals.
 * 5) Inspects 802.11r (Fast Transition), 802.11k/v, Wi-Fi 4/5/6/6E/7 standards, and flags Rogue / Evil Twin Mesh APs
 *    (including LAA-normalized OUI + capability/band anomaly detection even under WPA2).
 */
object MeshNetworkAnalyzer {

    private data class GroupBuildContext(
        val radios: List<WifiApRecord>,
        val sortedRadios: List<WifiApRecord>,
        val best: WifiApRecord,
        val hasCurrent: Boolean,
        val has11r: Boolean,
        val has11k: Boolean,
        val has11v: Boolean,
        val stdLabel: String,
        val bands: List<String>,
        val normalizedOui: String?
    )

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

        // Anchor-based clustering with strict physical-radio constraints (no transitive single-linkage chaining!):
        // Two radios on the same SSID sharing band=="2.4 GHz" OR sharing identical (band, channel) NEVER merge.
        val physicalGroups = mutableListOf<MutableList<WifiApRecord>>()
        for (ap in clusterAps.sortedBy { OuiDatabase.normalizeMac(it.bssid) }) {
            var bestGroup: MutableList<WifiApRecord>? = null
            var bestDist = Long.MAX_VALUE
            for (grp in physicalGroups) {
                val anchor = grp.first()
                val conflict = grp.any { existing ->
                    (existing.band == "2.4 GHz" && ap.band == "2.4 GHz") ||
                        (existing.band == ap.band && existing.channel > 0 && ap.channel > 0 && existing.channel == ap.channel)
                }
                if (conflict) continue
                val dist = physicalNodeMacDistance(anchor.bssid, ap.bssid, maxDelta = 8) ?: continue
                if (dist < bestDist) {
                    bestDist = dist
                    bestGroup = grp
                }
            }
            if (bestGroup != null) {
                bestGroup += ap
            } else {
                physicalGroups += mutableListOf(ap)
            }
        }

        // Identify dominant security & LAA-cleared OUI cluster to catch Evil Twin / Rogue Mesh nodes
        val dominantSecFamily = clusterAps
            .groupingBy { normalizeSecurityFamily(it.securitySummary) }
            .eachCount()
            .maxByOrNull { it.value }?.key.orEmpty()
        val clusterOuis = clusterAps.mapNotNull { macOuiPrefixNormalized(it.bssid) }.groupingBy { it }.eachCount()
        val dominantOuiEntry = clusterOuis.maxByOrNull { it.value }
        val dominantOui = dominantOuiEntry?.key.orEmpty()
        val dominantOuiCount = dominantOuiEntry?.value ?: 0

        val gwMacNorm = OuiDatabase.normalizeMac(localNet.gatewayMac)
        val connectedBssidNorm = OuiDatabase.normalizeMac(localNet.wifiBssid)

        val contexts = physicalGroups.map { radios ->
            val sortedRadios = radios.sortedByDescending { it.rssiDbm }
            val best = sortedRadios.first()
            val hasCurrent = radios.any {
                it.isCurrentAp || (connectedBssidNorm.isNotBlank() && OuiDatabase.normalizeMac(it.bssid) == connectedBssidNorm)
            }
            val capsAll = radios.joinToString(" ") { it.capabilities.uppercase() }
            val has11r = capsAll.contains("FT/") || capsAll.contains("FT-") || capsAll.contains("802.11R")
            val has11k = capsAll.contains("802.11K") || capsAll.contains("RRM")
            val has11v = capsAll.contains("802.11V") || capsAll.contains("BTM")
            val stdLabel = extractHighestWifiStandard(capsAll, radios)
            val bands = radios.map { it.band }.distinct().sorted()
            GroupBuildContext(
                radios = radios,
                sortedRadios = sortedRadios,
                best = best,
                hasCurrent = hasCurrent,
                has11r = has11r,
                has11k = has11k,
                has11v = has11v,
                stdLabel = stdLabel,
                bands = bands,
                normalizedOui = macOuiPrefixNormalized(best.bssid)
            )
        }

        // Baseline traits of legitimate dominant-OUI nodes for WPA2 Evil Twin anomaly detection
        val dominantContexts = contexts.filter { dominantOui.isNotBlank() && it.normalizedOui == dominantOui }
        val dominantUsesFastRoaming = dominantContexts.any { it.has11r || it.has11k || it.has11v }
        val dominantUsesHighBand = dominantContexts.any { ctx -> ctx.bands.any { it == "5 GHz" || it == "6 GHz" } }

        val rogueFlags = contexts.map { ctx ->
            val secMismatch = contexts.size >= 2 &&
                ctx.radios.any { normalizeSecurityFamily(it.securitySummary) != dominantSecFamily }
            val openRogue = dominantSecFamily != "OPEN" &&
                ctx.radios.any { normalizeSecurityFamily(it.securitySummary) == "OPEN" }
            val thisOuiCount = ctx.normalizedOui?.let { clusterOuis[it] } ?: 0
            val isAlienOui = contexts.size >= 2 &&
                dominantOui.isNotBlank() &&
                ctx.normalizedOui != null &&
                ctx.normalizedOui != dominantOui &&
                (dominantOuiCount >= 2 || dominantOuiCount > thisOuiCount)
            val missingFastRoaming = dominantUsesFastRoaming && !ctx.has11r && !ctx.has11k && !ctx.has11v
            val unexpected24Only = dominantUsesHighBand && ctx.bands == listOf("2.4 GHz")
            openRogue || (isAlienOui && (secMismatch || missingFastRoaming || unexpected24Only))
        }

        // One-to-one closest MAC matching between non-rogue physical nodes and LAN NetworkDevices (prevents duplicate IP assignment!)
        val matchedDeviceByGroup = HashMap<Int, NetworkDevice>()
        val candidatePairs = mutableListOf<Triple<Int, NetworkDevice, Long>>()
        for (gIdx in contexts.indices) {
            if (rogueFlags[gIdx]) continue
            val radios = contexts[gIdx].radios
            for (dev in devices) {
                if (dev.mac.isBlank()) continue
                val minDist = radios.mapNotNull { r -> physicalNodeMacDistance(dev.mac, r.bssid, maxDelta = 16) }.minOrNull()
                if (minDist != null) {
                    candidatePairs += Triple(gIdx, dev, minDist)
                }
            }
        }
        val usedDeviceIps = HashSet<String>()
        for ((gIdx, dev, _) in candidatePairs.sortedBy { it.third }) {
            if (gIdx in matchedDeviceByGroup || dev.ip in usedDeviceIps) continue
            matchedDeviceByGroup[gIdx] = dev
            usedDeviceIps += dev.ip
        }

        // Select ONLY the SINGLE closest non-rogue node as Main Router (prevents satellites being labeled "Node Chính"!)
        val gwDevice = devices.firstOrNull { it.isGateway }
        val effectiveGwMac = gwMacNorm.ifBlank { OuiDatabase.normalizeMac(gwDevice?.mac.orEmpty()) }
        var mainGroupIdx: Int? = null
        if (effectiveGwMac.isNotBlank()) {
            var bestGwDist = Long.MAX_VALUE
            for (gIdx in contexts.indices) {
                if (rogueFlags[gIdx]) continue
                val dist = contexts[gIdx].radios
                    .mapNotNull { r -> physicalNodeMacDistance(effectiveGwMac, r.bssid, maxDelta = 16) }
                    .minOrNull() ?: continue
                if (dist < bestGwDist) {
                    bestGwDist = dist
                    mainGroupIdx = gIdx
                }
            }
        }
        if (mainGroupIdx == null) {
            mainGroupIdx = matchedDeviceByGroup.entries.firstOrNull { it.value.isGateway }?.key
        }
        if (mainGroupIdx != null && mainGroupIdx !in matchedDeviceByGroup && gwDevice != null && gwDevice.ip !in usedDeviceIps) {
            matchedDeviceByGroup[mainGroupIdx] = gwDevice
        }

        val nonRogueCount = rogueFlags.count { !it }
        // Build preliminary nodes, sort Main Router -> index 0, THEN number satellites cleanly (#1, #2, ...)
        val preliminary = contexts.mapIndexed { idx, ctx ->
            val matchedDev = matchedDeviceByGroup[idx]
            val isMain = idx == mainGroupIdx
            val suspectedRogue = rogueFlags[idx]
            val tempRole = when {
                suspectedRogue -> "AP Nghi giả mạo (Rogue)"
                isMain -> "Node Chính (Main Router)"
                nonRogueCount == 1 -> "AP Đơn (Single Router)"
                else -> "SATELLITE_PENDING"
            }

            val cleanVendor = ctx.best.vendor.takeIf { !OuiDatabase.isUnknownOrRandomVendor(it) }
                ?: matchedDev?.vendor?.takeIf { !OuiDatabase.isUnknownOrRandomVendor(it) }
                ?: ctx.best.vendor
            val nodeLabel = matchedDev?.displayName?.takeIf { it.isNotBlank() && !OuiDatabase.isUnknownOrRandomVendor(it) }
                ?: "${cleanVendor.substringBefore(" (")} • ${ctx.best.bssid.takeLast(8)}"

            MeshNodeInfo(
                nodeId = "mesh_${idx + 1}_${ctx.best.bssid.replace(":", "").takeLast(6)}",
                label = nodeLabel,
                vendor = cleanVendor,
                role = tempRole,
                primaryBssid = ctx.best.bssid,
                radios = ctx.sortedRadios,
                matchedLanIp = matchedDev?.ip.orEmpty(),
                matchedLanMac = matchedDev?.mac.orEmpty(),
                bestRssiDbm = ctx.best.rssiDbm,
                bands = ctx.bands,
                channels = ctx.radios.map { it.channel }.filter { it > 0 }.distinct().sorted(),
                supports80211r = ctx.has11r,
                supports80211k = ctx.has11k,
                supports80211v = ctx.has11v,
                wifiStandardLabel = ctx.stdLabel,
                isCurrentConnected = ctx.hasCurrent,
                suspectedRogue = suspectedRogue
            )
        }.sortedWith(
            compareByDescending<MeshNodeInfo> { it.role.startsWith("Node Chính") }
                .thenBy { it.suspectedRogue }
                .thenByDescending { it.isCurrentConnected }
                .thenByDescending { it.bestRssiDbm }
        )

        var satCounter = 0
        val nodes = preliminary.map { node ->
            if (node.role == "SATELLITE_PENDING") {
                satCounter++
                node.copy(role = "Node Vệ tinh #$satCounter")
            } else node
        }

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

        // Count self-interference per overlapping radio pair across distinct mesh nodes using true RF spectrum intervals!
        var overlapCount = 0
        for (i in validNodes.indices) {
            for (j in i + 1 until validNodes.size) {
                val rA = validNodes[i].radios
                val rB = validNodes[j].radios
                for (a in rA) {
                    for (b in rB) {
                        val overlaps = if (a.band != b.band) false
                        else if (a.frequencyMhz > 0 && b.frequencyMhz > 0) {
                            WifiSpectrumAnalyzer.intervalsOverlap(
                                WifiSpectrumAnalyzer.rfSpectrumIntervals(a),
                                WifiSpectrumAnalyzer.rfSpectrumIntervals(b)
                            )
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
     * Returns numeric MAC distance if two MACs/BSSIDs can belong to the same physical multi-radio unit, else null.
     * Supports:
     * 1) Identical LAA-cleared OUI (top 24 bits with bit 0x02 cleared) + lower-24-bit difference <= maxDelta.
     * 2) Exact 5-byte lower match with locally-administered virtual BSSID bit flipped on first octet.
     */
    fun physicalNodeMacDistance(macA: String, macB: String, maxDelta: Int = 8): Long? {
        val a = macToLong(macA) ?: return null
        val b = macToLong(macB) ?: return null
        if (a == b) return 0L

        val normA = a and 0xFDFFFFFFFFFFL
        val normB = b and 0xFDFFFFFFFFFFL
        if ((normA ushr 24) == (normB ushr 24)) {
            val diff = abs(normA - normB)
            if (diff <= maxDelta.toLong()) return diff
        }

        // Exact 5-byte virtual BSSID match where top octet differs by LAA slot (e.g. UniFi/Deco multi-BSSID)
        val lowA = a and 0x00FFFFFFFFFFL
        val lowB = b and 0x00FFFFFFFFFFL
        val topA = (a ushr 40).toInt()
        val topB = (b ushr 40).toInt()
        val eitherLocallyAdmin = ((topA and 0x02) != 0) || ((topB and 0x02) != 0)
        if (lowA == lowB && ((topA and 0x01) == 0) && ((topB and 0x01) == 0) && eitherLocallyAdmin) {
            return 0L
        }
        return null
    }

    fun areRadiosSamePhysicalNode(macA: String, macB: String, maxDelta: Int = 8): Boolean =
        physicalNodeMacDistance(macA, macB, maxDelta) != null

    fun macToLong(mac: String): Long? {
        val hex = OuiDatabase.normalizeMac(mac).replace(":", "").trim()
        if (hex.length != 12) return null
        return hex.toLongOrNull(16)
    }

    private fun macOuiPrefixNormalized(mac: String): String? {
        val n = OuiDatabase.normalizeMac(mac)
        if (n.length < 8) return null
        val first = n.substring(0, 2).toIntOrNull(16) ?: return null
        val clearedFirst = first and 0xFD // Clear LAA bit 0x02 so virtual BSSIDs share parent vendor OUI
        return "%02X%s".format(clearedFirst, n.substring(2, 8))
    }

    private fun normalizeSecurityFamily(summary: String): String {
        val u = summary.uppercase()
        return when {
            u.contains("OPEN") && !u.contains("OWE") -> "OPEN"
            u.contains("OWE") -> "OWE"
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
