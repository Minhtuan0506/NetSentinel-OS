package com.lanwan.sentinel.engine.lan

import com.lanwan.sentinel.engine.dpi.PacketCodec
import com.lanwan.sentinel.model.LocalNetworkSnapshot
import com.lanwan.sentinel.model.NetworkProfile
import com.lanwan.sentinel.model.RouterProfile
import com.lanwan.sentinel.model.WanTelemetry

/**
 * Pure, deterministic Network Profile identity, multi-signal fingerprinting & Router scoping helpers (v2.0).
 *
 * Solves real Android 10–16 field edge cases:
 * - Corporate multi-AP roaming (same SSID + same subnet + same gateway, different BSSID) stays in ONE profile.
 * - Switching Wi-Fi SSID, subnet/gateway, Ethernet LAN, or Wi-Fi <-> 4G/5G switches cleanly to its own profile.
 * - When Android hides SSID/BSSID/Gateway MAC (GPS/Location OFF) and two distinct locations share 192.168.1.0/24,
 *   DNS servers + WAN Public IP disambiguate them so old network data NEVER leaks into the new place!
 * - Routers explicitly bound to a NetworkProfile ID NEVER match another profile even on identical 192.168.1.1!
 */
object NetworkContextManager {

    const val KEY_CELLULAR = "cellular|mobile"

    fun buildDnsSignature(dnsServers: List<String>): String =
        dnsServers
            .map { it.trim() }
            .filter { it.isNotBlank() && it != "10.215.0.2" }
            .distinct()
            .take(2)
            .joinToString(",")

    fun isValidPublicWanIp(ip: String): Boolean {
        val clean = ip.trim()
        if (clean.isBlank()) return false
        if (isValidIpv4(clean)) return !PacketCodec.isPrivateOrLanIp(clean)
        // Basic IPv6 global unicast check (contains ':' and hex chars only, no spaces/Vietnamese text)
        return clean.contains(":") && clean.length in 6..45 && clean.all { it in "0123456789abcdefABCDEF:" }
    }

    /**
     * Computes a deterministic identity key for the active network.
     * Passing [publicIp] disambiguates anonymous Wi-Fi networks when Android hides SSID, BSSID, and Gateway MAC.
     */
    fun computeNetworkKey(snapshot: LocalNetworkSnapshot, publicIp: String = ""): String {
        if (!snapshot.isConnected) return ""
        val transport = snapshot.transportType.uppercase()
        val ssid = snapshot.wifiSsid.trim().lowercase()
        val bssid = snapshot.wifiBssid.trim().uppercase()
        val cidr = snapshot.subnetCidr.trim()
        val gw = snapshot.gatewayIp.trim()
        val gwMac = snapshot.gatewayMac.trim().uppercase()
        val dnsSig = buildDnsSignature(snapshot.dnsServers)
        val validWan = if (isValidPublicWanIp(publicIp)) publicIp.trim() else ""

        return when (transport) {
            "CELLULAR" -> KEY_CELLULAR
            "WI-FI" -> {
                if (ssid.isNotBlank() && ssid != "<unknown ssid>") {
                    "wifi|$ssid|${cidr.ifBlank { gw }}|$gw"
                } else {
                    val anchor = bssid
                        .ifBlank { gwMac }
                        .ifBlank { if (validWan.isNotBlank()) "wan=$validWan" else "" }
                        .ifBlank { if (dnsSig.isNotBlank()) "dns=$dnsSig" else snapshot.interfaceName }
                    "wifi-anon|$anchor|${cidr.ifBlank { gw }}|$gw"
                }
            }
            "ETHERNET" -> "eth|${cidr.ifBlank { gw }}|$gw|$gwMac"
            else -> "${transport.lowercase()}|${cidr.ifBlank { gw }}|$gw"
        }
    }

    /**
     * True when the active Wi-Fi snapshot lacks strong Layer-2 identifiers (SSID, BSSID, Gateway MAC)
     * because Android Location/SELinux hid them — making WAN Public IP / DNS disambiguation essential.
     */
    fun isAnonymousWifiSnapshot(snapshot: LocalNetworkSnapshot): Boolean {
        if (!snapshot.isConnected || !snapshot.transportType.equals("WI-FI", ignoreCase = true)) return false
        val hasSsid = snapshot.wifiSsid.isNotBlank() && !snapshot.wifiSsid.equals("<unknown ssid>", ignoreCase = true)
        val hasBssid = snapshot.wifiBssid.isNotBlank() && snapshot.wifiBssid != "02:00:00:00:00:00"
        val hasGwMac = snapshot.gatewayMac.isNotBlank() && snapshot.gatewayMac != "00:00:00:00:00:00"
        return !hasSsid && !hasBssid && !hasGwMac
    }

    /**
     * Finds the best existing [NetworkProfile] matching the live connected network.
     * Returns null when the device is on a brand-new network (so caller creates a fresh clean profile).
     */
    fun findBestProfileForNetwork(
        profiles: List<NetworkProfile>,
        snapshot: LocalNetworkSnapshot,
        wanPublicIp: String = ""
    ): NetworkProfile? {
        if (!snapshot.isConnected || profiles.isEmpty()) return null
        val transport = snapshot.transportType.uppercase()
        val key = computeNetworkKey(snapshot, wanPublicIp)
        val keyNoWan = computeNetworkKey(snapshot, "")
        val ssid = snapshot.wifiSsid.trim()
        val bssid = snapshot.wifiBssid.trim().uppercase()
        val cidr = snapshot.subnetCidr.trim()
        val gw = snapshot.gatewayIp.trim()
        val gwMac = snapshot.gatewayMac.trim().uppercase()
        val validWan = if (isValidPublicWanIp(wanPublicIp)) wanPublicIp.trim() else ""

        val autoCandidates = profiles.filter { it.autoMatched }
        if (autoCandidates.isEmpty()) return null

        if (transport == "CELLULAR") {
            return autoCandidates.firstOrNull {
                it.transportType.equals("CELLULAR", ignoreCase = true) || it.networkKey == KEY_CELLULAR
            }
        }

        // 1. Exact key match (respecting WAN IP conflict check for anonymous Wi-Fi!)
        autoCandidates.firstOrNull { p ->
            (p.networkKey == key || (validWan.isBlank() && p.networkKey == keyNoWan)) &&
                !hasConflictingWanOnAnonWifi(p, snapshot, validWan)
        }?.let { return it }

        if (transport == "WI-FI") {
            // 2. Same real Wi-Fi SSID + same subnet/gateway (multi-AP corporate roaming)
            if (ssid.isNotBlank() && !ssid.equals("<unknown ssid>", ignoreCase = true)) {
                autoCandidates.firstOrNull { p ->
                    p.transportType.equals("WI-FI", ignoreCase = true) &&
                        p.ssid.equals(ssid, ignoreCase = true) &&
                        (cidr.isBlank() || p.subnetCidr.isBlank() || p.subnetCidr == cidr) &&
                        (gw.isBlank() || p.gatewayIp.isBlank() || p.gatewayIp == gw)
                }?.let { return it }
            }

            // 3. Exact BSSID match (works even if SSID was hidden on one reading and visible on another)
            if (bssid.isNotBlank()) {
                autoCandidates.firstOrNull { p ->
                    p.bssid.equals(bssid, ignoreCase = true)
                }?.let { return it }
            }

            // 4. Exact Gateway MAC + same subnet match
            if (gwMac.isNotBlank() && gwMac != "00:00:00:00:00:00") {
                autoCandidates.firstOrNull { p ->
                    p.gatewayMac.equals(gwMac, ignoreCase = true) &&
                        (cidr.isBlank() || p.subnetCidr == cidr)
                }?.let { return it }
            }

            // 5. Anonymous Wi-Fi matched via WAN Public IP + same subnet/gateway
            if (validWan.isNotBlank() && isAnonymousWifiSnapshot(snapshot)) {
                autoCandidates.firstOrNull { p ->
                    p.transportType.equals("WI-FI", ignoreCase = true) &&
                        p.lastPublicIp == validWan &&
                        (cidr.isBlank() || p.subnetCidr == cidr) &&
                        (gw.isBlank() || p.gatewayIp == gw)
                }?.let { return it }
            }
        } else if (transport == "ETHERNET") {
            autoCandidates.firstOrNull { p ->
                p.transportType.equals("ETHERNET", ignoreCase = true) &&
                    p.subnetCidr == cidr &&
                    p.gatewayIp == gw &&
                    (gwMac.isBlank() || p.gatewayMac.isBlank() || p.gatewayMac.equals(gwMac, ignoreCase = true))
            }?.let { return it }
        }

        return null
    }

    private fun hasConflictingWanOnAnonWifi(
        profile: NetworkProfile,
        snapshot: LocalNetworkSnapshot,
        validWan: String
    ): Boolean {
        if (!isAnonymousWifiSnapshot(snapshot) || validWan.isBlank()) return false
        val profileWan = profile.lastPublicIp.trim()
        return isValidPublicWanIp(profileWan) && profileWan != validWan
    }

    /**
     * Generates a clean, readable default Vietnamese name for a newly created Network Profile.
     */
    fun suggestProfileName(snapshot: LocalNetworkSnapshot, wan: WanTelemetry = WanTelemetry()): String {
        if (!snapshot.isConnected) return "Hồ sơ Mạng mới"
        return when (snapshot.transportType.uppercase()) {
            "CELLULAR" -> "Mạng Di động 4G/5G"
            "WI-FI" -> {
                val ssid = snapshot.wifiSsid.trim()
                if (ssid.isNotBlank() && !ssid.equals("<unknown ssid>", ignoreCase = true)) {
                    "Wi-Fi $ssid"
                } else {
                    val isp = wan.isp.trim().takeIf { it.isNotBlank() && it != "—" && !it.equals("Offline", true) }
                    val sub = snapshot.subnetCidr.ifBlank { snapshot.gatewayIp }
                    when {
                        isp != null && sub.isNotBlank() -> "Wi-Fi ${isp.take(18)} ($sub)"
                        isp != null -> "Wi-Fi ${isp.take(22)}"
                        sub.isNotBlank() -> "Wi-Fi ($sub)"
                        else -> "Wi-Fi mới"
                    }
                }
            }
            "ETHERNET" -> {
                val sub = snapshot.subnetCidr.ifBlank { snapshot.gatewayIp }
                if (sub.isNotBlank()) "LAN Dây ($sub)" else "Mạng LAN Dây"
            }
            else -> {
                val sub = snapshot.subnetCidr.ifBlank { snapshot.localIp }
                if (sub.isNotBlank()) "${snapshot.transportType} ($sub)" else "Mạng ${snapshot.transportType}"
            }
        }
    }

    /**
     * Human-readable Vietnamese label for the active network shown in banners & AI snapshots.
     */
    fun describeNetworkLabel(snapshot: LocalNetworkSnapshot): String {
        if (!snapshot.isConnected) return "Chưa kết nối mạng"
        return when (snapshot.transportType.uppercase()) {
            "CELLULAR" -> "Mạng di động 4G/5G"
            "WI-FI" -> {
                val name = snapshot.wifiSsid.ifBlank { "Wi-Fi" }
                val sub = snapshot.subnetCidr.ifBlank { snapshot.gatewayIp }
                if (sub.isNotBlank()) "Wi-Fi $name ($sub)" else "Wi-Fi $name"
            }
            "ETHERNET" -> {
                val sub = snapshot.subnetCidr.ifBlank { snapshot.gatewayIp }
                if (sub.isNotBlank()) "Ethernet LAN ($sub)" else "Ethernet LAN"
            }
            else -> {
                val sub = snapshot.subnetCidr.ifBlank { snapshot.localIp }
                "${snapshot.transportType} ($sub)"
            }
        }
    }

    /**
     * Returns true if switching from [previousKey] to [newKey] represents moving to a genuinely
     * different network (ignoring initial empty boot and temporary offline transitions).
     */
    fun isNetworkSwitch(previousKey: String, newKey: String): Boolean {
        if (previousKey.isBlank() || newKey.isBlank()) return false
        return previousKey != newKey
    }

    /**
     * Finds the saved RouterProfile that actually belongs to the CURRENT connected network & active profile.
     * - Routers explicitly bound to [activeProfileId] ALWAYS take top priority.
     * - Routers explicitly bound to a DIFFERENT profile are STRICTLY excluded even if both networks use 192.168.1.1!
     */
    fun matchRouterForNetwork(
        routers: List<RouterProfile>,
        snapshot: LocalNetworkSnapshot,
        activeProfileId: String = ""
    ): RouterProfile? {
        if (!snapshot.isConnected || routers.isEmpty()) return null
        if (snapshot.transportType.equals("CELLULAR", ignoreCase = true)) return null

        // 0. Strict active profile match first
        if (activeProfileId.isNotBlank()) {
            routers.firstOrNull { it.networkProfileId == activeProfileId }?.let { return it }
        }

        // Exclude routers explicitly bound to another Network Profile
        val eligible = if (activeProfileId.isNotBlank()) {
            routers.filter { it.networkProfileId.isBlank() || it.networkProfileId == activeProfileId }
        } else {
            routers
        }
        if (eligible.isEmpty()) return null

        val gwIp = snapshot.gatewayIp.trim()
        val gwMac = snapshot.gatewayMac.trim().uppercase()
        val localIp = snapshot.localIp.trim()
        val prefix = snapshot.prefixLength.coerceIn(8, 30)

        // 1. Exact Gateway MAC match (strongest hardware proof across same-subnet networks)
        if (gwMac.isNotBlank() && gwMac != "00:00:00:00:00:00") {
            eligible.firstOrNull { it.mac.equals(gwMac, ignoreCase = true) }?.let { return it }
        }

        // 2. Exact Gateway IP match against router URL/host
        if (gwIp.isNotBlank()) {
            eligible.firstOrNull { extractHost(it.urlOrHost).equals(gwIp, ignoreCase = true) }?.let { return it }
        }

        // 3. Same IPv4 LAN subnet CIDR match
        if (localIp.isNotBlank()) {
            eligible.firstOrNull { r ->
                val host = extractHost(r.urlOrHost)
                isValidIpv4(host) && isSameSubnet(host, localIp, prefix)
            }?.let { return it }
        }

        return null
    }

    fun extractHost(urlOrHost: String): String =
        urlOrHost.trim()
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore("/")
            .substringBefore(":")
            .trim()

    fun isSameSubnet(ipA: String, ipB: String, prefixLength: Int): Boolean {
        if (!isValidIpv4(ipA) || !isValidIpv4(ipB)) return false
        return LocalNetworkInfoProvider.networkAddress(ipA, prefixLength) ==
            LocalNetworkInfoProvider.networkAddress(ipB, prefixLength)
    }

    fun isValidIpv4(host: String): Boolean {
        val parts = host.split(".")
        if (parts.size != 4) return false
        return parts.all { p -> p.toIntOrNull()?.let { it in 0..255 } == true }
    }
}
