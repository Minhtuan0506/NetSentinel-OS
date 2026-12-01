package com.lanwan.sentinel.engine.lan

import com.lanwan.sentinel.model.LocalNetworkSnapshot
import com.lanwan.sentinel.model.RouterProfile

/**
 * Pure, deterministic network-identity & per-network isolation helpers.
 *
 * Ensures switching Wi-Fi, moving between subnets/gateways, or toggling Wi-Fi <-> 4G/5G
 * cleanly isolates operational state (devices, alerts, gateway MAC baseline, AI reports,
 * router snapshots, WAN telemetry, SLA ping targets) so stale data from a previous network
 * NEVER contaminates the new network.
 */
object NetworkContextManager {

    const val KEY_CELLULAR = "cellular|mobile"

    /**
     * Computes a stable identity key for the active network.
     *
     * Design invariants:
     * - Disconnected returns "" so brief 1-2s Wi-Fi drops do NOT wipe the active workspace.
     * - Corporate multi-AP roaming (same SSID + same subnet + same gateway, different BSSID)
     *   intentionally keeps the SAME key so roaming between floors never wipes devices.
     * - Local VPN DPI toggle preserves Wi-Fi transport & LAN IP, keeping the SAME key.
     * - Switching SSID, subnet/gateway, Ethernet LAN, or Wi-Fi <-> Cellular yields a DIFFERENT key.
     */
    fun computeNetworkKey(snapshot: LocalNetworkSnapshot): String {
        if (!snapshot.isConnected) return ""
        val transport = snapshot.transportType.uppercase()
        val ssid = snapshot.wifiSsid.trim().lowercase()
        val bssid = snapshot.wifiBssid.trim().uppercase()
        val cidr = snapshot.subnetCidr.trim()
        val gw = snapshot.gatewayIp.trim()
        val gwMac = snapshot.gatewayMac.trim().uppercase()

        return when (transport) {
            "CELLULAR" -> KEY_CELLULAR
            "WI-FI" -> {
                if (ssid.isNotBlank() && ssid != "<unknown ssid>") {
                    "wifi|$ssid|${cidr.ifBlank { gw }}|$gw"
                } else {
                    val anchor = bssid.ifBlank { gwMac }.ifBlank { snapshot.interfaceName }
                    "wifi-anon|$anchor|${cidr.ifBlank { gw }}|$gw"
                }
            }
            "ETHERNET" -> "eth|${cidr.ifBlank { gw }}|$gw|$gwMac"
            else -> "${transport.lowercase()}|${cidr.ifBlank { gw }}|$gw"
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
     * Finds the saved RouterProfile that actually belongs to the CURRENT connected network.
     * Prevents AI Autopilot or background sync from querying/mutating an Office Router
     * while the user is connected to Home Wi-Fi or 4G/5G!
     */
    fun matchRouterForNetwork(
        routers: List<RouterProfile>,
        snapshot: LocalNetworkSnapshot
    ): RouterProfile? {
        if (!snapshot.isConnected || routers.isEmpty()) return null
        if (snapshot.transportType.equals("CELLULAR", ignoreCase = true)) return null

        val gwIp = snapshot.gatewayIp.trim()
        val gwMac = snapshot.gatewayMac.trim().uppercase()
        val localIp = snapshot.localIp.trim()
        val prefix = snapshot.prefixLength.coerceIn(8, 30)

        // 1. Exact Gateway MAC match (strongest proof across same-subnet networks)
        if (gwMac.isNotBlank() && gwMac != "00:00:00:00:00:00") {
            routers.firstOrNull { it.mac.equals(gwMac, ignoreCase = true) }?.let { return it }
        }

        // 2. Exact Gateway IP match against router URL/host
        if (gwIp.isNotBlank()) {
            routers.firstOrNull { extractHost(it.urlOrHost).equals(gwIp, ignoreCase = true) }?.let { return it }
        }

        // 3. Same IPv4 LAN subnet CIDR match
        if (localIp.isNotBlank()) {
            routers.firstOrNull { r ->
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
