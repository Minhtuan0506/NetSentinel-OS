package com.lanwan.sentinel.engine.lan

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import com.lanwan.sentinel.engine.dpi.PacketCodec
import com.lanwan.sentinel.model.LocalNetworkSnapshot
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.NetworkInterface

/**
 * Inspects active Android network interface, IPv4 CIDR, default gateway, DNS servers,
 * Wi-Fi RF telemetry, and ARP/Neighbor table.
 */
object LocalNetworkInfoProvider {

    @Volatile
    private var liveCallbackWifiInfo: WifiInfo? = null

    @Volatile
    private var activeWifiNetworkKey: String? = null

    internal enum class WifiCacheDecision {
        CLEAR_WIFI_LOST,
        UPDATE_FROM_WIFI_CAPS,
        PRESERVE_EXISTING
    }

    /**
     * Pure decision helper for live Wi-Fi callback cache lifecycle.
     * Ensures `TRANSPORT_VPN` capability changes and `null` default-callback events never wipe
     * cached Wi-Fi transport telemetry; only explicit Wi-Fi callback `onLost` clears it.
     */
    internal fun evaluateWifiCacheDecision(
        isWifiCallbackLost: Boolean,
        hasWifiTransport: Boolean,
        hasVpnTransport: Boolean,
        incomingKeyMatchesActive: Boolean
    ): WifiCacheDecision {
        if (isWifiCallbackLost) {
            return if (incomingKeyMatchesActive) WifiCacheDecision.CLEAR_WIFI_LOST else WifiCacheDecision.PRESERVE_EXISTING
        }
        if (hasVpnTransport && !hasWifiTransport) {
            return WifiCacheDecision.PRESERVE_EXISTING
        }
        return if (hasWifiTransport) WifiCacheDecision.UPDATE_FROM_WIFI_CAPS else WifiCacheDecision.PRESERVE_EXISTING
    }

    /**
     * Captures modern Android 12+ (API 31+) WifiInfo delivered via
     * NetworkCallback(FLAG_INCLUDE_LOCATION_INFO) where legacy WifiManager.connectionInfo
     * often returns "<unknown ssid>" or stale BSSID.
     * Never clears existing cached Wi-Fi info on VPN/null capability updates.
     */
    fun updateLiveTransportInfo(caps: NetworkCapabilities?) {
        val hasWifi = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
        val hasVpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        val decision = evaluateWifiCacheDecision(
            isWifiCallbackLost = false,
            hasWifiTransport = hasWifi,
            hasVpnTransport = hasVpn,
            incomingKeyMatchesActive = true
        )
        if (decision != WifiCacheDecision.UPDATE_FROM_WIFI_CAPS) return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val info = caps?.transportInfo as? WifiInfo
            if (info != null) {
                liveCallbackWifiInfo = info
            }
        }
    }

    /**
     * Receives capabilities strictly from the process-wide `TRANSPORT_WIFI` callback.
     */
    fun onWifiNetworkCapabilitiesChanged(networkKey: String, caps: NetworkCapabilities) {
        val hasWifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
        val hasVpn = caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        if (evaluateWifiCacheDecision(false, hasWifi, hasVpn, true) != WifiCacheDecision.UPDATE_FROM_WIFI_CAPS) {
            return
        }
        activeWifiNetworkKey = networkKey
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val info = caps.transportInfo as? WifiInfo
            if (info != null) {
                liveCallbackWifiInfo = info
            }
        }
    }

    /**
     * Clears [liveCallbackWifiInfo] ONLY when the dedicated `TRANSPORT_WIFI` callback fires `onLost`
     * for the active Wi-Fi network handle.
     */
    fun onWifiNetworkLost(networkKey: String) {
        val currentKey = activeWifiNetworkKey
        val matches = currentKey == null || currentKey == networkKey
        if (evaluateWifiCacheDecision(true, hasWifiTransport = false, hasVpnTransport = false, incomingKeyMatchesActive = matches) ==
            WifiCacheDecision.CLEAR_WIFI_LOST
        ) {
            liveCallbackWifiInfo = null
            activeWifiNetworkKey = null
        }
    }

    @Suppress("DEPRECATION")
    fun readSnapshot(context: Context): LocalNetworkSnapshot = runCatching {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return LocalNetworkSnapshot()
        val activeNetwork = cm.activeNetwork ?: return LocalNetworkSnapshot()
        var targetNetwork = activeNetwork
        var caps = cm.getNetworkCapabilities(targetNetwork)
        var linkProps = cm.getLinkProperties(targetNetwork)

        // When NetSentinel's own local DPI VPN (tun0 / 10.215.0.x / fd00:215::x) is active, unwrap the underlying physical
        // Ethernet/Wi-Fi/Cellular network so Wi-Fi SSID/BSSID/RSSI, real DNS & Gateway remain accurate!
        val isLocalVpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true ||
            linkProps?.linkAddresses?.any { addr ->
                val raw = addr.address.hostAddress.orEmpty()
                raw.startsWith("10.215.0.") || raw.startsWith("fd00:215:", ignoreCase = true)
            } == true
        if (isLocalVpn) {
            val underlying = cm.allNetworks
                .filter { net ->
                    val nc = cm.getNetworkCapabilities(net)
                    nc != null && !nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                        nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                        nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                }
                .sortedWith(
                    compareByDescending<android.net.Network> { net ->
                        cm.getNetworkCapabilities(net)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
                    }.thenByDescending { net ->
                        val nc = cm.getNetworkCapabilities(net)
                        when {
                            nc?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true -> 3
                            nc?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true -> 2
                            nc?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> 1
                            else -> 0
                        }
                    }
                )
                .firstOrNull()
            if (underlying != null) {
                targetNetwork = underlying
                caps = cm.getNetworkCapabilities(underlying)
                linkProps = cm.getLinkProperties(underlying)
            }
        }

        val transport = when {
            caps == null -> "UNKNOWN"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ETHERNET"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "WI-FI"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "CELLULAR"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "VPN"
            else -> "OTHER"
        }

        var localIp = ""
        var prefixLen = 24
        var ifaceName = linkProps?.interfaceName.orEmpty()

        // Prefer non-VPN LAN LinkAddress if available
        val v4Link = linkProps?.linkAddresses?.firstOrNull {
            it.address is Inet4Address && !it.address.isLoopbackAddress
        }
        if (v4Link != null) {
            localIp = v4Link.address.hostAddress.orEmpty()
            prefixLen = v4Link.prefixLength.coerceIn(8, 30)
        }

        // Fallback via NetworkInterface (especially useful when local VPN is active!)
        if (localIp.isBlank() || localIp.startsWith("10.215.0.")) {
            val lanIface = findLanInterface()
            if (lanIface != null) {
                localIp = lanIface.first
                prefixLen = lanIface.second
                ifaceName = lanIface.third
            }
        }

        var gatewayIp = ""
        linkProps?.routes?.forEach { route ->
            if (route.isDefaultRoute && route.gateway is Inet4Address) {
                val gw = route.gateway?.hostAddress.orEmpty()
                if (gw.isNotBlank() && gw != "0.0.0.0" && !gw.startsWith("10.215.0.")) {
                    gatewayIp = gw
                }
            }
        }

        val isWifiTransport = transport == "WI-FI"
        val wm = if (isWifiTransport) context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager else null
        val dhcp = if (isWifiTransport) runCatching { wm?.dhcpInfo }.getOrNull() else null
        if (gatewayIp.isBlank() && dhcp != null && dhcp.gateway != 0) {
            gatewayIp = intLeToIpv4(dhcp.gateway)
        }
        if (gatewayIp.isBlank() && transport != "CELLULAR" && localIp.contains(".")) {
            gatewayIp = computeDefaultGatewayFallback(localIp, prefixLen)
        }

        val dnsV4Servers = mutableListOf<String>()
        val dnsV6Servers = mutableListOf<String>()
        linkProps?.dnsServers?.forEach { dns ->
            when (dns) {
                is Inet4Address -> {
                    val addr = dns.hostAddress.orEmpty()
                    if (addr.isNotBlank() && !isVirtualVpnDnsIp(addr)) dnsV4Servers += addr
                }
                is Inet6Address -> {
                    val addr = PacketCodec.formatIpv6(dns.address, 0)
                    if (addr.isNotBlank() && !isVirtualVpnDnsIp(addr)) dnsV6Servers += addr
                }
            }
        }
        if (dnsV4Servers.isEmpty() && dhcp != null) {
            if (dhcp.dns1 != 0) dnsV4Servers += intLeToIpv4(dhcp.dns1)
            if (dhcp.dns2 != 0) dnsV4Servers += intLeToIpv4(dhcp.dns2)
        }
        val dnsServers = filterLanDnsServers(dnsV4Servers + dnsV6Servers)

        // Android 12-16: caps.transportInfo is frequently a redacted WifiInfo (<unknown ssid> / 02:00:00:00:00:00).
        // Check liveCallbackWifiInfo (from FLAG_INCLUDE_LOCATION_INFO) FIRST, then caps.transportInfo, then legacy connectionInfo!
        // Note: Do NOT clear liveCallbackWifiInfo here if transport briefly appears non-Wi-Fi (e.g. VPN transition);
        // only the dedicated TRANSPORT_WIFI NetworkCallback.onLost clears it.
        val callbackWifiInfo: WifiInfo? = if (isWifiTransport) liveCallbackWifiInfo else null
        val capsWifiInfo: WifiInfo? = if (isWifiTransport && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            caps?.transportInfo as? WifiInfo
        } else null
        val legacyWifiInfo: WifiInfo? = if (isWifiTransport) runCatching { wm?.connectionInfo }.getOrNull() else null
        val wifiInfo = callbackWifiInfo ?: capsWifiInfo ?: legacyWifiInfo

        val ssid = if (isWifiTransport) {
            resolveFirstValidSsid(callbackWifiInfo?.ssid, capsWifiInfo?.ssid, legacyWifiInfo?.ssid)
        } else ""
        val bssid = if (isWifiTransport) {
            resolveFirstValidBssid(callbackWifiInfo?.bssid, capsWifiInfo?.bssid, legacyWifiInfo?.bssid)
        } else ""
        val rssi = if (isWifiTransport) {
            listOfNotNull(callbackWifiInfo?.rssi, capsWifiInfo?.rssi, legacyWifiInfo?.rssi)
                .firstOrNull { it in -126..-1 } ?: (wifiInfo?.rssi ?: 0)
        } else 0
        val speed = if (isWifiTransport) {
            listOfNotNull(callbackWifiInfo?.linkSpeed, capsWifiInfo?.linkSpeed, legacyWifiInfo?.linkSpeed)
                .firstOrNull { it > 0 } ?: (wifiInfo?.linkSpeed ?: 0)
        } else 0
        val freq = if (isWifiTransport) {
            listOfNotNull(callbackWifiInfo?.frequency, capsWifiInfo?.frequency, legacyWifiInfo?.frequency)
                .firstOrNull { it > 0 } ?: (wifiInfo?.frequency ?: 0)
        } else 0

        // Passive snapshot reads MUST NOT spawn blocking `su -c id` / Magisk prompts!
        val arpMap = if (transport != "CELLULAR") readArpTable(allowRootProbe = false) else emptyMap()
        val gwMac = if (gatewayIp.isNotBlank()) arpMap[gatewayIp].orEmpty() else ""
        val maskStr = prefixToSubnetMask(prefixLen)
        val cidr = if (transport != "CELLULAR" && localIp.isNotBlank()) "${networkAddress(localIp, prefixLen)}/$prefixLen" else ""

        return LocalNetworkSnapshot(
            isConnected = localIp.isNotBlank(),
            interfaceName = ifaceName,
            localIp = localIp,
            prefixLength = prefixLen,
            subnetMask = maskStr,
            subnetCidr = cidr,
            gatewayIp = gatewayIp,
            gatewayMac = gwMac,
            dnsServers = dnsServers.distinct(),
            wifiSsid = ssid,
            wifiBssid = bssid,
            rssiDbm = rssi,
            linkSpeedMbps = speed,
            frequencyMhz = freq,
            transportType = transport
        )
    }.getOrDefault(LocalNetworkSnapshot())

    private val VIRTUAL_VPN_DNS_V4 = setOf("10.215.0.53", "10.215.0.2")
    private const val VIRTUAL_VPN_DNS_V6 = "fd00:215::53"

    /** Returns true for NetSentinel's own virtual VPN DNS addresses (IPv4/IPv6 + legacy IPv4). */
    fun isVirtualVpnDnsIp(rawIp: String): Boolean {
        val clean = rawIp.trim().trim('[', ']').substringBefore('%').trim()
        if (clean.isEmpty()) return false
        if (clean in VIRTUAL_VPN_DNS_V4) return true
        val v6 = PacketCodec.parseIpv6Bytes(clean) ?: return false
        return PacketCodec.formatIpv6(v6, 0).equals(VIRTUAL_VPN_DNS_V6, ignoreCase = true)
    }

    /** Excludes blank and NetSentinel virtual VPN DNS entries from LAN DNS server lists. */
    fun filterLanDnsServers(rawServers: List<String>): List<String> =
        rawServers.map { it.trim() }
            .filter { it.isNotBlank() && !isVirtualVpnDnsIp(it) }
            .distinct()

    private val EXCLUDED_LAN_IFACE_PREFIXES = listOf(
        "tun", "tap", "ppp", "rmnet", "ccmni", "v4-", "pdp", "svnet", "wwan", "clat", "dummy", "epdg", "ipsec", "lo"
    )

    fun resolveFirstValidSsid(vararg candidates: String?): String {
        for (rawCandidate in candidates) {
            val raw = rawCandidate.orEmpty().trim().trim('"').trim()
            if (raw.isNotBlank() && !raw.equals("<unknown ssid>", ignoreCase = true)) {
                return raw
            }
        }
        return ""
    }

    fun resolveFirstValidBssid(vararg candidates: String?): String {
        for (rawCandidate in candidates) {
            val raw = rawCandidate.orEmpty().trim().uppercase()
            if (raw.isNotBlank() && raw != "02:00:00:00:00:00" && raw != "00:00:00:00:00:00") {
                return raw
            }
        }
        return ""
    }

    fun isExcludedLanInterfaceName(name: String): Boolean {
        val lower = name.trim().lowercase()
        if (lower.isEmpty()) return true
        return EXCLUDED_LAN_IFACE_PREFIXES.any { lower.startsWith(it) }
    }

    private fun findLanInterface(): Triple<String, Int, String>? {
        return try {
            val ifaces = NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
            val preferred = ifaces.filter {
                it.isUp && !it.isLoopback && !isExcludedLanInterfaceName(it.name)
            }.sortedByDescending { it.name.startsWith("wlan") || it.name.startsWith("eth") }

            for (ni in preferred) {
                for (ia in ni.interfaceAddresses) {
                    val addr = ia.address
                    if (addr is Inet4Address && !addr.isLoopbackAddress) {
                        val ip = addr.hostAddress.orEmpty()
                        if (ip.isNotBlank() && !ip.startsWith("10.215.0.")) {
                            return Triple(ip, ia.networkPrefixLength.toInt().coerceIn(8, 30), ni.name)
                        }
                    }
                }
            }
            null
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Reads IPv4 -> MAC mappings from /proc/net/arp, `ip neigh show`, and optional Root `su -c ip neigh`
     * via PrivilegedKernelBridge for maximum MAC recovery across Android 8..16.
     * Defaults [allowRootProbe] to false so passive UI snapshots never trigger blocking Magisk/su prompts.
     */
    fun readArpTable(allowRootProbe: Boolean = false): Map<String, String> {
        return PrivilegedKernelBridge.readKernelArpNeighbors(allowRootProbe = allowRootProbe)
    }

    /**
     * Computes the RFC subnet gateway fallback (`(ipLong and maskLong) + 1L`), ensuring `/22` and `/23`
     * supernets resolve to their true network base + 1 (e.g. `192.168.5.42/22` -> `192.168.4.1`)
     * instead of blindly taking `.1` of the host's octet.
     */
    fun computeDefaultGatewayFallback(localIp: String, prefixLength: Int): String {
        val parts = localIp.trim().split('.').mapNotNull { it.toIntOrNull() }
        if (parts.size != 4 || parts.any { it !in 0..255 }) return ""
        val ipLong = ((parts[0].toLong() shl 24) or
            (parts[1].toLong() shl 16) or
            (parts[2].toLong() shl 8) or
            parts[3].toLong()) and 0xFFFF_FFFFL
        val p = prefixLength.coerceIn(0, 32)
        val maskLong = if (p == 0) 0L else ((0xFFFF_FFFFL shl (32 - p)) and 0xFFFF_FFFFL)
        val gwLong = ((ipLong and maskLong) + 1L) and 0xFFFF_FFFFL
        return "${(gwLong ushr 24) and 0xFF}.${(gwLong ushr 16) and 0xFF}.${(gwLong ushr 8) and 0xFF}.${gwLong and 0xFF}"
    }

    fun prefixToSubnetMask(prefix: Int): String {
        val p = prefix.coerceIn(0, 32)
        val mask = if (p == 0) 0 else (-1 shl (32 - p))
        return "${(mask ushr 24) and 0xFF}.${(mask ushr 16) and 0xFF}.${(mask ushr 8) and 0xFF}.${mask and 0xFF}"
    }

    fun networkAddress(ip: String, prefix: Int): String {
        val parts = ip.split(".").mapNotNull { it.toIntOrNull() }
        if (parts.size != 4) return ip
        val ipInt = (parts[0] shl 24) or (parts[1] shl 16) or (parts[2] shl 8) or parts[3]
        val p = prefix.coerceIn(0, 32)
        val mask = if (p == 0) 0 else (-1 shl (32 - p))
        val net = ipInt and mask
        return "${(net ushr 24) and 0xFF}.${(net ushr 16) and 0xFF}.${(net ushr 8) and 0xFF}.${net and 0xFF}"
    }

    private fun intLeToIpv4(ip: Int): String =
        "${ip and 0xFF}.${(ip ushr 8) and 0xFF}.${(ip ushr 16) and 0xFF}.${(ip ushr 24) and 0xFF}"

    private val MAC_REGEX = Regex("^[0-9A-F]{2}(:[0-9A-F]{2}){5}$")
}
