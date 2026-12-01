package com.lanwan.sentinel.engine.lan

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import com.lanwan.sentinel.model.LocalNetworkSnapshot
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.Inet4Address
import java.net.NetworkInterface

/**
 * Inspects active Android network interface, IPv4 CIDR, default gateway, DNS servers,
 * Wi-Fi RF telemetry, and ARP/Neighbor table.
 */
object LocalNetworkInfoProvider {

    @Volatile
    private var liveCallbackWifiInfo: WifiInfo? = null

    /**
     * Captures modern Android 12+ (API 31+) WifiInfo delivered via
     * NetworkCallback(FLAG_INCLUDE_LOCATION_INFO) where legacy WifiManager.connectionInfo
     * often returns "<unknown ssid>" or stale BSSID.
     */
    fun updateLiveTransportInfo(caps: NetworkCapabilities?) {
        if (caps == null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
            liveCallbackWifiInfo = null
            return
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val info = caps.transportInfo as? WifiInfo
            if (info != null) {
                liveCallbackWifiInfo = info
            }
        }
    }

    @Suppress("DEPRECATION")
    fun readSnapshot(context: Context): LocalNetworkSnapshot = runCatching {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return LocalNetworkSnapshot()
        val activeNetwork = cm.activeNetwork ?: return LocalNetworkSnapshot()
        val caps = cm.getNetworkCapabilities(activeNetwork)
        val linkProps = cm.getLinkProperties(activeNetwork)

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
            gatewayIp = localIp.substringBeforeLast(".") + ".1"
        }

        val dnsServers = mutableListOf<String>()
        linkProps?.dnsServers?.forEach { dns ->
            if (dns is Inet4Address) {
                val addr = dns.hostAddress.orEmpty()
                if (addr.isNotBlank() && addr != "10.215.0.2") dnsServers += addr
            }
        }
        if (dnsServers.isEmpty() && dhcp != null) {
            if (dhcp.dns1 != 0) dnsServers += intLeToIpv4(dhcp.dns1)
            if (dhcp.dns2 != 0) dnsServers += intLeToIpv4(dhcp.dns2)
        }

        if (!isWifiTransport) {
            liveCallbackWifiInfo = null
        }
        val modernWifiInfo: WifiInfo? = if (isWifiTransport && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            (caps?.transportInfo as? WifiInfo) ?: liveCallbackWifiInfo
        } else null
        val legacyWifiInfo: WifiInfo? = if (isWifiTransport) runCatching { wm?.connectionInfo }.getOrNull() else null
        val wifiInfo = modernWifiInfo ?: legacyWifiInfo

        fun cleanSsid(info: WifiInfo?): String {
            val raw = info?.ssid.orEmpty().trim('"').trim()
            return if (raw.isBlank() || raw.equals("<unknown ssid>", ignoreCase = true)) "" else raw
        }
        fun cleanBssid(info: WifiInfo?): String {
            val raw = info?.bssid.orEmpty().trim().uppercase()
            return if (raw.isBlank() || raw == "02:00:00:00:00:00" || raw == "00:00:00:00:00:00") "" else raw
        }

        val ssid = if (isWifiTransport) cleanSsid(modernWifiInfo).ifBlank { cleanSsid(legacyWifiInfo) } else ""
        val bssid = if (isWifiTransport) cleanBssid(modernWifiInfo).ifBlank { cleanBssid(legacyWifiInfo) } else ""
        val rssi = if (isWifiTransport) (wifiInfo?.rssi ?: 0) else 0
        val speed = if (isWifiTransport) (wifiInfo?.linkSpeed ?: 0) else 0
        val freq = if (isWifiTransport) (wifiInfo?.frequency ?: 0) else 0

        val arpMap = if (transport != "CELLULAR") readArpTable() else emptyMap()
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

    private fun findLanInterface(): Triple<String, Int, String>? {
        return try {
            val ifaces = NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
            val preferred = ifaces.filter {
                it.isUp && !it.isLoopback && !it.name.startsWith("tun") && !it.name.startsWith("rmnet")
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
     * Reads IPv4 -> MAC mappings from /proc/net/arp and falls back to `ip neigh show` on Android 10+.
     */
    fun readArpTable(): Map<String, String> {
        val result = LinkedHashMap<String, String>()
        // Source 1: /proc/net/arp (works on Android <= 9 and some OEM/rooted ROMs)
        runCatching {
            val arpFile = File("/proc/net/arp")
            if (arpFile.exists() && arpFile.canRead()) {
                arpFile.readLines().drop(1).forEach { line ->
                    val cols = line.trim().split(Regex("\\s+"))
                    if (cols.size >= 4) {
                        val ip = cols[0]
                        val mac = cols[3].uppercase()
                        if (mac.matches(MAC_REGEX) && mac != "00:00:00:00:00:00") {
                            result[ip] = mac
                        }
                    }
                }
            }
        }
        // Source 2: `ip neigh show` (works on many Android 10-14 devices where /proc/net/arp is restricted)
        runCatching {
            val proc = ProcessBuilder("ip", "neigh", "show").redirectErrorStream(true).start()
            BufferedReader(InputStreamReader(proc.inputStream)).use { br ->
                br.lineSequence().forEach { line ->
                    val upperLine = line.uppercase()
                    if (upperLine.contains("FAILED") || upperLine.contains("INCOMPLETE")) return@forEach
                    val parts = line.trim().split(Regex("\\s+"))
                    if (parts.isNotEmpty() && parts[0].count { it == '.' } == 3) {
                        val llIdx = parts.indexOf("lladdr")
                        if (llIdx >= 0 && llIdx + 1 < parts.size) {
                            val mac = parts[llIdx + 1].uppercase()
                            if (mac.matches(MAC_REGEX) && mac != "00:00:00:00:00:00") {
                                result[parts[0]] = mac
                            }
                        }
                    }
                }
            }
            proc.destroy()
        }
        return result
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
        val mask = if (prefix == 0) 0 else (-1 shl (32 - prefix.coerceIn(0, 32)))
        val net = ipInt and mask
        return "${(net ushr 24) and 0xFF}.${(net ushr 16) and 0xFF}.${(net ushr 8) and 0xFF}.${net and 0xFF}"
    }

    private fun intLeToIpv4(ip: Int): String =
        "${ip and 0xFF}.${(ip ushr 8) and 0xFF}.${(ip ushr 16) and 0xFF}.${(ip ushr 24) and 0xFF}"

    private val MAC_REGEX = Regex("^[0-9A-F]{2}(:[0-9A-F]{2}){5}$")
}
