package com.lanwan.sentinel.engine.lan

import com.lanwan.sentinel.engine.dpi.PacketCodec
import com.lanwan.sentinel.model.GatewayHardwareSignature
import com.lanwan.sentinel.model.LocalNetworkSnapshot
import com.lanwan.sentinel.model.NetworkProfile
import com.lanwan.sentinel.model.RouterProfile
import com.lanwan.sentinel.model.WanTelemetry

/**
 * Pure, deterministic Network Profile Auto-Discovery, Weighted Multi-Signal Hardware/ISP Scoring
 * & Router Scoping Engine (v2.1).
 *
 * Automatically creates & recalls the exact Network Profile for every physical place WITHOUT manual setup:
 *  - Layer 2 hardware anchors: Wi-Fi BSSID, Gateway ARP MAC
 *  - Physical Router/Modem anchors (works on Android 10–16 with GPS OFF!): TLS X.509 Cert SHA-256 thumbprint,
 *    Modem/Router Model + HTTP Title/Server + SSH Banner + SNMP sysDescr
 *  - ISP / Network anchors: ISP ASN (AS45899 VNPT / AS18403 FPT / AS7552 Viettel...), WAN Public IP & /16 pool,
 *    DNS Server signature, Wi-Fi SSID, Subnet CIDR & Gateway IP
 *  - Hard conflict vetoes guarantee two distinct physical places on 192.168.1.0/24 NEVER merge by accident,
 *    while returning home tomorrow after a dynamic ISP IP change STILL recalls the exact Home Profile!
 */
object NetworkContextManager {

    const val KEY_CELLULAR = "cellular|mobile"
    private const val MIN_MATCH_SCORE = 50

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
        if (isValidIpv4(clean)) {
            val b = PacketCodec.parseIpv4Bytes(clean) ?: return false
            val a = b[0].toInt() and 0xFF
            val c = b[1].toInt() and 0xFF
            if (a == 0 || (a == 100 && c in 64..127)) return false // Reject 0.0.0.0/8 and RFC 6598 CGNAT 100.64.0.0/10
            return !PacketCodec.isPrivateOrLanIp(clean)
        }
        val lower = clean.lowercase()
        if (!lower.contains(":") || lower.length !in 6..45 || !lower.all { it in "0123456789abcdef:" }) return false
        if (lower == "::" || lower == "::1" || lower.startsWith("fe80:") || lower.startsWith("fc") || lower.startsWith("fd") || lower.startsWith("ff")) return false
        return runCatching { java.net.InetAddress.getByName(clean) is java.net.Inet6Address }.getOrDefault(false)
    }

    fun extractWanIpPrefix16(publicIp: String): String {
        val clean = publicIp.trim()
        if (!isValidPublicWanIp(clean) || !isValidIpv4(clean)) return ""
        val parts = clean.split(".")
        return "${parts[0]}.${parts[1]}.0.0/16"
    }

    fun normalizeAsn(rawAsn: String): String {
        val clean = rawAsn.trim().uppercase()
        if (clean.isBlank() || clean == "—") return ""
        return Regex("""AS\d+""").find(clean)?.value ?: clean.take(24)
    }

    /**
     * Computes a deterministic identity key for the active network.
     * Incorporates hardware signature & WAN IP whenever Android hides SSID/BSSID/Gateway MAC.
     */
    fun computeNetworkKey(
        snapshot: LocalNetworkSnapshot,
        publicIp: String = "",
        gatewaySig: GatewayHardwareSignature? = null,
        ispAsn: String = ""
    ): String {
        if (!snapshot.isConnected) return ""
        val transport = snapshot.transportType.uppercase()
        val ssid = snapshot.wifiSsid.trim().lowercase()
        val bssid = snapshot.wifiBssid.trim().uppercase()
        val cidr = snapshot.subnetCidr.trim()
        val gw = snapshot.gatewayIp.trim()
        val gwMac = snapshot.gatewayMac.trim().uppercase()
        val dnsSig = buildDnsSignature(snapshot.dnsServers)
        val validWan = if (isValidPublicWanIp(publicIp)) publicIp.trim() else ""
        val certfp = gatewaySig?.tlsCertThumbprint.orEmpty().trim().lowercase()
        val hwSig = gatewaySig?.compositeHardwareId.orEmpty().trim()
        val asn = normalizeAsn(ispAsn)

        return when (transport) {
            "CELLULAR" -> KEY_CELLULAR
            "WI-FI" -> {
                if (ssid.isNotBlank() && ssid != "<unknown ssid>") {
                    "wifi|$ssid|${cidr.ifBlank { gw }}|$gw"
                } else {
                    val anchor = certfp.takeIf { it.isNotBlank() }?.let { "tls=$it" }
                        ?: bssid.takeIf { it.isNotBlank() }
                        ?: gwMac.takeIf { it.isNotBlank() && it != "00:00:00:00:00:00" }
                        ?: hwSig.takeIf { it.isNotBlank() }?.let { "hw=${it.take(48)}|$asn" }
                        ?: validWan.takeIf { it.isNotBlank() }?.let { "wan=$it" }
                        ?: dnsSig.takeIf { it.isNotBlank() }?.let { "dns=$it" }
                        ?: snapshot.interfaceName
                    "wifi-anon|$anchor|${cidr.ifBlank { gw }}|$gw"
                }
            }
            "ETHERNET" -> "eth|${cidr.ifBlank { gw }}|$gw|${gwMac.ifBlank { certfp.ifBlank { hwSig.take(32) } }}"
            else -> "${transport.lowercase()}|${cidr.ifBlank { gw }}|$gw"
        }
    }

    /**
     * True when the active Wi-Fi snapshot lacks strong Layer-2 identifiers (SSID, BSSID, Gateway MAC).
     */
    fun isAnonymousWifiSnapshot(snapshot: LocalNetworkSnapshot): Boolean {
        if (!snapshot.isConnected || !snapshot.transportType.equals("WI-FI", ignoreCase = true)) return false
        val hasSsid = snapshot.wifiSsid.isNotBlank() && !snapshot.wifiSsid.equals("<unknown ssid>", ignoreCase = true)
        val hasBssid = snapshot.wifiBssid.isNotBlank() && snapshot.wifiBssid != "02:00:00:00:00:00"
        val hasGwMac = snapshot.gatewayMac.isNotBlank() && snapshot.gatewayMac != "00:00:00:00:00:00"
        return !hasSsid && !hasBssid && !hasGwMac
    }

    /**
     * Weighted Multi-Signal Profile Matcher:
     * Scores every candidate [NetworkProfile] across Layer-2 MAC/BSSID, Router TLS Cert SHA-256,
     * Modem/Router Hardware Signature, Wi-Fi SSID, Subnet/Gateway, DNS, ISP ASN, and WAN IP/Pool.
     * Applies hard conflict vetoes so two physically different places NEVER collide.
     * Returns Int.MIN_VALUE on hard conflict veto, otherwise a score >= 0.
     */
    fun scoreProfileMatch(
        profile: NetworkProfile,
        snapshot: LocalNetworkSnapshot,
        wanPublicIp: String = "",
        ispAsn: String = "",
        gatewaySig: GatewayHardwareSignature? = null
    ): Int {
        if (!snapshot.isConnected || !profile.autoMatched) return Int.MIN_VALUE
        val transport = snapshot.transportType.uppercase()
        if (!profile.transportType.equals(transport, ignoreCase = true)) return Int.MIN_VALUE

        if (transport == "CELLULAR") return 100

        val ssid = snapshot.wifiSsid.trim()
        val bssid = snapshot.wifiBssid.trim().uppercase()
        val cidr = snapshot.subnetCidr.trim()
        val gw = snapshot.gatewayIp.trim()
        val gwMac = snapshot.gatewayMac.trim().uppercase().takeIf { it != "00:00:00:00:00:00" }.orEmpty()
        val dnsSig = buildDnsSignature(snapshot.dnsServers)
        val validWan = if (isValidPublicWanIp(wanPublicIp)) wanPublicIp.trim() else ""
        val wanPrefix = extractWanIpPrefix16(validWan)
        val normAsn = normalizeAsn(ispAsn)
        val profAsn = normalizeAsn(profile.ispAsn)
        val certFp = gatewaySig?.tlsCertThumbprint.orEmpty().trim().lowercase()
        val profCertFp = profile.gatewayCertThumbprint.trim().lowercase()
        val hwSig = gatewaySig?.compositeHardwareId.orEmpty().trim()
        val profHwSig = profile.gatewayHardwareSig.trim()
        val hwModel = gatewaySig?.modelHint.orEmpty().trim()
        val profModel = profile.gatewayModel.trim()

        // Strong Layer-2 & globally-unique hardware anchors
        val hasCertMatch = certFp.isNotBlank() && certFp == profCertFp
        val hasGwMacMatch = gwMac.isNotBlank() && gwMac.equals(profile.gatewayMac, ignoreCase = true)
        val hasBssidMatch = bssid.isNotBlank() && bssid.equals(profile.bssid, ignoreCase = true)
        val hasSsidMatch = ssid.isNotBlank() && !ssid.equals("<unknown ssid>", true) &&
            profile.ssid.isNotBlank() && profile.ssid.equals(ssid, ignoreCase = true)
        val hasStrongLayer2Match = hasSsidMatch && (hasBssidMatch || hasGwMacMatch)
        // Only globally unique hardware anchors qualify (NEVER generic HTTP/model hwSig!)
        val hasStrongHardwareMatch = hasCertMatch || hasGwMacMatch || hasBssidMatch

        // --- HARD CONFLICT VETOES (different physical networks MUST NEVER false-merge!) ---
        if (ssid.isNotBlank() && !ssid.equals("<unknown ssid>", true) &&
            profile.ssid.isNotBlank() && !profile.ssid.equals(ssid, ignoreCase = true)
        ) return Int.MIN_VALUE

        if (gwMac.isNotBlank() && profile.gatewayMac.isNotBlank() &&
            !profile.gatewayMac.equals(gwMac, ignoreCase = true)
        ) return Int.MIN_VALUE

        if (cidr.isNotBlank() && profile.subnetCidr.isNotBlank() && profile.subnetCidr != cidr) {
            return Int.MIN_VALUE
        }

        // When strong Layer-2 anchors (SSID + BSSID/gwMac) already match, cert renewal, transient SNMP hwSig drops,
        // or dual-WAN ASN failover apply a moderate penalty instead of hard-vetoing the user's Home profile!
        var softPenalty = 0
        if (certFp.isNotBlank() && profCertFp.isNotBlank() && certFp != profCertFp) {
            if (!hasStrongLayer2Match) return Int.MIN_VALUE
            softPenalty += 25
        }

        if (hwModel.isNotBlank() && profModel.isNotBlank() && !profModel.equals(hwModel, ignoreCase = true)) {
            if (!hasStrongLayer2Match) return Int.MIN_VALUE
            softPenalty += 20
        }

        if (hwSig.isNotBlank() && profHwSig.isNotBlank() && hwSig != profHwSig) {
            if (!hasStrongLayer2Match && !hasStrongHardwareMatch) {
                softPenalty += 25
            } else {
                softPenalty += 15
            }
        }

        if (normAsn.isNotBlank() && profAsn.isNotBlank() && normAsn != profAsn) {
            if (!hasStrongLayer2Match) return Int.MIN_VALUE
            softPenalty += 20
        }

        // Anonymous Wi-Fi with no unique cert/MAC/BSSID match: different WAN IP is a hard conflict!
        if (!hasStrongHardwareMatch && isAnonymousWifiSnapshot(snapshot) &&
            validWan.isNotBlank() && isValidPublicWanIp(profile.lastPublicIp) &&
            profile.lastPublicIp != validWan
        ) {
            return Int.MIN_VALUE
        }

        // --- POSITIVE WEIGHTED SCORING ---
        var score = 0
        if (hasCertMatch) score += 95
        if (hasBssidMatch) score += 90
        if (hasGwMacMatch) score += 85

        if (hasSsidMatch) score += 75
        if (hwSig.isNotBlank() && hwSig == profHwSig) score += 35
        else if (hwModel.isNotBlank() && profModel.equals(hwModel, ignoreCase = true)) score += 25

        val hasExactWanIpMatch = validWan.isNotBlank() && profile.lastPublicIp == validWan
        if (hasExactWanIpMatch) score += 55
        else if (wanPrefix.isNotBlank() && profile.wanIpPrefix == wanPrefix) score += 15

        if (normAsn.isNotBlank() && normAsn == profAsn) score += 20
        if (dnsSig.isNotBlank() && profile.dnsSignature == dnsSig) score += 10
        if (cidr.isNotBlank() && profile.subnetCidr == cidr && gw.isNotBlank() && profile.gatewayIp == gw) {
            score += 10
        }

        // Exact key bonus when no conflicts exist
        val liveKey = computeNetworkKey(snapshot, validWan, gatewaySig, normAsn)
        if (liveKey.isNotBlank() && profile.networkKey == liveKey) score += 15

        score = (score - softPenalty).coerceAtLeast(0)

        // Require at least ONE unique anchor (certFp, gwMac, bssid, exact publicIp, or explicit non-anonymous SSID)
        // so generic ISP+subnet defaults alone (ASN + DNS + CIDR/GW + generic modem model) CANNOT cross MIN_MATCH_SCORE!
        val hasUniqueAnchor = hasCertMatch || hasGwMacMatch || hasBssidMatch || hasSsidMatch || hasExactWanIpMatch
        if (!hasUniqueAnchor) {
            return minOf(score, MIN_MATCH_SCORE - 1).coerceAtLeast(0)
        }

        return score
    }

    /**
     * Finds the highest-scoring existing [NetworkProfile] matching the live connected network.
     * Returns null when no profile scores >= MIN_MATCH_SCORE (triggering clean Auto-Profile creation).
     */
    fun findBestProfileForNetwork(
        profiles: List<NetworkProfile>,
        snapshot: LocalNetworkSnapshot,
        wanPublicIp: String = "",
        ispAsn: String = "",
        gatewaySig: GatewayHardwareSignature? = null
    ): NetworkProfile? {
        if (!snapshot.isConnected || profiles.isEmpty()) return null
        return profiles
            .map { p -> p to scoreProfileMatch(p, snapshot, wanPublicIp, ispAsn, gatewaySig) }
            .filter { (_, score) -> score >= MIN_MATCH_SCORE }
            .maxWithOrNull(compareBy<Pair<NetworkProfile, Int>> { it.second }.thenBy { it.first.lastActiveAtMs })
            ?.first
    }

    /**
     * Generates a clean, friendly Vietnamese name automatically from observed SSID, Modem/Router Model & ISP.
     * Examples: "Wi-Fi Home_FPT • MikroTik RB4011", "VNPT iGate GW040 • VNPT", "Mạng Di động 4G/5G".
     */
    fun suggestProfileName(
        snapshot: LocalNetworkSnapshot,
        wan: WanTelemetry = WanTelemetry(),
        gatewaySig: GatewayHardwareSignature? = null
    ): String {
        if (!snapshot.isConnected) return "Hồ sơ Mạng mới"
        val ispShort = wan.isp.trim()
            .takeIf { it.isNotBlank() && it != "—" && !it.equals("Offline", true) }
            ?.split(" ", ",")?.take(2)?.joinToString(" ")?.take(18).orEmpty()
        val routerLabel = gatewaySig?.friendlyRouterLabel.orEmpty().take(24)

        return when (snapshot.transportType.uppercase()) {
            "CELLULAR" -> if (ispShort.isNotBlank()) "4G/5G $ispShort" else "Mạng Di động 4G/5G"
            "WI-FI" -> {
                val ssid = snapshot.wifiSsid.trim().takeIf { it.isNotBlank() && !it.equals("<unknown ssid>", true) }.orEmpty()
                val sub = snapshot.subnetCidr.ifBlank { snapshot.gatewayIp }
                when {
                    ssid.isNotBlank() && routerLabel.isNotBlank() -> "Wi-Fi $ssid ($routerLabel)"
                    ssid.isNotBlank() && ispShort.isNotBlank() -> "Wi-Fi $ssid ($ispShort)"
                    ssid.isNotBlank() -> "Wi-Fi $ssid"
                    routerLabel.isNotBlank() && ispShort.isNotBlank() -> "$routerLabel • $ispShort"
                    routerLabel.isNotBlank() -> "Wi-Fi $routerLabel"
                    ispShort.isNotBlank() && sub.isNotBlank() -> "Wi-Fi $ispShort ($sub)"
                    ispShort.isNotBlank() -> "Wi-Fi $ispShort"
                    sub.isNotBlank() -> "Wi-Fi ($sub)"
                    else -> "Wi-Fi mới"
                }
            }
            "ETHERNET" -> {
                val sub = snapshot.subnetCidr.ifBlank { snapshot.gatewayIp }
                when {
                    routerLabel.isNotBlank() -> "LAN $routerLabel"
                    sub.isNotBlank() -> "LAN Dây ($sub)"
                    else -> "Mạng LAN Dây"
                }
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

        if (activeProfileId.isNotBlank()) {
            routers.firstOrNull { it.networkProfileId == activeProfileId }?.let { return it }
        }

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

        if (gwMac.isNotBlank() && gwMac != "00:00:00:00:00:00") {
            eligible.firstOrNull { it.mac.equals(gwMac, ignoreCase = true) }?.let { return it }
        }
        // Do NOT match unbound legacy routers across unrelated networks by generic 192.168.1.1 when an active profile exists!
        if (activeProfileId.isNotBlank()) return null

        if (gwIp.isNotBlank()) {
            eligible.firstOrNull { extractHost(it.urlOrHost).equals(gwIp, ignoreCase = true) }?.let { return it }
        }
        if (localIp.isNotBlank()) {
            eligible.firstOrNull { r ->
                val host = extractHost(r.urlOrHost)
                isValidIpv4(host) && isSameSubnet(host, localIp, prefix)
            }?.let { return it }
        }
        return null
    }

    fun extractHost(urlOrHost: String): String {
        val cleaned = urlOrHost.trim()
            .replace(Regex("^[a-zA-Z][a-zA-Z0-9+.-]*://"), "")
            .substringBefore("/")
            .substringBefore("?")
            .substringBefore("#")
            .substringAfterLast("@")
            .trim()
        if (cleaned.startsWith("[")) {
            val close = cleaned.indexOf(']')
            return if (close > 1) cleaned.substring(1, close).trim() else cleaned.trim('[', ']')
        }
        // Bare IPv6 literal (contains 2+ colons)
        if (cleaned.count { it == ':' } >= 2) return cleaned
        return cleaned.substringBefore(":").trim()
    }

    fun isSameSubnet(ipA: String, ipB: String, prefixLength: Int): Boolean {
        if (!isValidIpv4(ipA) || !isValidIpv4(ipB)) return false
        return LocalNetworkInfoProvider.networkAddress(ipA, prefixLength) ==
            LocalNetworkInfoProvider.networkAddress(ipB, prefixLength)
    }

    fun isValidIpv4(host: String): Boolean = PacketCodec.parseIpv4Bytes(host) != null
}
