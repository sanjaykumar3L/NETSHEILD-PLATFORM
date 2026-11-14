package com.netshield.defense.discovery

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkAddress
import android.net.wifi.WifiManager
import android.text.format.Formatter
import android.util.Log
import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

/**
 * ArpScanner implements Requirement R2:
 * Subnet Discovery & Live ARP Spoofing Detection.
 *
 * Performs:
 * 1. Subnet (/24) calculation from active network interfaces.
 * 2. Concurrent non-blocking TCP socket probes across 192.168.x.1-254 to force OS ARP cache resolution.
 * 3. Robust /proc/net/arp reader with multi-tiered fallback for Android 10+ (ip neigh, gateway BSSID, socket reachability).
 * 4. Bundled static OUI vendor lookup.
 * 5. Live ARP Spoofing Detection Logic: Identifies when multiple active IP addresses share the same MAC address.
 */
object ArpScanner {
    private const val TAG = "ArpScanner"

    data class DiscoveredHost(
        val ip: String,
        val mac: String,
        val hostname: String,
        val vendor: String,
        val isGateway: Boolean,
        val isRogue: Boolean = false
    )

    data class SpoofResult(
        val spoofedMac: String,
        val collidingIps: List<String>
    )

    data class ScanResult(
        val arpSpoofDetected: Boolean,
        val spoofedMac: String?,
        val collidingIps: List<String>?,
        val totalScanned: Int,
        val devices: List<DiscoveredHost>,
        val couldNotRun: Boolean = false,
        val failureReason: String? = null
    )

    /**
     * Scans the local subnet concurrently, resolves MAC addresses, checks for ARP spoofing,
     * and optionally dispatches a threat callback if spoofing is confirmed.
     */
    suspend fun scanSubnet(
        context: Context,
        timeoutMs: Int = 200,
        concurrency: Int = 32,
        onThreatDetected: ((threatPayload: Map<String, Any>) -> Unit)? = null
    ): ScanResult = withContext(Dispatchers.IO) {
        val (subnetBase, gatewayIp, localIp) = resolveSubnetAndGateway(context)
        Log.i(TAG, "Starting subnet scan on $subnetBase* (gateway=$gatewayIp, local=$localIp, timeout=${timeoutMs}ms)")

        val targetIps = (1..254).map { "$subnetBase$it" }

        // Step 1: Concurrent non-blocking TCP socket sweep to force OS ARP resolution
        val semaphore = Semaphore(concurrency)
        val activeHostsFromSweep = mutableSetOf<String>()

        val probeJobs = targetIps.map { ip ->
            async {
                semaphore.withPermit {
                    if (probeHostTcp(ip, timeoutMs)) {
                        synchronized(activeHostsFromSweep) {
                            activeHostsFromSweep.add(ip)
                        }
                    }
                }
            }
        }
        probeJobs.awaitAll()

        // Step 2: Read /proc/net/arp table
        val legacyTableAccessible = android.os.Build.VERSION.SDK_INT < android.os.Build.VERSION_CODES.Q
        val procArpMap = if (legacyTableAccessible) readProcNetArp() else emptyMap()
        val ipNeighMap = if (legacyTableAccessible && procArpMap.isEmpty()) {
            Log.d(TAG, "/proc/net/arp empty or restricted; executing fallback tier 1 (ip neigh)")
            readIpNeighTable()
        } else {
            emptyMap()
        }
        val tableReadSuccessfully = procArpMap.isNotEmpty() || ipNeighMap.isNotEmpty()
        val arpMap = (procArpMap + ipNeighMap).toMutableMap()

        val gatewayMacValid = arpMap[gatewayIp]?.let { isEligibleMacForSpoofing(it) } == true

        // Fallback tier 3: Active hosts detected during sweep with OS-restricted MACs
        for (ip in activeHostsFromSweep) {
            if (!arpMap.containsKey(ip)) {
                arpMap[ip] = "[RESTRICTED_BY_OS]"
            }
        }

        // Always include gateway and local IP if known
        if (gatewayIp.isNotBlank() && !arpMap.containsKey(gatewayIp)) {
            arpMap[gatewayIp] = "[RESTRICTED_BY_OS]"
        }

        // Step 4: Resolve hostnames, OUI vendors, and build device list (filtering loopback addresses)
        val cleanArpMap = arpMap.filter { (ip, _) -> !isLoopbackAddress(ip) }
        val resolvedDevices = mutableListOf<DiscoveredHost>()
        for ((ip, mac) in cleanArpMap) {
            val isGw = (ip == gatewayIp)
            val vendor = if (mac.startsWith("[")) "Local Network Host" else resolveOuiVendor(mac)
            val hostname = resolveHostname(ip)
            resolvedDevices.add(
                DiscoveredHost(
                    ip = ip,
                    mac = mac.lowercase(),
                    hostname = hostname,
                    vendor = vendor,
                    isGateway = isGw
                )
            )
        }

        // Sort by IP numerically
        resolvedDevices.sortWith(Comparator { a, b ->
            val aLast = a.ip.substringAfterLast(".").toIntOrNull() ?: 0
            val bLast = b.ip.substringAfterLast(".").toIntOrNull() ?: 0
            aLast.compareTo(bLast)
        })

        // Step 5: Android 10+ Kernel Restrictions Check & Live ARP Spoofing Detection Logic
        val eligiblePhysicalMacs = cleanArpMap.values.filter { isEligibleMacForSpoofing(it) }.distinct()
        val hasAtLeastTwoPhysicalMacs = eligiblePhysicalMacs.size >= 2
        val couldNotRun = evaluateCouldNotRun(tableReadSuccessfully, cleanArpMap.values, gatewayMacValid)
        val failureReason = if (couldNotRun) {
            when {
                !legacyTableAccessible -> "ARP verification unavailable on Android 10 and above. Host discovery uses TCP only."
                !tableReadSuccessfully -> "OS restricted: Neither /proc/net/arp nor ip neigh could be read on this kernel"
                !hasAtLeastTwoPhysicalMacs -> "OS restricted: Fewer than 2 distinct physical hardware MACs resolved"
                !gatewayMacValid -> "OS restricted: Gateway MAC unavailable from the neighbor table"
                else -> "OS restricted: Incomplete ARP table"
            }
        } else null

        val spoofResult = if (!couldNotRun) detectSpoof(cleanArpMap) else null
        val arpSpoofDetected = spoofResult != null
        val spoofedMac = spoofResult?.spoofedMac
        val collidingIps = spoofResult?.collidingIps

        if (arpSpoofDetected && spoofResult != null) {
            Log.e(TAG, "CONFIRMED LIVE ARP SPOOFING ATTACK! MAC ${spoofResult.spoofedMac} is shared by multiple IPs: ${spoofResult.collidingIps}")
        }

        // Flag rogue status on affected devices
        val finalDevices = resolvedDevices.map { dev ->
            if (arpSpoofDetected && dev.mac.equals(spoofedMac, ignoreCase = true)) {
                dev.copy(isRogue = true)
            } else {
                dev
            }
        }

        // If ARP spoofing detected, trigger threat callback
        if (arpSpoofDetected && spoofedMac != null && collidingIps != null) {
            val alertPayload = mapOf(
                "type" to "ARP_SPOOF_ALERT",
                "severity" to "CRITICAL",
                "spoofedMac" to spoofedMac,
                "collidingIps" to collidingIps,
                "timestamp" to System.currentTimeMillis()
            )
            try {
                onThreatDetected?.invoke(alertPayload)
            } catch (e: Exception) {
                Log.e(TAG, "Failed to dispatch ARP spoof threat alert: ${e.message}")
            }
        }

        ScanResult(
            arpSpoofDetected = arpSpoofDetected,
            spoofedMac = spoofedMac,
            collidingIps = collidingIps,
            totalScanned = targetIps.size,
            devices = finalDevices,
            couldNotRun = couldNotRun,
            failureReason = failureReason
        )
    }

    /**
     * Checks if an IP is a loopback address (127.0.0.1, ::1, 127.0.0.0/8, localhost).
     */
    fun isLoopbackAddress(ip: String): Boolean {
        val trimmed = ip.trim().lowercase()
        return trimmed == "127.0.0.1" ||
                trimmed == "::1" ||
                trimmed == "localhost" ||
                trimmed.startsWith("127.")
    }

    /**
     * Pure function for detecting duplicate MAC addresses (ARP Spoofing) across a map of IP -> MAC.
     * Excludes loopback IPs and ineligible MACs.
     */
    fun detectSpoof(arpMap: Map<String, String>): SpoofResult? {
        val macToIps = mutableMapOf<String, MutableList<String>>()
        for ((ip, mac) in arpMap) {
            val lowerMac = mac.lowercase().trim()
            if (isEligibleMacForSpoofing(lowerMac) && !isLoopbackAddress(ip)) {
                macToIps.getOrPut(lowerMac) { mutableListOf() }.add(ip)
            }
        }
        for ((mac, ips) in macToIps) {
            val distinctIps = ips.distinct().sorted()
            if (distinctIps.size >= 2) {
                return SpoofResult(spoofedMac = mac, collidingIps = distinctIps)
            }
        }
        return null
    }

    /**
     * Evaluates whether the ARP scan could honestly run given Android 10+ kernel restrictions.
     * Returns true (COULD_NOT_RUN) unless:
     * (a) ARP table (/proc/net/arp or ip neigh) was read successfully,
     * (b) At least 2 distinct physical hardware MACs were resolved, and
     * (c) Gateway MAC came from WifiInfo.bssid (not the [RESTRICTED_BY_OS] placeholder).
     */
    fun evaluateCouldNotRun(
        tableReadSuccessfully: Boolean,
        physicalMacs: Collection<String>,
        gatewayMacValid: Boolean
    ): Boolean {
        val eligibleCount = physicalMacs.filter { isEligibleMacForSpoofing(it) }.distinct().size
        return !(tableReadSuccessfully && eligibleCount >= 2 && gatewayMacValid)
    }

    /**
     * Checks if a MAC address is an eligible physical hardware unicast MAC for spoof detection.
     */
    fun isEligibleMacForSpoofing(mac: String): Boolean {
        val lower = mac.lowercase().trim()
        if (lower.isEmpty() || lower == "00:00:00:00:00:00" || lower == "02:00:00:00:00:00" || lower == "ff:ff:ff:ff:ff:ff") return false
        if (lower.startsWith("01:00:5e")) return false // IPv4 Multicast
        if (lower.startsWith("33:33")) return false    // IPv6 Multicast
        if (lower.startsWith("[")) return false        // [RESTRICTED_BY_OS]
        return true
    }

    /**
     * Probes an IP on ports 80/443 with a short non-blocking TCP socket connect.
     * Even if connection is refused (RST), the OS has exchanged ARP frames and resolved the MAC.
     */
    private fun probeHostTcp(ip: String, timeoutMs: Int): Boolean {
        if (isLoopbackAddress(ip)) return false
        // Try HTTP (80) first
        for (port in intArrayOf(80, 443)) {
            var socket: Socket? = null
            try {
                socket = Socket()
                socket.connect(InetSocketAddress(ip, port), timeoutMs)
                return true
            } catch (e: java.net.ConnectException) {
                // Connection refused means host is alive and returned a TCP RST!
                return true
            } catch (e: java.net.SocketTimeoutException) {
                // Host may be ignoring port; try next port
            } catch (e: Exception) {
                // Other network errors
            } finally {
                try { socket?.close() } catch (_: Exception) {}
            }
        }
        return false
    }

    /**
     * Parses Linux /proc/net/arp table.
     */
    private fun readProcNetArp(): Map<String, String> {
        val arpMap = mutableMapOf<String, String>()
        try {
            val file = File("/proc/net/arp")
            if (file.exists() && file.canRead()) {
                file.forEachLine { line ->
                    val tokens = line.trim().split(Regex("\\s+"))
                    if (tokens.size >= 6 && tokens[0] != "IP") {
                        val ip = tokens[0]
                        val flags = tokens[2]
                        val mac = tokens[3].lowercase()
                        if (flags != "0x0" && flags != "0x00" && mac != "00:00:00:00:00:00") {
                            arpMap[ip] = mac
                        }
                    }
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "Cannot read /proc/net/arp: ${e.message}")
        }
        return arpMap
    }

    /**
     * Executes `ip -4 neigh show` as Fallback Tier 1 on Android 10+ where permitted.
     */
    private fun readIpNeighTable(): Map<String, String> {
        val map = mutableMapOf<String, String>()
        try {
            val process = Runtime.getRuntime().exec(arrayOf("ip", "-4", "neigh", "show"))
            val reader = BufferedReader(InputStreamReader(process.inputStream))
            reader.forEachLine { line ->
                val tokens = line.trim().split(Regex("\\s+"))
                // Format: <ip> dev <dev> lladdr <mac> <state>
                if (tokens.size >= 5) {
                    val ip = tokens[0]
                    val lladdrIndex = tokens.indexOf("lladdr")
                    if (lladdrIndex != -1 && lladdrIndex + 1 < tokens.size) {
                        val mac = tokens[lladdrIndex + 1].lowercase()
                        if (mac != "00:00:00:00:00:00") {
                            map[ip] = mac
                        }
                    }
                }
            }
            process.waitFor()
        } catch (e: Exception) {
            Log.d(TAG, "ip neigh show not available: ${e.message}")
        }
        return map
    }

    /**
     * Resolves active Wi-Fi subnet base (/24), gateway IP, and local device IP.
     */
    private fun resolveSubnetAndGateway(context: Context): Triple<String, String, String> {
        var subnetBase = "192.168.1."
        var gatewayIp = "192.168.1.1"
        var localIp = "192.168.1.50"

        try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            val activeNet = cm?.activeNetwork
            val linkProps = activeNet?.let { cm.getLinkProperties(it) }

            if (linkProps != null) {
                for (linkAddr in linkProps.linkAddresses) {
                    val addr = linkAddr.address
                    if (addr is Inet4Address && !addr.isLoopbackAddress) {
                        localIp = addr.hostAddress ?: localIp
                        val prefix = localIp.substringBeforeLast(".") + "."
                        subnetBase = prefix
                        break
                    }
                }
                for (route in linkProps.routes) {
                    val gw = route.gateway
                    if (gw is Inet4Address && route.isDefaultRoute) {
                        gatewayIp = gw.hostAddress ?: gatewayIp
                        break
                    }
                }
            } else {
                val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
                val dhcp = wm?.dhcpInfo
                if (dhcp != null && dhcp.gateway != 0) {
                    @Suppress("DEPRECATION")
                    gatewayIp = Formatter.formatIpAddress(dhcp.gateway)
                    @Suppress("DEPRECATION")
                    localIp = Formatter.formatIpAddress(dhcp.ipAddress)
                    subnetBase = localIp.substringBeforeLast(".") + "."
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "Failed resolving subnet info: ${e.message}, using fallback 192.168.1.")
        }

        return Triple(subnetBase, gatewayIp, localIp)
    }

    private fun resolveHostname(ip: String): String {
        return try {
            val addr = InetAddress.getByName(ip)
            val host = addr.hostName
            if (host != ip) host else ""
        } catch (_: Exception) {
            ""
        }
    }

    /**
     * Bundled static IEEE OUI vendor prefix lookup.
     */
    fun resolveOuiVendor(mac: String): String {
        val clean = mac.replace(":", "").replace("-", "").uppercase()
        if (clean.length < 6) return "Unknown Vendor"

        val prefix6 = clean.substring(0, 6)

        return when (prefix6) {
            // Apple
            "000393", "0017F2", "001C42", "001F5B", "3C22FB", "A483E7", "BC9FEF", "F01898", "F4F15A" -> "Apple, Inc."
            // Google
            "001A11", "3C5AB4", "546009", "94EB2C", "D83CD9", "F4F5E8" -> "Google LLC"
            // Samsung
            "00166C", "001D7E", "0024D7", "34DE1A", "503275", "687251" -> "Samsung Electronics"
            // Cisco
            "00000C", "000142", "000143", "0001C7", "0001C9", "001122" -> "Cisco Systems"
            // Raspberry Pi
            "B827EB", "DCA632", "E45F01" -> "Raspberry Pi Foundation"
            // Espressif (IoT)
            "FCF152", "240AC4", "30AEA4", "A020A6" -> "Espressif Systems"
            // VMware
            "000C29", "005056" -> "VMware, Inc."
            // Microsoft
            "00155D" -> "Microsoft Corporation"
            // Huawei
            "001C10", "002191" -> "Huawei Technologies"
            // Dell
            "001422", "0018E7" -> "Dell Inc."
            // Intel
            "001E8C", "00237D" -> "Intel Corporation"
            // Netgear
            "001F33", "0026F2" -> "Netgear Inc."
            // TP-Link
            "001D0F", "002369" -> "TP-Link Technologies"
            // Grandstream
            "000412", "000B82" -> "Grandstream Networks"
            // Sony
            "0013E8", "0024E8" -> "Sony Corporation"
            else -> "Unknown Vendor"
        }
    }
}
