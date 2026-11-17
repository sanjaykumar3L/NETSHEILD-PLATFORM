package com.netshield.defense.firewall

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.Network
import android.net.NetworkCapabilities
import android.net.RouteInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import java.io.FileInputStream
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicLong

/**
 * Routes directly connected Wi-Fi prefixes to a local sink. No default route is
 * installed: internet traffic remains on the ordinary network. This service
 * does not inspect ARP, encrypt traffic, or log packet payloads.
 */
class LocalFirewallService : VpnService() {
    companion object {
        fun isEligibleRoute(prefix: IpPrefix, hasGateway: Boolean, type: Int): Boolean =
            !hasGateway && type == RouteInfo.RTN_UNICAST && prefix.prefixLength > 0 &&
                prefix.prefixLength < prefix.address.address.size * 8

        fun directlyConnectedPrefixes(routes: List<RouteInfo>): List<IpPrefix> =
            routes.filter { isEligibleRoute(it.destination, it.hasGateway(), it.type) }
                .map { it.destination }.distinct()

        const val STOP = "com.netshield.defense.FIREWALL_STOP"
        @Volatile var state = "Stopped"
        @Volatile var details = "Firewall is off."
        val blockedPackets = AtomicLong(0)
        @Volatile var lastDestination = ""
        @Volatile var lastBlockedAt = 0L
    }

    private var tunnel: ParcelFileDescriptor? = null
    private var wifi: Network? = null
    private var routeSignature = ""
    private var callback: ConnectivityManager.NetworkCallback? = null
    private var reader: Thread? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == STOP) {
            state = "Stopped"
            details = "Firewall stopped."
            stopSelf()
            return Service.START_NOT_STICKY
        }
        if (tunnel != null) return Service.START_NOT_STICKY

        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel("local_firewall", "Local network firewall", NotificationManager.IMPORTANCE_LOW))
        val notification = NotificationCompat.Builder(this, "local_firewall")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("NetShield local firewall")
            .setContentText("Blocking connections to selected Wi-Fi subnets")
            .setOngoing(true).build()
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(406, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(406, notification)
        }

        try {
            val cm = getSystemService(ConnectivityManager::class.java)
            val active = cm.activeNetwork ?: error("Connect to Wi-Fi first.")
            val caps = cm.getNetworkCapabilities(active) ?: error("Wi-Fi unavailable.")
            check(caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) { "Connect to Wi-Fi first." }
            val links = cm.getLinkProperties(active) ?: error("Wi-Fi routes unavailable.")
            val prefixes = directlyConnectedPrefixes(links.routes)
            check(prefixes.isNotEmpty()) { "No directly connected Wi-Fi subnet available." }

            // Gateway, DNS, and this device must remain reachable for connectivity.
            val exceptions = (links.routes.filter { it.hasGateway() }.mapNotNull { it.gateway } + links.dnsServers +
                links.linkAddresses.map { it.address }).distinct()
            val builder = Builder().setSession("NetShield local firewall").setBlocking(true)
                .addAddress("198.18.0.1", 32)
                .addAddress("fd00:6e65:7473::1", 128)
            prefixes.forEach { builder.addRoute(it) }
            exceptions.forEach { builder.excludeRoute(IpPrefix(it, it.address.size * 8)) }
            wifi = active
            routeSignature = signature(links.routes.map { it.toString() }, links.dnsServers.map { it.hostAddress ?: "" },
                links.linkAddresses.map { it.toString() })
            tunnel = builder.establish() ?: error("VPN permission was revoked.")
            blockedPackets.set(0)
            lastDestination = ""
            lastBlockedAt = 0
            state = "Active"
            details = "Blocking connections to Wi-Fi subnet addresses. Gateway, DNS and this device are excluded."

            callback = object : ConnectivityManager.NetworkCallback() {
                override fun onLost(network: Network) {
                    if (network == wifi) stopForChange()
                }
                override fun onLinkPropertiesChanged(network: Network, properties: android.net.LinkProperties) {
                    if (network == wifi && signature(properties.routes.map { it.toString() },
                            properties.dnsServers.map { it.hostAddress ?: "" },
                            properties.linkAddresses.map { it.toString() }) != routeSignature) stopForChange()
                }
            }.also {
                cm.registerNetworkCallback(android.net.NetworkRequest.Builder()
                    .addTransportType(NetworkCapabilities.TRANSPORT_WIFI).build(), it)
            }
            val fd = tunnel ?: error("Firewall interface unavailable.")
            reader = Thread {
                try {
                    val input = FileInputStream(fd.fileDescriptor)
                    val buffer = ByteArray(65535)
                    while (!Thread.currentThread().isInterrupted) {
                        val count = input.read(buffer)
                        if (count <= 0) break
                        val version = (buffer[0].toInt() and 0xff) shr 4
                        val address = when {
                            version == 4 && count >= 20 -> buffer.copyOfRange(16, 20)
                            version == 6 && count >= 40 -> buffer.copyOfRange(24, 40)
                            else -> null
                        }
                        if (address != null) {
                            lastDestination = InetAddress.getByAddress(address).hostAddress ?: ""
                            lastBlockedAt = System.currentTimeMillis()
                            blockedPackets.incrementAndGet()
                        }
                    }
                } catch (_: Exception) {
                    // Closing the interface during shutdown interrupts reads.
                } finally {
                    if (state == "Active") {
                        state = "Stopped"
                        details = "Firewall packet reader stopped."
                        stopSelf()
                    }
                }
            }.also { it.start() }
        } catch (e: Exception) {
            state = "Unavailable"
            details = e.message ?: "Could not start the firewall."
            stopSelf()
        }
        return Service.START_NOT_STICKY
    }

    private fun signature(routes: List<String>, dns: List<String>, addresses: List<String>): String =
        listOf(routes.sorted(), dns.sorted(), addresses.sorted()).toString()

    private fun stopForChange() {
        state = "Stopped"
        details = "Wi-Fi connection changed. Restart the firewall to protect the new subnet."
        stopSelf()
    }

    override fun onRevoke() {
        state = "Stopped"
        details = "VPN permission was revoked or another VPN was started."
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        val cm = getSystemService(ConnectivityManager::class.java)
        callback?.let { try { cm.unregisterNetworkCallback(it) } catch (_: Exception) {} }
        callback = null
        try { tunnel?.close() } catch (_: Exception) {}
        tunnel = null
        reader?.interrupt()
        reader = null
        if (state == "Active") {
            state = "Stopped"
            details = "Firewall stopped."
        }
        super.onDestroy()
    }
}
