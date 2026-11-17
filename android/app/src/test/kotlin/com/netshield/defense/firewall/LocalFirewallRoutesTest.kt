package com.netshield.defense.firewall

import android.net.IpPrefix
import android.net.RouteInfo
import java.net.InetAddress
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class LocalFirewallRoutesTest {
    @Test fun directlyConnectedRoutesExcludeGatewayDefaultAndHostRoutes() {
        val network = IpPrefix("192.168.137.0/24")
        val direct = RouteInfo(network, null, "wlan0")
        val remote = RouteInfo(IpPrefix("10.0.0.0/8"), InetAddress.getByName("192.168.137.1"), "wlan0")
        val defaultRoute = RouteInfo(IpPrefix("0.0.0.0/0"), InetAddress.getByName("192.168.137.1"), "wlan0")
        val host = RouteInfo(IpPrefix("192.168.137.87/32"), null, "wlan0")
        assertEquals(listOf(network), LocalFirewallService.directlyConnectedPrefixes(listOf(direct, remote, defaultRoute, host)))
    }
}
