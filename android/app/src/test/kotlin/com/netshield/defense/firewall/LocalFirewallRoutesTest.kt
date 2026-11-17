package com.netshield.defense.firewall

import android.net.IpPrefix
import android.net.RouteInfo
import java.net.InetAddress
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class LocalFirewallRoutesTest {
    @Test fun directlyConnectedSubnetIsEligible() {
        val subnet = IpPrefix(InetAddress.getByName("192.168.137.0"), 24)
        assertTrue(LocalFirewallService.isEligibleRoute(subnet, false, RouteInfo.RTN_UNICAST))
        assertFalse(LocalFirewallService.isEligibleRoute(subnet, true, RouteInfo.RTN_UNICAST))
        assertFalse(LocalFirewallService.isEligibleRoute(subnet, false, RouteInfo.RTN_UNREACHABLE))
        assertFalse(LocalFirewallService.isEligibleRoute(
            IpPrefix(InetAddress.getByName("0.0.0.0"), 0), false, RouteInfo.RTN_UNICAST))
        assertFalse(LocalFirewallService.isEligibleRoute(
            IpPrefix(InetAddress.getByName("192.168.137.87"), 32), false, RouteInfo.RTN_UNICAST))
    }
}
