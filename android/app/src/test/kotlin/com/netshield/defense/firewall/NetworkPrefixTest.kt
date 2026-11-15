package com.netshield.defense.firewall

import java.net.InetAddress
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkPrefixTest {
    private fun ip(value: String) = InetAddress.getByName(value)

    @Test fun matchesIpv4SubnetWithoutMatchingOtherNetworks() {
        val subnet = NetworkPrefix(ip("192.168.4.27"), 24)
        assertTrue(subnet.contains(ip("192.168.4.99")))
        assertFalse(subnet.contains(ip("192.168.5.99")))
        assertFalse(subnet.contains(ip("8.8.8.8")))
    }

    @Test fun handlesPartialBytePrefix() {
        val subnet = NetworkPrefix(ip("172.16.20.1"), 20)
        assertTrue(subnet.contains(ip("172.16.31.255")))
        assertFalse(subnet.contains(ip("172.16.32.1")))
    }

    @Test fun matchesIpv6AndRejectsOtherAddressFamilies() {
        val subnet = NetworkPrefix(ip("fe80::1"), 64)
        assertTrue(subnet.contains(ip("fe80::1234")))
        assertFalse(subnet.contains(ip("fe80:0:0:1::1")))
        assertFalse(subnet.contains(ip("192.168.1.1")))
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsDefaultRoute() {
        NetworkPrefix(ip("0.0.0.0"), 0)
    }
}
