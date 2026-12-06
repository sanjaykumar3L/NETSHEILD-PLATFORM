package com.netshield.defense.dns

import com.netshield.defense.verdict.DetectorStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test
import java.net.InetAddress

class DnsIntegrityCheckerTest {

    @Test
    fun bothPublicDisjoint_returnsClear() {
        // Disjoint public IP addresses (e.g. Cloudflare edge 104.16.132.229 vs Cloudflare anycast resolver 1.1.1.1)
        val localAddresses = listOf(InetAddress.getByName("104.16.132.229"))
        val dohIps = listOf("1.1.1.1")

        val result = DnsIntegrityChecker.evaluateDnsResult("cloudflare.com", localAddresses, dohIps)

        assertEquals("DnsIntegrity", result.detectorName)
        assertEquals(DetectorStatus.CLEAR, result.status)
        assertNotEquals(DetectorStatus.CONFIRMED, result.status)
        assertNotEquals(DetectorStatus.LIKELY, result.status)
    }

    @Test
    fun localBogonDohPublic_returnsConfirmed() {
        // Local DNS returns private bogon IP (RFC 1918 192.168.1.1) while DoH returns public IP
        val localAddresses = listOf(InetAddress.getByName("192.168.1.1"))
        val dohIps = listOf("104.16.132.229")

        val result = DnsIntegrityChecker.evaluateDnsResult("cloudflare.com", localAddresses, dohIps)

        assertEquals("DnsIntegrity", result.detectorName)
        assertEquals(DetectorStatus.CONFIRMED, result.status)
        assertNotEquals(DetectorStatus.CLEAR, result.status)
        assertNotEquals(DetectorStatus.LIKELY, result.status)
    }

    @Test
    fun localPublicDohBogon_returnsLikely() {
        // Local DNS returns valid public IP while DoH returns private bogon IP (possible captive portal / DoH interception)
        val localAddresses = listOf(InetAddress.getByName("104.16.132.229"))
        val dohIps = listOf("192.168.1.1")

        val result = DnsIntegrityChecker.evaluateDnsResult("cloudflare.com", localAddresses, dohIps)

        assertEquals("DnsIntegrity", result.detectorName)
        assertEquals(DetectorStatus.LIKELY, result.status)
        assertNotEquals(DetectorStatus.CONFIRMED, result.status)
        assertNotEquals(DetectorStatus.CLEAR, result.status)
    }

    @Test
    fun bothBogonOverlapping_returnsLikely() {
        // Both local and DoH return an overlapping private bogon IP (RFC 1918 192.168.1.1)
        // A non-public reference cannot confirm local hijacking.
        val localAddresses = listOf(InetAddress.getByName("192.168.1.1"))
        val dohIps = listOf("192.168.1.1")

        val result = DnsIntegrityChecker.evaluateDnsResult("cloudflare.com", localAddresses, dohIps)

        assertEquals("DnsIntegrity", result.detectorName)
        assertEquals(DetectorStatus.LIKELY, result.status)
        assertNotEquals(DetectorStatus.CLEAR, result.status)
        assertNotEquals(DetectorStatus.CONFIRMED, result.status)
    }

    @Test
    fun testEvaluateDnsResult_cgnat_returnsLikely() {
        // Local DNS returns RFC 6598 Carrier-Grade NAT (100.64.0.0/10) while DoH returns public IP
        val localAddresses = listOf(InetAddress.getByName("100.64.0.1"))
        val dohIps = listOf("104.16.132.229")

        val result = DnsIntegrityChecker.evaluateDnsResult("cloudflare.com", localAddresses, dohIps)

        assertEquals("DnsIntegrity", result.detectorName)
        assertEquals(DetectorStatus.LIKELY, result.status)
        assertNotEquals(DetectorStatus.CONFIRMED, result.status)
        assertNotEquals(DetectorStatus.CLEAR, result.status)
    }
    @Test
    fun missingSecondResolverCannotVerifyLocalAnswers() {
        val local = listOf(InetAddress.getByName("192.168.1.1"))
        val publicAnswers = listOf("104.16.132.229")
        assertEquals(DetectorStatus.COULD_NOT_RUN,
            DnsIntegrityChecker.evaluateResolverResponses("cloudflare.com", local, listOf(publicAnswers, emptyList())).status)
        assertEquals(DetectorStatus.CONFIRMED,
            DnsIntegrityChecker.evaluateResolverResponses("cloudflare.com", local, listOf(publicAnswers, publicAnswers)).status)
    }

}

