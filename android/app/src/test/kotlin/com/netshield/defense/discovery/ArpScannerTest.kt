package com.netshield.defense.discovery

import com.netshield.defense.canary.PortCanaryServer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class ArpScannerTest {

    @Test
    fun testDetectSpoof_positiveCollision_returnsSpoofResult() {
        val arpMap = mapOf(
            "192.168.1.1" to "aa:bb:cc:dd:ee:ff",
            "192.168.1.50" to "aa:bb:cc:dd:ee:ff"
        )
        val result = ArpScanner.detectSpoof(arpMap)
        assertNotNull("detectSpoof should return SpoofResult when 2 IPs share the same MAC", result)
        assertEquals("aa:bb:cc:dd:ee:ff", result?.spoofedMac)
        assertEquals(listOf("192.168.1.1", "192.168.1.50"), result?.collidingIps?.sorted())
    }

    @Test
    fun testDetectSpoof_threeCollidingIps_returnsAll() {
        val arpMap = mapOf(
            "192.168.1.1" to "aa:bb:cc:dd:ee:ff",
            "192.168.1.50" to "aa:bb:cc:dd:ee:ff",
            "192.168.1.51" to "aa:bb:cc:dd:ee:ff"
        )
        val result = ArpScanner.detectSpoof(arpMap)
        assertNotNull("detectSpoof must detect collision across 3 hosts", result)
        assertEquals(3, result?.collidingIps?.size)
        assertTrue(result?.collidingIps?.containsAll(listOf("192.168.1.1", "192.168.1.50", "192.168.1.51")) == true)
    }

    @Test
    fun testDetectSpoof_negativeDisjointMacs_returnsNull() {
        val arpMap = mapOf(
            "192.168.1.1" to "aa:bb:cc:dd:ee:ff",
            "192.168.1.50" to "11:22:33:44:55:66"
        )
        val result = ArpScanner.detectSpoof(arpMap)
        assertNull("detectSpoof must return null when all devices have distinct MACs", result)
    }

    @Test
    fun testEvaluateCouldNotRun_rules() {
        // Case 1: Gateway MAC is invalid / placeholder -> couldNotRun must be true
        assertTrue(
            "Gateway placeholder MAC must trigger couldNotRun = true",
            ArpScanner.evaluateCouldNotRun(
                tableReadSuccessfully = true,
                physicalMacs = listOf("aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"),
                gatewayMacValid = false
            )
        )

        // Case 2: Table read failed -> couldNotRun must be true
        assertTrue(
            "Unreadable ARP table must trigger couldNotRun = true",
            ArpScanner.evaluateCouldNotRun(
                tableReadSuccessfully = false,
                physicalMacs = listOf("aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"),
                gatewayMacValid = true
            )
        )

        // Case 3: Fewer than 2 distinct physical MACs resolved -> couldNotRun must be true
        assertTrue(
            "Fewer than 2 physical MACs must trigger couldNotRun = true",
            ArpScanner.evaluateCouldNotRun(
                tableReadSuccessfully = true,
                physicalMacs = listOf("aa:bb:cc:dd:ee:01"),
                gatewayMacValid = true
            )
        )

        // Case 4: All 3 requirements satisfied -> couldNotRun must be false
        assertFalse(
            "All conditions satisfied must yield couldNotRun = false",
            ArpScanner.evaluateCouldNotRun(
                tableReadSuccessfully = true,
                physicalMacs = listOf("aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"),
                gatewayMacValid = true
            )
        )
    }

    @Test
    fun testHandleIncomingProbeAddress_pureCompanionFiltering() {
        val threats = mutableListOf<Map<String, Any>>()

        // Negative control: loopback IP returns false, callback does not fire
        val loopbackResult = PortCanaryServer.handleIncomingProbeAddress("127.0.0.1", 1234, 8080) {
            threats.add(it)
        }
        assertFalse("handleIncomingProbeAddress must return false for 127.0.0.1", loopbackResult)
        assertTrue("Callback must not fire for 127.0.0.1", threats.isEmpty())

        // Positive control: non-loopback IP returns true, callback fires
        val externalResult = PortCanaryServer.handleIncomingProbeAddress("192.168.1.50", 12345, 8080) {
            threats.add(it)
        }
        assertTrue("handleIncomingProbeAddress must return true for 192.168.1.50", externalResult)
        assertEquals(1, threats.size)
        assertEquals("192.168.1.50", threats[0]["attackerIp"])
        assertEquals("PORT_CANARY_PROBE", threats[0]["type"])
    }

    @Test
    fun testPortCanaryServer_loopbackBehavior_emitsNoThreat() {
        val threats = CopyOnWriteArrayList<Map<String, Any>>()
        val threatLatch = CountDownLatch(1)
        val canary = PortCanaryServer { threat ->
            threats.add(threat)
            threatLatch.countDown()
        }

        // Start canary on port 0 (ephemeral OS port)
        val status = canary.start(0)
        assertEquals("LISTENING", status["status"])
        assertEquals(true, status["isRunning"])
        val port = canary.getLocalPort()
        assertTrue("Port must be > 0", port > 0)

        // Real socket connect from loopback 127.0.0.1 and close immediately
        Socket("127.0.0.1", port).use { socket ->
            // Connected and closed
        }

        // Await on latch: should timeout because loopback probe is ignored
        val threatEmittedOnLoopback = threatLatch.await(500, TimeUnit.MILLISECONDS)
        assertFalse("PortCanaryServer must not emit threat events for loopback socket connect", threatEmittedOnLoopback)
        assertEquals(0, threats.size)
        assertEquals(1L, threatLatch.count)

        canary.stop()
    }
}

