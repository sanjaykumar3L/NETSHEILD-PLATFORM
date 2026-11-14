package com.netshield.defense.service

import com.netshield.defense.verdict.DetectorResult
import com.netshield.defense.verdict.DetectorStatus
import com.netshield.defense.verdict.NetworkVerdict
import com.netshield.defense.verdict.TieredVerdictEngine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class DetectorSweepCoordinatorTest {

    @Test
    fun testEvaluateBadSsl_userCaDetected_returnsLikely() {
        val probeResults = listOf(
            mapOf<String, Any?>(
                "endpoint" to "https://self-signed.badssl.com",
                "isSecure" to true,
                "couldNotRun" to false
            )
        )

        val result = DetectorSweepCoordinator.evaluateBadSsl(
            userCaFound = true,
            userCaDetails = "User-installed CA 'user:mitmproxy.crt' present",
            probeResults = probeResults
        )

        assertEquals("BadSslProber", result.detectorName)
        assertEquals(DetectorStatus.LIKELY, result.status)
        assertNotEquals(DetectorStatus.CLEAR, result.status)
        assertNotEquals(DetectorStatus.CONFIRMED, result.status)
    }

    @Test
    fun testEvaluateBadSsl_networkTimeout_returnsCouldNotRun() {
        val probeResults = listOf(
            mapOf<String, Any?>(
                "endpoint" to "https://self-signed.badssl.com",
                "isSecure" to false,
                "couldNotRun" to true,
                "details" to "SocketTimeoutException: Connect timed out"
            )
        )

        val result = DetectorSweepCoordinator.evaluateBadSsl(
            userCaFound = false,
            probeResults = probeResults
        )

        assertEquals("BadSslProber", result.detectorName)
        assertEquals(DetectorStatus.COULD_NOT_RUN, result.status)
        assertNotEquals(DetectorStatus.CLEAR, result.status)
        assertNotEquals(DetectorStatus.LIKELY, result.status)
        assertNotEquals(DetectorStatus.CONFIRMED, result.status)
    }

    @Test
    fun testEvaluateBadSsl_mitmDetectedInProbeResults_returnsConfirmed() {
        val probeResults = listOf(
            mapOf<String, Any?>(
                "endpoint" to "https://self-signed.badssl.com",
                "isSecure" to false,
                "mitmDetected" to true,
                "couldNotRun" to false
            )
        )

        val result = DetectorSweepCoordinator.evaluateBadSsl(
            userCaFound = false,
            probeResults = probeResults,
            rogueCaFound = false
        )

        assertEquals("BadSslProber", result.detectorName)
        assertEquals(DetectorStatus.CONFIRMED, result.status)
        assertNotEquals(DetectorStatus.COULD_NOT_RUN, result.status)
        assertNotEquals(DetectorStatus.CLEAR, result.status)
    }

    @Test
    fun testEvaluateBadSsl_mitmDetectedWithIsSecureTrue_returnsConfirmedNotClear() {
        // Rework 2: mitmDetected branch is prioritized above all { isSecure == true }
        val probeResults = listOf(
            mapOf<String, Any?>(
                "endpoint" to "https://self-signed.badssl.com",
                "isSecure" to true,
                "mitmDetected" to true,
                "couldNotRun" to false
            )
        )

        val result = DetectorSweepCoordinator.evaluateBadSsl(
            userCaFound = false,
            probeResults = probeResults,
            rogueCaFound = false
        )

        assertEquals("BadSslProber", result.detectorName)
        assertEquals(DetectorStatus.CONFIRMED, result.status)
        assertNotEquals(DetectorStatus.CLEAR, result.status)
        assertNotEquals(DetectorStatus.COULD_NOT_RUN, result.status)
    }

    @Test
    fun testBadSslCouldNotRun_escalatesToCautionForPartialCoverage_inTieredVerdictEngine() {
        val badSslCouldNotRun = DetectorResult(
            detectorName = "BadSslProber",
            status = DetectorStatus.COULD_NOT_RUN,
            evidence = "Canary endpoint unreachable (network/timeout); TLS interception verification could not complete."
        )

        val cleanSubnet = DetectorResult(
            detectorName = "ArpScanner",
            status = DetectorStatus.CLEAR,
            evidence = "No ARP spoofing detected across subnet hosts."
        )

        val verdict = TieredVerdictEngine.computeVerdict(listOf(badSslCouldNotRun, cleanSubnet))

        // Assertion: Partial coverage (1 of 2 ran) escalates to CAUTION under Defect 5 rule
        assertEquals(NetworkVerdict.CAUTION, verdict)
        assertNotEquals(NetworkVerdict.TRUSTED, verdict)
        assertNotEquals(NetworkVerdict.UNSAFE, verdict)
    }

    @Test
    fun testSetDetectorEnabled_onlyCanonicalIdsAccepted() {
        // 1. ArpScanner
        var success = DetectorSweepCoordinator.setDetectorEnabled("ArpScanner", false)
        assertEquals(true, success)
        assertEquals(false, DetectorSweepCoordinator.isArpScannerEnabled)

        success = DetectorSweepCoordinator.setDetectorEnabled("Device identity", true)
        assertEquals(false, success)
        assertEquals(false, DetectorSweepCoordinator.isArpScannerEnabled) // Did not change!

        success = DetectorSweepCoordinator.setDetectorEnabled("ArpScanner", true)
        assertEquals(true, success)
        assertEquals(true, DetectorSweepCoordinator.isArpScannerEnabled)

        // 2. BadSslProber
        success = DetectorSweepCoordinator.setDetectorEnabled("BadSslProber", false)
        assertEquals(true, success)
        assertEquals(false, DetectorSweepCoordinator.isBadSslProberEnabled)

        success = DetectorSweepCoordinator.setDetectorEnabled("Connection encryption", true)
        assertEquals(false, success)
        assertEquals(false, DetectorSweepCoordinator.isBadSslProberEnabled) // Did not change!

        success = DetectorSweepCoordinator.setDetectorEnabled("BadSslProber", true)
        assertEquals(true, success)
        assertEquals(true, DetectorSweepCoordinator.isBadSslProberEnabled)

        // 3. DnsIntegrity
        success = DetectorSweepCoordinator.setDetectorEnabled("DnsIntegrity", false)
        assertEquals(true, success)
        assertEquals(false, DetectorSweepCoordinator.isDnsIntegrityEnabled)

        success = DetectorSweepCoordinator.setDetectorEnabled("DNS integrity", true)
        assertEquals(false, success)
        assertEquals(false, DetectorSweepCoordinator.isDnsIntegrityEnabled) // Did not change!

        success = DetectorSweepCoordinator.setDetectorEnabled("DnsIntegrity", true)
        assertEquals(true, success)
        assertEquals(true, DetectorSweepCoordinator.isDnsIntegrityEnabled)

        // 4. EvilTwin
        success = DetectorSweepCoordinator.setDetectorEnabled("EvilTwin", false)
        assertEquals(true, success)
        assertEquals(false, DetectorSweepCoordinator.isEvilTwinEnabled)

        success = DetectorSweepCoordinator.setDetectorEnabled("Network identity", true)
        assertEquals(false, success)
        assertEquals(false, DetectorSweepCoordinator.isEvilTwinEnabled) // Did not change!

        success = DetectorSweepCoordinator.setDetectorEnabled("EvilTwin", true)
        assertEquals(true, success)
        assertEquals(true, DetectorSweepCoordinator.isEvilTwinEnabled)

        // 5. PortCanary
        success = DetectorSweepCoordinator.setDetectorEnabled("PortCanary", false)
        assertEquals(true, success)
        assertEquals(false, DetectorSweepCoordinator.isPortCanaryEnabled)

        success = DetectorSweepCoordinator.setDetectorEnabled("Direct probe watch", true)
        assertEquals(false, success)
        assertEquals(false, DetectorSweepCoordinator.isPortCanaryEnabled) // Did not change!

        success = DetectorSweepCoordinator.setDetectorEnabled("PortCanary", true)
        assertEquals(true, success)
        assertEquals(true, DetectorSweepCoordinator.isPortCanaryEnabled)

        // 6. WifiDisconnect
        success = DetectorSweepCoordinator.setDetectorEnabled("WifiDisconnect", false)
        assertEquals(true, success)
        assertEquals(false, DetectorSweepCoordinator.isWifiDisconnectEnabled)

        success = DetectorSweepCoordinator.setDetectorEnabled("Connection stability", true)
        assertEquals(false, success)
        assertEquals(false, DetectorSweepCoordinator.isWifiDisconnectEnabled) // Did not change!

        success = DetectorSweepCoordinator.setDetectorEnabled("WifiDisconnect", true)
        assertEquals(true, success)
        assertEquals(true, DetectorSweepCoordinator.isWifiDisconnectEnabled)
    }
}

