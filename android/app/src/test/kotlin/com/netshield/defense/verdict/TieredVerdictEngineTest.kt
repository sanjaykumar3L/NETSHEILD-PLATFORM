package com.netshield.defense.verdict

import org.junit.Assert.assertEquals
import org.junit.Test

class TieredVerdictEngineTest {

    @Test
    fun testComputeVerdict_allCouldNotRun_returnsUnknown() {
        val results = listOf(
            DetectorResult("ArpScanner", DetectorStatus.COULD_NOT_RUN, "N/A"),
            DetectorResult("BadSslProber", DetectorStatus.COULD_NOT_RUN, "N/A"),
            DetectorResult("DnsIntegrity", DetectorStatus.COULD_NOT_RUN, "N/A"),
            DetectorResult("EvilTwin", DetectorStatus.COULD_NOT_RUN, "N/A"),
            DetectorResult("PortCanary", DetectorStatus.COULD_NOT_RUN, "N/A"),
            DetectorResult("WifiDisconnect", DetectorStatus.COULD_NOT_RUN, "N/A")
        )
        val verdict = TieredVerdictEngine.computeVerdict(results)
        assertEquals(NetworkVerdict.UNKNOWN, verdict)
    }

    @Test
    fun testComputeVerdict_emptyList_returnsUnknown() {
        val verdict = TieredVerdictEngine.computeVerdict(emptyList())
        assertEquals(NetworkVerdict.UNKNOWN, verdict)
    }

    @Test
    fun testComputeVerdict_fourCouldNotRunTwoClear_returnsCaution() {
        val results = listOf(
            DetectorResult("ArpScanner", DetectorStatus.CLEAR, "Nominal"),
            DetectorResult("BadSslProber", DetectorStatus.CLEAR, "Nominal"),
            DetectorResult("DnsIntegrity", DetectorStatus.COULD_NOT_RUN, "N/A"),
            DetectorResult("EvilTwin", DetectorStatus.COULD_NOT_RUN, "N/A"),
            DetectorResult("PortCanary", DetectorStatus.COULD_NOT_RUN, "N/A"),
            DetectorResult("WifiDisconnect", DetectorStatus.COULD_NOT_RUN, "N/A")
        )
        val verdict = TieredVerdictEngine.computeVerdict(results)
        assertEquals(NetworkVerdict.CAUTION, verdict)
    }

    @Test
    fun testComputeVerdict_oneCouldNotRunFiveClear_returnsCaution() {
        val results = listOf(
            DetectorResult("ArpScanner", DetectorStatus.CLEAR, "Nominal"),
            DetectorResult("BadSslProber", DetectorStatus.CLEAR, "Nominal"),
            DetectorResult("DnsIntegrity", DetectorStatus.CLEAR, "Nominal"),
            DetectorResult("EvilTwin", DetectorStatus.CLEAR, "Nominal"),
            DetectorResult("PortCanary", DetectorStatus.CLEAR, "Nominal"),
            DetectorResult("WifiDisconnect", DetectorStatus.COULD_NOT_RUN, "N/A")
        )
        val verdict = TieredVerdictEngine.computeVerdict(results)
        assertEquals(NetworkVerdict.CAUTION, verdict)
    }

    @Test
    fun testComputeVerdict_oneCouldNotRunOneConfirmedArpFourClear_returnsUnsafe() {
        val results = listOf(
            DetectorResult("ArpScanner", DetectorStatus.CONFIRMED, "Gateway MAC collision detected"),
            DetectorResult("BadSslProber", DetectorStatus.COULD_NOT_RUN, "N/A"),
            DetectorResult("DnsIntegrity", DetectorStatus.CLEAR, "Nominal"),
            DetectorResult("EvilTwin", DetectorStatus.CLEAR, "Nominal"),
            DetectorResult("PortCanary", DetectorStatus.CLEAR, "Nominal"),
            DetectorResult("WifiDisconnect", DetectorStatus.CLEAR, "Nominal")
        )
        val verdict = TieredVerdictEngine.computeVerdict(results)
        assertEquals(NetworkVerdict.UNSAFE, verdict)
    }

    @Test
    fun testComputeVerdict_oneCouldNotRunOneConfirmedPortCanaryFourClear_returnsCaution() {
        val results = listOf(
            DetectorResult("PortCanary", DetectorStatus.CONFIRMED, "Inbound probe intercepted"),
            DetectorResult("BadSslProber", DetectorStatus.COULD_NOT_RUN, "N/A"),
            DetectorResult("ArpScanner", DetectorStatus.CLEAR, "Nominal"),
            DetectorResult("DnsIntegrity", DetectorStatus.CLEAR, "Nominal"),
            DetectorResult("EvilTwin", DetectorStatus.CLEAR, "Nominal"),
            DetectorResult("WifiDisconnect", DetectorStatus.CLEAR, "Nominal")
        )
        val verdict = TieredVerdictEngine.computeVerdict(results)
        assertEquals(NetworkVerdict.CAUTION, verdict)
    }

    @Test
    fun testComputeVerdict_allClear_returnsTrusted() {
        val results = listOf(
            DetectorResult("ArpScanner", DetectorStatus.CLEAR, "Nominal"),
            DetectorResult("BadSslProber", DetectorStatus.CLEAR, "Nominal"),
            DetectorResult("DnsIntegrity", DetectorStatus.CLEAR, "Nominal"),
            DetectorResult("EvilTwin", DetectorStatus.CLEAR, "Nominal"),
            DetectorResult("PortCanary", DetectorStatus.CLEAR, "Nominal"),
            DetectorResult("WifiDisconnect", DetectorStatus.CLEAR, "Nominal")
        )
        val verdict = TieredVerdictEngine.computeVerdict(results)
        assertEquals(NetworkVerdict.TRUSTED, verdict)
    }

    @Test
    fun testComputeVerdict_anyLikely_returnsCaution() {
        val results = listOf(
            DetectorResult("ArpScanner", DetectorStatus.CLEAR, "Nominal"),
            DetectorResult("DnsIntegrity", DetectorStatus.LIKELY, "CGNAT proxy detected"),
            DetectorResult("PortCanary", DetectorStatus.CLEAR, "Nominal")
        )
        val verdict = TieredVerdictEngine.computeVerdict(results)
        assertEquals(NetworkVerdict.CAUTION, verdict)
    }

    @Test
    fun testComputeVerdict_portCanaryConfirmedAlone_returnsCaution() {
        val results = listOf(
            DetectorResult("ArpScanner", DetectorStatus.CLEAR, "Nominal"),
            DetectorResult("PortCanary", DetectorStatus.CONFIRMED, "Inbound probe intercepted"),
            DetectorResult("WifiDisconnect", DetectorStatus.CLEAR, "Nominal")
        )
        val verdict = TieredVerdictEngine.computeVerdict(results)
        assertEquals(NetworkVerdict.CAUTION, verdict)
    }

    @Test
    fun testComputeVerdict_wifiDisconnectConfirmedAlone_returnsCaution() {
        val results = listOf(
            DetectorResult("ArpScanner", DetectorStatus.CLEAR, "Nominal"),
            DetectorResult("WifiDisconnect", DetectorStatus.CONFIRMED, "Rapid drops observed"),
            DetectorResult("PortCanary", DetectorStatus.CLEAR, "Nominal")
        )
        val verdict = TieredVerdictEngine.computeVerdict(results)
        assertEquals(NetworkVerdict.CAUTION, verdict)
    }

    @Test
    fun testComputeVerdict_arpScannerConfirmed_returnsUnsafe() {
        val results = listOf(
            DetectorResult("ArpScanner", DetectorStatus.CONFIRMED, "Gateway MAC collision detected"),
            DetectorResult("PortCanary", DetectorStatus.CLEAR, "Nominal")
        )
        val verdict = TieredVerdictEngine.computeVerdict(results)
        assertEquals(NetworkVerdict.UNSAFE, verdict)
    }

    @Test
    fun testComputeVerdict_badSslConfirmed_returnsUnsafe() {
        val results = listOf(
            DetectorResult("BadSslProber", DetectorStatus.CONFIRMED, "Rogue CA intercepted"),
            DetectorResult("PortCanary", DetectorStatus.CLEAR, "Nominal")
        )
        val verdict = TieredVerdictEngine.computeVerdict(results)
        assertEquals(NetworkVerdict.UNSAFE, verdict)
    }

    @Test
    fun testComputeVerdict_dnsIntegrityConfirmed_returnsUnsafe() {
        val results = listOf(
            DetectorResult("DnsIntegrity", DetectorStatus.CONFIRMED, "Local resolver returned bogon"),
            DetectorResult("PortCanary", DetectorStatus.CLEAR, "Nominal")
        )
        val verdict = TieredVerdictEngine.computeVerdict(results)
        assertEquals(NetworkVerdict.UNSAFE, verdict)
    }

    @Test
    fun testComputeVerdict_evilTwinConfirmed_returnsUnsafe() {
        val results = listOf(
            DetectorResult("EvilTwin", DetectorStatus.CONFIRMED, "BSSID changed with security downgrade"),
            DetectorResult("PortCanary", DetectorStatus.CLEAR, "Nominal")
        )
        val verdict = TieredVerdictEngine.computeVerdict(results)
        assertEquals(NetworkVerdict.UNSAFE, verdict)
    }
}
