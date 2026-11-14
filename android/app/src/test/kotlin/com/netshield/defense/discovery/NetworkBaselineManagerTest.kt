package com.netshield.defense.discovery

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.netshield.defense.verdict.DetectorStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class NetworkBaselineManagerTest {

    @Test
    fun testBaselinePersistenceAcrossManagerInstances() {
        val context = ApplicationProvider.getApplicationContext<Context>()

        // 1. Create NetworkBaselineManager(context) — instance 1
        val manager1 = NetworkBaselineManager(context)
        val r1 = manager1.evaluateGatewayBaseline(
            bssid = "AA:BB:CC:DD:EE:01",
            capabilities = "WPA3"
        )
        assertEquals("First seen BSSID establishes baseline", DetectorStatus.CLEAR, r1.status)

        // Defect 5 Fix verification: synchronous commit() ensures shared_prefs XML file exists on disk
        val prefsFile = File(context.filesDir.parentFile, "shared_prefs/netshield_network_baselines.xml")
        assertTrue("SharedPreferences file must exist on disk after synchronous commit()", prefsFile.exists())

        // 2. Create NetworkBaselineManager(context) — instance 2 (simulating process restart)
        val manager2 = NetworkBaselineManager(context)

        // 3. Call getBaseline("AA:BB:CC:DD:EE:01") — assert it returns the stored baseline
        val baseline = manager2.getBaseline("AA:BB:CC:DD:EE:01")
        assertNotNull("Baseline must persist across separate manager instances", baseline)
        assertEquals("aa:bb:cc:dd:ee:01", baseline?.bssid)
        assertEquals("WPA3", baseline?.capabilities)

        // 4. Call evaluateGatewayBaseline on instance 2 with capabilities = "Open" — assert result is CONFIRMED
        val r2 = manager2.evaluateGatewayBaseline(
            bssid = "AA:BB:CC:DD:EE:01",
            capabilities = "Open"
        )
        assertEquals("Downgraded capabilities (WPA3 -> Open) must trigger CONFIRMED evil twin attack", DetectorStatus.CONFIRMED, r2.status)
    }
}

