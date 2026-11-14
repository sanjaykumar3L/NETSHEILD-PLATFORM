package com.netshield.defense.deauth

import android.content.Context
import android.net.wifi.WifiManager
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class WifiDisconnectReceiverTest {

    @Test
    fun testStart_initializesLastKnownRssiFromWifiManager() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val wifiManager = context.getSystemService(Context.WIFI_SERVICE) as WifiManager
        val shadowWifiInfo = Shadows.shadowOf(wifiManager.connectionInfo)
        shadowWifiInfo.setRssi(-50)

        val receiver = WifiDisconnectReceiver(context) { _ -> }
        assertEquals(-127, receiver.lastKnownRssi)

        // Defect 4 Fix: start() initializes lastKnownRssi immediately upon registration
        receiver.start()
        assertEquals(-50, receiver.lastKnownRssi)

        // Verify that evaluateDisconnectAnomaly with this initialized RSSI allows alert
        val alert = WifiDisconnectReceiver.evaluateDisconnectAnomaly(
            lastKnownRssi = receiver.lastKnownRssi,
            disconnectTimestamps = listOf(1000L, 2000L, 3000L),
            now = 3000L,
            lastAlertTimestamp = 0L
        )
        assertTrue("Disconnect anomaly must alert when lastKnownRssi is initialized to robust RSSI", alert)

        receiver.stop()
    }

    @Test
    fun testEvaluateDisconnectAnomaly_firstAlertAllowed_zeroLastAlertTimestamp() {
        // Defect 9 Fix: lastAlertTimestamp = 0L must allow first alert even when now < cooldownMs
        val alert = WifiDisconnectReceiver.evaluateDisconnectAnomaly(
            lastKnownRssi = -50,
            disconnectTimestamps = listOf(1000L, 2000L, 3000L),
            now = 3000L,
            lastAlertTimestamp = 0L
        )
        assertTrue("First alert (lastAlertTimestamp = 0L) must be allowed", alert)
    }

    @Test
    fun testEvaluateDisconnectAnomaly_weakSignal_doesNotAlert() {
        val t = 1_000_000L
        val timestamps = listOf(t, t + 5_000L, t + 10_000L)
        val now = t + 10_000L

        // Prior connection had weak RSSI (-75 dBm < -65 dBm threshold)
        val alert = WifiDisconnectReceiver.evaluateDisconnectAnomaly(
            lastKnownRssi = -75,
            disconnectTimestamps = timestamps,
            now = now,
            thresholdCount = 3,
            windowMs = 60_000L,
            cooldownMs = 20_000L,
            lastAlertTimestamp = 0L
        )

        assertFalse("Rapid disconnects under weak signal (-75 dBm) must not trigger anomaly alert", alert)
    }

    @Test
    fun testEvaluateDisconnectAnomaly_strongSignal_triggersAlert() {
        val t = 1_000_000L
        val timestamps = listOf(t, t + 5_000L, t + 10_000L)
        val now = t + 10_000L

        // Prior connection had strong RSSI (-50 dBm >= -65 dBm threshold)
        val alert = WifiDisconnectReceiver.evaluateDisconnectAnomaly(
            lastKnownRssi = -50,
            disconnectTimestamps = timestamps,
            now = now,
            thresholdCount = 3,
            windowMs = 60_000L,
            cooldownMs = 20_000L,
            lastAlertTimestamp = 0L
        )

        assertTrue("Rapid disconnects under strong signal (-50 dBm) must trigger anomaly alert", alert)
    }

    @Test
    fun testEvaluateDisconnectAnomaly_uninitializedRssi_doesNotAlert() {
        val t = 1_000_000L
        val timestamps = listOf(t, t + 5_000L, t + 10_000L)
        val now = t + 10_000L

        // Radio detached immediately, no prior connection RSSI baseline recorded (-127 dBm)
        val alert = WifiDisconnectReceiver.evaluateDisconnectAnomaly(
            lastKnownRssi = -127,
            disconnectTimestamps = timestamps,
            now = now,
            thresholdCount = 3,
            windowMs = 60_000L,
            cooldownMs = 20_000L,
            lastAlertTimestamp = 0L
        )

        assertFalse("Disconnect anomaly check must be skipped when no baseline RSSI exists (-127 dBm)", alert)
    }
}

