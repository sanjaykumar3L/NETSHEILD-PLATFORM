package com.netshield.defense.canary

import com.netshield.defense.verdict.DetectorStatus
import java.net.ServerSocket
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class CanaryObservationTest {
    @Test fun reportsActualBoundPortAndBindFailure() {
        val canary = PortCanaryServer {}
        try {
            assertEquals(DetectorStatus.COULD_NOT_RUN, canary.observation().status)
            ServerSocket(0).use { occupied ->
                assertEquals("ERROR", canary.start(occupied.localPort)["status"])
                assertEquals(DetectorStatus.COULD_NOT_RUN, canary.observation().status)
                assertTrue(canary.observation().evidence.contains(occupied.localPort.toString()))
            }
            assertEquals("LISTENING", canary.start(0)["status"])
            val port = canary.getLocalPort()
            assertTrue(port > 0)
            assertTrue(canary.observation().evidence.contains("port $port."))
            assertEquals(DetectorStatus.CLEAR, canary.observation().status)
        } finally {
            canary.stop()
        }
        assertEquals(DetectorStatus.COULD_NOT_RUN, canary.observation().status)
    }
}
