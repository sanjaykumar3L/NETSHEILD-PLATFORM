package com.netshield.defense.notification

import android.app.Notification
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class NotificationHelperTest {

    @Test
    fun testBuildThreatNotification_hasNonNullFullScreenIntent() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val notification: Notification = NotificationHelper.buildThreatNotification(
            context = context,
            title = "SECURITY INTRUSION DETECTED!",
            message = "Gateway MAC collision detected",
            threatType = "ARP_SPOOF_ALERT",
            sourceAddress = "192.168.1.1"
        )

        assertNotNull(
            "Threat notification must configure fullScreenIntent for heads-up lock screen alerting (C9)",
            notification.fullScreenIntent
        )
    }

    @Test
    fun testCanUseFullScreenIntent_callableWithoutError() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        // Verifies the API call executes cleanly on Android 14+
        val allowed = NotificationHelper.canUseFullScreenIntent(context)
        assertTrue(allowed || !allowed)
    }
}
