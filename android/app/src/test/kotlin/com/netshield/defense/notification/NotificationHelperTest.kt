package com.netshield.defense.notification

import android.app.Notification
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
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
    fun testBuildThreatNotification_respectsFullScreenPermission() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val notification: Notification = NotificationHelper.buildThreatNotification(
            context = context,
            title = "SECURITY INTRUSION DETECTED!",
            message = "Gateway MAC collision detected",
            threatType = "ARP_SPOOF_ALERT",
            sourceAddress = "192.168.1.1"
        )

        assertEquals(NotificationHelper.canUseFullScreenIntent(context), notification.fullScreenIntent != null)
        assertNotNull(notification.contentIntent)
        assertTrue(notification.actions.isNotEmpty())
    }

    @Test
    @Config(sdk = [33])
    fun testBuildThreatNotification_includesFullScreenIntentBeforeAndroid14() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val notification = NotificationHelper.buildThreatNotification(context, "NetShield", "Network alert")
        assertNotNull(notification.fullScreenIntent)
    }
}
