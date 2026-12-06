package com.netshield.defense.notification

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import com.netshield.defense.MainActivity
import com.netshield.defense.ui.ThreatAlertActivity

/**
 * NotificationHelper manages high-priority security alert channels,
 * heads-up notification dispatch, full-screen alert intents,
 * and persistent low-priority foreground service notifications.
 */
object NotificationHelper {
    const val CHANNEL_ALERTS_ID = "netshield_alerts"
    const val CHANNEL_GUARD_ID = "netshield_guard"
    const val NOTIFICATION_ID_GUARD = 1001
    const val NOTIFICATION_ID_THREAT = 2001

    fun initChannels(context: Context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val notificationManager = context.getSystemService(NotificationManager::class.java) ?: return

            // 1. High-Priority Alert Channel for Live Intrusions
            val alertChannel = NotificationChannel(
                CHANNEL_ALERTS_ID,
                "Security Threat Alerts",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "High-priority heads-up alerts for live network attacks, MITM, and port probes."
                enableLights(true)
                enableVibration(true)
                lockscreenVisibility = Notification.VISIBILITY_PUBLIC
                vibrationPattern = longArrayOf(0, 400, 200, 400)
            }
            notificationManager.createNotificationChannel(alertChannel)

            // 2. Low-Priority Background Guard Channel
            val guardChannel = NotificationChannel(
                CHANNEL_GUARD_ID,
                "Background Guard Service",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Ongoing notification displayed while NetShield background monitoring is active."
                setShowBadge(false)
            }
            notificationManager.createNotificationChannel(guardChannel)
        }
    }

    fun buildOngoingGuardNotification(context: Context): Notification {
        initChannels(context)

        val openIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            context,
            0,
            openIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        return NotificationCompat.Builder(context, CHANNEL_GUARD_ID)
            .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
            .setContentTitle("NetShield Active Defense")
            .setContentText("Monitoring Wi-Fi & decoy port canary in background")
            .setContentIntent(pendingIntent)
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }

    fun buildThreatNotification(
        context: Context,
        title: String,
        message: String,
        threatType: String = "THREAT_DETECTED",
        sourceAddress: String = ""
    ): Notification {
        initChannels(context)

        // Full-screen Intent popup over any active app (C9 & Spec §5)
        val fullScreenIntent = Intent(context, ThreatAlertActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra("EXTRA_TITLE", title)
            putExtra("EXTRA_MESSAGE", message)
            putExtra("EXTRA_TYPE", threatType)
            putExtra("EXTRA_THREAT_TYPE", threatType)
            putExtra("EXTRA_SOURCE", sourceAddress)
        }
        val fullScreenPendingIntent = PendingIntent.getActivity(
            context,
            threatType.hashCode(),
            fullScreenIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        // Main Tap Action Intent -> Opens NetShield MainActivity
        val openAppIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openAppPendingIntent = PendingIntent.getActivity(
            context,
            0,
            openAppIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        // Emergency Disconnect Action
        val disconnectIntent = Intent(context, ThreatAlertActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra("ACTION_DISCONNECT", true)
        }
        val disconnectPendingIntent = PendingIntent.getActivity(
            context,
            999,
            disconnectIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val builder = NotificationCompat.Builder(context, CHANNEL_ALERTS_ID)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle(title)
            .setContentText(message)
            .setStyle(NotificationCompat.BigTextStyle().bigText(message))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setContentIntent(openAppPendingIntent)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Open Wi-Fi settings to disconnect", disconnectPendingIntent)
            .addAction(android.R.drawable.ic_menu_view, "Open SOC", openAppPendingIntent)
            .setAutoCancel(true)
        val canOpenFullScreen = android.os.Build.VERSION.SDK_INT < 34 ||
            context.getSystemService(NotificationManager::class.java)?.canUseFullScreenIntent() == true
        if (canOpenFullScreen) builder.setFullScreenIntent(fullScreenPendingIntent, true)
        return builder.build()
    }

    fun showThreatNotification(
        context: Context,
        title: String,
        message: String,
        threatType: String = "THREAT_DETECTED",
        sourceAddress: String = ""
    ) {
        val notification = buildThreatNotification(context, title, message, threatType, sourceAddress)
        try {
            NotificationManagerCompat.from(context).notify(NOTIFICATION_ID_THREAT + (System.currentTimeMillis() % 1000).toInt(), notification)
        } catch (_: SecurityException) {
            // Handled when POST_NOTIFICATIONS runtime permission has not yet been granted
        }
    }

    /**
     * Checks if the app is authorized to launch full-screen intents.
     * On Android 14+ (API 34+), this can be revoked by user or policy.
     */
    fun canUseFullScreenIntent(context: Context): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val notificationManager = context.getSystemService(NotificationManager::class.java)
            notificationManager?.canUseFullScreenIntent() ?: true
        } else {
            true
        }
    }

    /**
     * Navigates the user to system settings to grant USE_FULL_SCREEN_INTENT permission (Android 14+).
     */
    fun openFullScreenIntentSettings(context: Context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val intent = Intent(android.provider.Settings.ACTION_MANAGE_APP_USE_FULL_SCREEN_INTENT).apply {
                data = android.net.Uri.parse("package:${context.packageName}")
                flags = Intent.FLAG_ACTIVITY_NEW_TASK
            }
            context.startActivity(intent)
        }
    }
}

