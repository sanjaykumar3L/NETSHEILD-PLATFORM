package com.netshield.defense.service

import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.IBinder
import android.util.Log
import com.netshield.defense.deauth.WifiDisconnectReceiver
import com.netshield.defense.notification.NotificationHelper

/** Keeps Wi-Fi monitoring active while the app is closed. */
class GuardService : Service() {
    companion object {
        private const val TAG = "GuardService"
        const val ACTION_START = "com.netshield.defense.service.START_GUARD"
        private const val PREFS = "netshield_guard"
        private const val ENABLED = "enabled"

        fun isEnabled(context: Context): Boolean =
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(ENABLED, false)

        fun setEnabled(context: Context, enabled: Boolean) {
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit().putBoolean(ENABLED, enabled).apply()
        }

        @Volatile
        var isServiceRunning = false
            private set

        fun startService(context: Context) {
            val intent = Intent(context, GuardService::class.java).apply {
                action = ACTION_START
            }
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stopService(context: Context) {
            context.stopService(Intent(context, GuardService::class.java))
        }
    }

    private var disconnectReceiver: WifiDisconnectReceiver? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        Log.i(TAG, "GuardService onCreate initializing active background defense.")

        // Initialize Wi-Fi Disconnect Anomaly Monitor with notification dispatcher
        disconnectReceiver = WifiDisconnectReceiver(
            context = applicationContext,
            thresholdCount = 3,
            alertCooldownMs = 20_000L
        ) { threatPayload ->
            val count = threatPayload["disconnectCount"]?.toString() ?: "3"
            NotificationHelper.showThreatNotification(
                context = applicationContext,
                title = "Wi-Fi Disconnect Anomaly",
                message = "Unusual Wi-Fi disconnect pattern ($count drops in 60s) — possible disruption attack.",
                threatType = "WIFI_DISCONNECT_ANOMALY"
            )
        }
        disconnectReceiver?.let { DetectorSweepCoordinator.receivers.add(it) }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        startForegroundDefense()
        return if (isServiceRunning) START_STICKY else START_NOT_STICKY
    }

    private fun startForegroundDefense() {
        if (isServiceRunning) return

        try {
            val notification = NotificationHelper.buildOngoingGuardNotification(this)
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(
                    NotificationHelper.NOTIFICATION_ID_GUARD,
                    notification,
                    android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                )
            } else {
                startForeground(NotificationHelper.NOTIFICATION_ID_GUARD, notification)
            }
            disconnectReceiver?.start()
            DetectorSweepCoordinator.start(applicationContext, this)
            isServiceRunning = true

            Log.i(TAG, "GuardService successfully started in foreground.")
        } catch (e: Exception) {
            Log.e(TAG, "Error starting foreground service: ${e.message}", e)
            stopSelf()
        }
    }

    private fun stopForegroundDefense() {
        try {
            disconnectReceiver?.stop()
            stopForeground(STOP_FOREGROUND_REMOVE)
            Log.i(TAG, "GuardService background monitors stopped.")
        } catch (e: Exception) {
            Log.w(TAG, "Error stopping guard service: ${e.message}")
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        isServiceRunning = false
        DetectorSweepCoordinator.stop(applicationContext, this)
        disconnectReceiver?.let { DetectorSweepCoordinator.receivers.remove(it) }
        stopForegroundDefense()
        Log.i(TAG, "GuardService destroyed.")
    }
}

