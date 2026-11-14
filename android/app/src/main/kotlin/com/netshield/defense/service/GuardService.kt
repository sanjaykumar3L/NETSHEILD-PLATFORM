package com.netshield.defense.service

import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.IBinder
import android.util.Log
import com.netshield.defense.canary.PortCanaryServer
import com.netshield.defense.deauth.WifiDisconnectReceiver
import com.netshield.defense.notification.NotificationHelper
import com.netshield.defense.persistence.LedgerPersistenceManager
import com.netshield.defense.verdict.DetectorResult
import com.netshield.defense.verdict.DetectorStatus
import com.netshield.defense.verdict.NetworkVerdict
import com.netshield.defense.verdict.TieredVerdictEngine
import kotlinx.coroutines.*

/**
 * GuardService runs as an Android Foreground Service, ensuring that:
 * 1. Port Canary honeypot trap listens continuously in the background.
 * 2. Wi-Fi disconnect anomaly receiver monitors connection stability in the background.
 * 3. Incoming intrusion probes trigger immediate heads-up system notifications.
 */
class GuardService : Service() {
    companion object {
        private const val TAG = "GuardService"
        const val ACTION_START = "com.netshield.defense.service.START_GUARD"
        const val ACTION_STOP = "com.netshield.defense.service.STOP_GUARD"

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
            val intent = Intent(context, GuardService::class.java).apply {
                action = ACTION_STOP
            }
            context.startService(intent)
        }
    }

    private val serviceScope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private var portCanary: PortCanaryServer? = null
    private var disconnectReceiver: WifiDisconnectReceiver? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        Log.i(TAG, "GuardService onCreate initializing active background defense.")

        // Initialize Port Canary Server with TieredVerdictEngine routing (Directive Fix 1)
        portCanary = PortCanaryServer { threatPayload ->
            val attackerIp = threatPayload["attackerIp"]?.toString() ?: "Unknown"
            val targetPort = threatPayload["targetPort"]?.toString() ?: "5555"

            // Step 2. Construct a DetectorResult
            val canaryResult = DetectorResult(
                detectorName = "PortCanary",
                status = DetectorStatus.CONFIRMED,
                evidence = "Inbound reconnaissance scan intercepted on port $targetPort from $attackerIp"
            )

            // Step 3. Merge into the current sweep result set rather than treating it as an isolated event
            val mergedResults = DetectorSweepCoordinator.lastSweepResults + canaryResult
            val verdict = TieredVerdictEngine.computeVerdict(mergedResults)

            // Step 4. Only call NotificationHelper.showThreatNotification(...) if verdict != NetworkVerdict.TRUSTED.
            // If the merged verdict is CAUTION (the expected outcome for a PortCanary-only hit, per the existing rule),
            // the notification must use lower-urgency wording than a CONFIRMED-tier ARP/TLS/DNS detection.
            // Reserve "SECURITY INTRUSION DETECTED"-class phrasing strictly for NetworkVerdict.UNSAFE.
            if (verdict != NetworkVerdict.TRUSTED) {
                if (verdict == NetworkVerdict.UNSAFE) {
                    NotificationHelper.showThreatNotification(
                        context = applicationContext,
                        title = "SECURITY INTRUSION DETECTED!",
                        message = "Inbound probe on port $targetPort from $attackerIp during confirmed network compromise.",
                        threatType = "PORT_CANARY_PROBE",
                        sourceAddress = "$attackerIp:$targetPort"
                    )
                } else {
                    // CAUTION tier: lower-urgency reconnaissance warning
                    NotificationHelper.showThreatNotification(
                        context = applicationContext,
                        title = "Network Reconnaissance Probe Detected",
                        message = "Decoy canary intercepted an inbound scan on port $targetPort from $attackerIp.",
                        threatType = "PORT_CANARY_PROBE",
                        sourceAddress = "$attackerIp:$targetPort"
                    )
                }
            }

            // Step 5. Persist the raw DetectorResult to LedgerPersistenceManager regardless of whether a notification fires —
            // the evidence should be recorded even at CAUTION tier; only the notification urgency is gated.
            LedgerPersistenceManager.persistBlock(
                context = applicationContext,
                detectorName = canaryResult.detectorName,
                evidence = canaryResult.evidence
            )
        }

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
        portCanary?.let { DetectorSweepCoordinator.canaries.add(it) }
        disconnectReceiver?.let { DetectorSweepCoordinator.receivers.add(it) }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopForegroundDefense()
            stopSelf()
            return START_NOT_STICKY
        }

        startForegroundDefense()
        return START_STICKY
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
            isServiceRunning = true

            // Arm Canary and Wi-Fi Monitor in background
            portCanary?.start(5555)
            disconnectReceiver?.start()

            Log.i(TAG, "GuardService successfully started in foreground.")
        } catch (e: Exception) {
            Log.e(TAG, "Error starting foreground service: ${e.message}", e)
        }
    }

    private fun stopForegroundDefense() {
        try {
            portCanary?.stop()
            disconnectReceiver?.stop()
            isServiceRunning = false
            stopForeground(STOP_FOREGROUND_REMOVE)
            Log.i(TAG, "GuardService background monitors stopped.")
        } catch (e: Exception) {
            Log.w(TAG, "Error stopping guard service: ${e.message}")
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        portCanary?.let { DetectorSweepCoordinator.canaries.remove(it) }
        disconnectReceiver?.let { DetectorSweepCoordinator.receivers.remove(it) }
        stopForegroundDefense()
        serviceScope.cancel()
        Log.i(TAG, "GuardService destroyed.")
    }
}

