package com.netshield.defense.deauth

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.NetworkInfo
import android.net.wifi.SupplicantState
import android.net.wifi.WifiManager
import android.util.Log
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean

/**
 * WifiDisconnectReceiver implements Requirement R5:
 * Wi-Fi Disconnect Pattern Anomaly Monitor.
 *
 * Registers a native [BroadcastReceiver] listening to:
 * - [WifiManager.SUPPLICANT_STATE_CHANGED_ACTION]
 * - [WifiManager.NETWORK_STATE_CHANGED_ACTION]
 *
 * Maintains a thread-safe sliding 60-second window queue ([ConcurrentLinkedQueue]).
 * If >= 3 disconnects occur within the 60-second sliding window while signal strength
 * is robust (RSSI >= -65 dBm), flags an RF disconnect pattern anomaly and emits a threat alert.
 * Implements a 20-second alert cooldown to prevent notification storming.
 */
class WifiDisconnectReceiver(
    private val context: Context,
    private val thresholdCount: Int = 3,
    private val alertCooldownMs: Long = 20_000L,
    private val onThreatDetected: (threatPayload: Map<String, Any>) -> Unit
) : BroadcastReceiver() {

    companion object {
        private const val TAG = "WifiDisconnectReceiver"
        const val WINDOW_DURATION_MS = 60_000L
        const val DEBOUNCE_INTERVAL_MS = 1_000L
        const val MIN_ROBUST_RSSI_DBM = -65

        /**
         * Pure evaluation function for Wi-Fi disconnect anomaly decision logic.
         */
        fun evaluateDisconnectAnomaly(
            lastKnownRssi: Int,
            disconnectTimestamps: List<Long>,
            now: Long,
            thresholdCount: Int = 3,
            windowMs: Long = WINDOW_DURATION_MS,
            cooldownMs: Long = 20_000L,
            lastAlertTimestamp: Long = 0L
        ): Boolean {
            if (lastKnownRssi == -127) {
                return false
            }

            if (lastKnownRssi < MIN_ROBUST_RSSI_DBM) {
                return false
            }

            val cutoff = now - windowMs
            val validTimestamps = disconnectTimestamps.filter { it in cutoff..now }

            return validTimestamps.size >= thresholdCount && (lastAlertTimestamp == 0L || now - lastAlertTimestamp > cooldownMs)
        }
    }

    private val disconnectTimestamps = ConcurrentLinkedQueue<Long>()
    private val isRegistered = AtomicBoolean(false)
    private var lastAlertTimestamp = 0L
    private var lastDisconnectRecordedMs = 0L
    var lastKnownRssi = -127

    /**
     * Starts monitoring supplicant state changes.
     */
    @Synchronized
    fun start(): Map<String, Any> {
        if (isRegistered.getAndSet(true)) {
            return getStatus()
        }

        try {
            val filter = IntentFilter().apply {
                addAction(WifiManager.SUPPLICANT_STATE_CHANGED_ACTION)
                addAction(WifiManager.NETWORK_STATE_CHANGED_ACTION)
            }
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
                context.registerReceiver(this, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                @Suppress("UnspecifiedRegisterReceiverFlag")
                context.registerReceiver(this, filter)
            }

            // Defect 4 Fix: Initialize lastKnownRssi on registration if already connected to Wi-Fi
            val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
            @Suppress("DEPRECATION")
            val currentRssi = wm?.connectionInfo?.rssi ?: -127
            if (currentRssi != -127) {
                lastKnownRssi = currentRssi
            }

            Log.i(TAG, "Wi-Fi Disconnect Anomaly Monitor started (threshold=$thresholdCount disconnects/60s, initialRssi=$lastKnownRssi).")
        } catch (e: Exception) {
            isRegistered.set(false)
            Log.e(TAG, "Failed to register Wi-Fi disconnect receiver: ${e.message}", e)
        }

        return getStatus()
    }

    /**
     * Stops monitoring and clears the timestamp queue.
     */
    @Synchronized
    fun stop(): Map<String, Any> {
        if (!isRegistered.getAndSet(false)) {
            return getStatus()
        }

        try {
            context.unregisterReceiver(this)
            Log.i(TAG, "Wi-Fi Disconnect Anomaly Monitor unregistered.")
        } catch (e: Exception) {
            Log.w(TAG, "Exception unregistering receiver: ${e.message}")
        }
        disconnectTimestamps.clear()
        lastAlertTimestamp = 0L
        lastKnownRssi = -127
        lastDisconnectRecordedMs = 0L
        return getStatus()
    }

    @Synchronized
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        var isDisconnected = false
        var errorCode = 0

        if (action == WifiManager.SUPPLICANT_STATE_CHANGED_ACTION) {
            @Suppress("DEPRECATION")
            val state = intent.getParcelableExtra<SupplicantState>(WifiManager.EXTRA_NEW_STATE)
            errorCode = intent.getIntExtra(WifiManager.EXTRA_SUPPLICANT_ERROR, 0)

            val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
            @Suppress("DEPRECATION")
            val currentRssi = wm?.connectionInfo?.rssi ?: -127
            if (currentRssi != -127 && (state == SupplicantState.COMPLETED || state == SupplicantState.ASSOCIATED)) {
                lastKnownRssi = currentRssi
            }

            if (state == SupplicantState.DISCONNECTED || state == SupplicantState.DORMANT) {
                isDisconnected = true
            }
        } else if (action == WifiManager.NETWORK_STATE_CHANGED_ACTION) {
            @Suppress("DEPRECATION")
            val netInfo = intent.getParcelableExtra<NetworkInfo>(WifiManager.EXTRA_NETWORK_INFO)
            if (netInfo != null) {
                if (netInfo.isConnected) {
                    val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
                    @Suppress("DEPRECATION")
                    val currentRssi = wm?.connectionInfo?.rssi ?: -127
                    if (currentRssi != -127) {
                        lastKnownRssi = currentRssi
                    }
                } else {
                    isDisconnected = true
                }
            }
        }

        if (isDisconnected) {
            val now = System.currentTimeMillis()

            synchronized(this) {
                // Debounce rapid consecutive broadcasts for the same physical disconnect
                if (now - lastDisconnectRecordedMs < DEBOUNCE_INTERVAL_MS) {
                    Log.d(TAG, "Debounced duplicate disconnect intent (${now - lastDisconnectRecordedMs}ms since last event).")
                    return
                }
                lastDisconnectRecordedMs = now
                disconnectTimestamps.add(now)

                // Evict entries older than sliding 60-second window
                val cutoff = now - WINDOW_DURATION_MS
                while (disconnectTimestamps.peek() != null && disconnectTimestamps.peek()!! < cutoff) {
                    disconnectTimestamps.poll()
                }
            }

            val currentCount = disconnectTimestamps.size
            Log.w(TAG, "Wi-Fi disconnect event detected (countInLast60s=$currentCount, code=$errorCode, lastKnownRssi=$lastKnownRssi dBm)")

            val shouldAlert = evaluateDisconnectAnomaly(
                lastKnownRssi = lastKnownRssi,
                disconnectTimestamps = disconnectTimestamps.toList(),
                now = now,
                thresholdCount = thresholdCount,
                windowMs = WINDOW_DURATION_MS,
                cooldownMs = alertCooldownMs,
                lastAlertTimestamp = lastAlertTimestamp
            )

            if (shouldAlert) {
                lastAlertTimestamp = now
                Log.w(TAG, "ALERT: Unusual Wi-Fi disconnect pattern under strong signal ($currentCount disconnects in last 60s, RSSI=$lastKnownRssi dBm)")

                val alertPayload = mapOf(
                    "type" to "DISCONNECT_ANOMALY",
                    "threatCategory" to "WIFI_DISCONNECT_ANOMALY",
                    "severity" to "MEDIUM",
                    "description" to "Unusual Wi-Fi disconnect pattern ($currentCount disconnects in last 60s at $lastKnownRssi dBm) — possible disruption anomaly",
                    "confidence" to "LOW_HEURISTIC",
                    "disconnectCount" to currentCount,
                    "windowSeconds" to 60,
                    "rssi" to lastKnownRssi,
                    "extraErrorCode" to errorCode,
                    "timestamp" to now
                )

                try {
                    onThreatDetected(alertPayload)
                } catch (e: Exception) {
                    Log.e(TAG, "Failed to invoke disconnect threat alert callback: ${e.message}", e)
                }
            }
        }
    }

    /**
     * Returns the monitor's active status and recent disconnect count within the 60-second window.
     */
    @Synchronized
    fun getStatus(): Map<String, Any> {
        val now = System.currentTimeMillis()
        val cutoff = now - WINDOW_DURATION_MS
        while (disconnectTimestamps.peek() != null && disconnectTimestamps.peek()!! < cutoff) {
            disconnectTimestamps.poll()
        }

        return mapOf(
            "isMonitoring" to isRegistered.get(),
            "disconnectsInLast60s" to disconnectTimestamps.size,
            "lastDisconnectAt" to lastDisconnectRecordedMs,
            "recentAnomaly" to (lastAlertTimestamp > 0 && lastAlertTimestamp in cutoff..now),
            "threshold" to thresholdCount
        )
    }
}

/**
 * Historical backwards-compatibility alias for [WifiDisconnectReceiver].
 */
@Deprecated("Renamed to WifiDisconnectReceiver in Finding C8 for naming honesty")
typealias WifiDeauthReceiver = WifiDisconnectReceiver

