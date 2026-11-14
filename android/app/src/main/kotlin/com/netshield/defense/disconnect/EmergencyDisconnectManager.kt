package com.netshield.defense.disconnect

import android.content.Context
import android.content.Intent
import android.net.wifi.WifiManager
import android.provider.Settings
import android.util.Log

/**
 * EmergencyDisconnectManager handles immediate user-confirmed disconnection
 * from compromised or hostile Wi-Fi networks.
 */
object EmergencyDisconnectManager {
    private const val TAG = "EmergencyDisconnect"

    fun disconnectWifi(context: Context): Map<String, Any> {
        return try {
            val wifiManager = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager

            @Suppress("DEPRECATION")
            val disconnected = wifiManager?.disconnect() ?: false
            Log.w(TAG, "Emergency disconnect invoked (wifiManager.disconnect() result=$disconnected)")

            // On modern Android (10+ / API 29+), unprivileged applications cannot programmatically
            // disconnect user-joined Wi-Fi networks. NetShield attempts WifiManager.disconnect()
            // (best-effort, usually a no-op on modern Android) and opens Wi-Fi Settings for one-tap user disconnect.
            val settingsIntent = Intent(Settings.ACTION_WIFI_SETTINGS).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK
            }
            context.startActivity(settingsIntent)

            mapOf(
                "success" to true,
                "programmaticDisconnect" to disconnected,
                "message" to "Emergency disconnect initiated; opened Wi-Fi settings for manual disconnect."
            )
        } catch (e: Exception) {
            Log.e(TAG, "Error executing emergency disconnect: ${e.message}", e)
            mapOf(
                "success" to false,
                "error" to (e.message ?: "Unknown disconnection error")
            )
        }
    }
}

