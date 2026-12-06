package com.netshield.defense.disconnect

import android.content.Context
import android.content.Intent
import android.provider.Settings
import android.util.Log

/** Opens Android's settings so the user can disconnect from Wi-Fi. */
object EmergencyDisconnectManager {
    fun disconnectWifi(context: Context): Map<String, Any> {
        return try {
            context.startActivity(Intent(Settings.ACTION_WIFI_SETTINGS).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            })
            mapOf(
                "success" to true,
                "programmaticDisconnect" to false,
                "message" to "Wi-Fi settings opened. Disconnect from the network or turn off Wi-Fi there."
            )
        } catch (e: Exception) {
            Log.w("EmergencyDisconnect", "Could not open Wi-Fi settings", e)
            mapOf("success" to false, "error" to "Could not open Wi-Fi settings. Open Settings to disconnect.")
        }
    }
}
