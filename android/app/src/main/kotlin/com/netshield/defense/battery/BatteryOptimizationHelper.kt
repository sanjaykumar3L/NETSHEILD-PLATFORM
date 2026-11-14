package com.netshield.defense.battery

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import android.util.Log

/**
 * BatteryOptimizationHelper manages battery optimization exemption requests
 * as specified in NetShield Directive Section 3.
 *
 * Ensures OEM battery managers (Samsung, Xiaomi, Oppo, etc.) do not aggressively
 * kill GuardService while running in the foreground.
 */
object BatteryOptimizationHelper {
    private const val TAG = "BatteryOptHelper"
    private const val PREFS_NAME = "netshield_battery_prefs"
    private const val KEY_PROMPTED_ONCE = "has_prompted_battery_exemption"

    /**
     * Checks if the app is currently whitelisted / ignoring battery optimizations.
     */
    fun isIgnoringBatteryOptimizations(context: Context): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) return true
        val pm = context.getSystemService(PowerManager::class.java) ?: return true
        return pm.isIgnoringBatteryOptimizations(context.packageName)
    }

    /**
     * Returns true if the user has already been prompted during onboarding.
     */
    fun hasPrompted(context: Context): Boolean {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return prefs.getBoolean(KEY_PROMPTED_ONCE, false)
    }

    /**
     * Marks that the user has received the exemption prompt.
     */
    fun setPrompted(context: Context) {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit().putBoolean(KEY_PROMPTED_ONCE, true).apply()
    }

    /**
     * Requests battery optimization exemption for the app.
     * Fires only once during initial setup/onboarding unless forcePrompt is true.
     */
    fun requestBatteryExemption(activity: Activity, forcePrompt: Boolean = false): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) return false
        val pm = activity.getSystemService(PowerManager::class.java) ?: return false

        if (!pm.isIgnoringBatteryOptimizations(activity.packageName)) {
            if (forcePrompt || !hasPrompted(activity)) {
                setPrompted(activity)
                try {
                    val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                        data = Uri.parse("package:${activity.packageName}")
                    }
                    activity.startActivity(intent)
                    Log.i(TAG, "Battery optimization exemption request intent launched.")
                    return true
                } catch (e: Exception) {
                    Log.w(TAG, "Direct exemption request failed, falling back to ignore battery optimization settings: ${e.message}")
                    try {
                        val fallbackIntent = Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
                        activity.startActivity(fallbackIntent)
                        return true
                    } catch (e2: Exception) {
                        Log.e(TAG, "Failed launching battery settings: ${e2.message}", e2)
                    }
                }
            }
        }
        return false
    }
}
