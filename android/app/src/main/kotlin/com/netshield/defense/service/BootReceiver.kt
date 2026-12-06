package com.netshield.defense.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log

/**
 * BootReceiver resumes the NetShield GuardService after device reboot.
 */
class BootReceiver : BroadcastReceiver() {
    companion object {
        private const val TAG = "BootReceiver"
    }

    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action == Intent.ACTION_BOOT_COMPLETED && GuardService.isEnabled(context)) {
            Log.i(TAG, "Device reboot completed; starting NetShield GuardService.")
            try {
                GuardService.startService(context)
            } catch (e: Exception) {
                Log.e(TAG, "Failed to start GuardService after boot: ${e.message}", e)
            }
        }
    }
}

