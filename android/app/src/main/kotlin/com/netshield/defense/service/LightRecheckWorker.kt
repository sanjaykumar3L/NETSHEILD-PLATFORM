package com.netshield.defense.service

import android.content.Context
import android.util.Log
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import java.util.concurrent.TimeUnit

/**
 * LightRecheckWorker provides Doze-aware, power-efficient periodic security verification
 * as specified in NetShield Directive Section 3B.2.
 * Runs on a 15-minute interval when connected to a network.
 */
class LightRecheckWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {

    companion object {
        private const val TAG = "LightRecheckWorker"
        private const val WORK_NAME = "netshield_recheck"

        fun schedulePeriodicRecheck(context: Context) {
            try {
                val constraints = Constraints.Builder()
                    .setRequiredNetworkType(NetworkType.CONNECTED)
                    .build()

                val workRequest = PeriodicWorkRequestBuilder<LightRecheckWorker>(15, TimeUnit.MINUTES)
                    .setConstraints(constraints)
                    .build()

                WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                    WORK_NAME,
                    ExistingPeriodicWorkPolicy.KEEP,
                    workRequest
                )
                Log.i(TAG, "LightRecheckWorker successfully scheduled with WorkManager (15 min interval).")
            } catch (e: Exception) {
                Log.w(TAG, "Could not schedule LightRecheckWorker: ${e.message}")
            }
        }

        fun cancelPeriodicRecheck(context: Context) {
            try {
                WorkManager.getInstance(context).cancelUniqueWork(WORK_NAME)
                Log.i(TAG, "LightRecheckWorker cancelled.")
            } catch (e: Exception) {
                Log.w(TAG, "Could not cancel LightRecheckWorker: ${e.message}")
            }
        }
    }

    override suspend fun doWork(): Result {
        Log.d(TAG, "Executing scheduled background security recheck...")
        return try {
            DetectorSweepCoordinator.runFullDetectorSweep(applicationContext)
            Result.success()
        } catch (e: Exception) {
            Log.e(TAG, "Background recheck encounter error: ${e.message}", e)
            Result.retry()
        }
    }
}
