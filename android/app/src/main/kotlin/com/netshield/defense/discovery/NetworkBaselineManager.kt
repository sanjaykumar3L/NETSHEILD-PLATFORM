package com.netshield.defense.discovery

import android.content.Context
import android.content.SharedPreferences
import com.netshield.defense.verdict.DetectorResult
import com.netshield.defense.verdict.DetectorStatus
import org.json.JSONObject

data class NetworkBaseline(
    val bssid: String,
    val ssid: String,
    val gatewayIp: String,
    val gatewayMac: String,
    val capabilities: String,
    val firstSeenTimestamp: Long
)

/**
 * NetworkBaselineManager manages persisted per-network baselines as specified in Directive Section 2.
 * It prevents false-positive alerts on first connection and detects gateway MAC impersonation
 * on subsequent connections to the same BSSID.
 */
class NetworkBaselineManager(context: Context) {
    companion object {
        private const val PREFS_NAME = "netshield_network_baselines"
    }

    private val prefs: SharedPreferences =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    /**
     * Checks gateway baseline for the connected network.
     * Returns a DetectorResult:
     * - First connection: Stores baseline silently, returns CLEAR.
     * - Subsequent connection with identical gateway MAC: returns CLEAR.
     * - Subsequent connection with differing gateway MAC: returns CONFIRMED (gateway impersonation).
     */
    fun evaluateGatewayBaseline(
        bssid: String,
        ssid: String = "",
        gatewayIp: String = "",
        gatewayMac: String = "",
        capabilities: String = ""
    ): DetectorResult {
        if (bssid.isBlank() || bssid == "02:00:00:00:00:00") {
            return DetectorResult(
                detectorName = "ArpBaseline",
                status = DetectorStatus.COULD_NOT_RUN,
                evidence = "BSSID unavailable or permission restricted"
            )
        }

        val normalizedBssid = bssid.lowercase()
        val normalizedMac = gatewayMac.lowercase()
        val existingJson = prefs.getString(normalizedBssid, null)

        if (existingJson == null) {
            // First seen: store baseline silently without alerting
            val newBaseline = JSONObject().apply {
                put("bssid", normalizedBssid)
                put("ssid", ssid)
                put("gatewayIp", gatewayIp)
                put("gatewayMac", normalizedMac)
                put("capabilities", capabilities)
                put("firstSeenTimestamp", System.currentTimeMillis())
            }
            // M11 Fix: Synchronous disk write requirement - commit() writes immediately to disk, preventing baseline loss on unexpected termination/crash
            prefs.edit().putString(normalizedBssid, newBaseline.toString()).commit()

            return DetectorResult(
                detectorName = "ArpBaseline",
                status = DetectorStatus.CLEAR,
                evidence = "Baseline established for BSSID $normalizedBssid (Gateway $gatewayIp -> $normalizedMac, Caps: $capabilities)"
            )
        }

        // Existing baseline found: verify gateway MAC integrity and capability downgrade
        val stored = JSONObject(existingJson)
        val storedMac = stored.optString("gatewayMac", "").lowercase()
        val storedCaps = stored.optString("capabilities", "")

        val storedTier = com.netshield.defense.wifi.EvilTwinDetector.parseSecurityTier(storedCaps)
        val currentTier = com.netshield.defense.wifi.EvilTwinDetector.parseSecurityTier(capabilities)

        return if (storedMac.isNotEmpty() && normalizedMac.isNotEmpty() && storedMac != normalizedMac) {
            DetectorResult(
                detectorName = "ArpBaseline",
                status = DetectorStatus.CONFIRMED,
                evidence = "Gateway MAC altered! Expected $storedMac, observed $normalizedMac (Gateway Impersonation)"
            )
        } else if (storedTier > currentTier) {
            DetectorResult(
                detectorName = "EvilTwin",
                status = DetectorStatus.CONFIRMED,
                evidence = "Encryption downgrade detected for BSSID $normalizedBssid! Baseline: $storedCaps, Current: $capabilities"
            )
        } else {
            DetectorResult(
                detectorName = "ArpBaseline",
                status = DetectorStatus.CLEAR,
                evidence = "Gateway MAC ($normalizedMac) matches established baseline for $normalizedBssid"
            )
        }
    }

    fun getBaseline(bssid: String): NetworkBaseline? {
        val jsonStr = prefs.getString(bssid.lowercase(), null) ?: return null
        return parseBaseline(jsonStr)
    }

    fun getAllBaselines(): List<NetworkBaseline> {
        val list = mutableListOf<NetworkBaseline>()
        prefs.all.values.forEach { value ->
            if (value is String) {
                parseBaseline(value)?.let { list.add(it) }
            }
        }
        return list
    }

    fun getBaselinesForSsid(ssid: String): List<NetworkBaseline> {
        if (ssid.isBlank()) return emptyList()
        val normalizedSsid = ssid.replace("\"", "").trim()
        return getAllBaselines().filter {
            it.ssid.replace("\"", "").trim().equals(normalizedSsid, ignoreCase = true)
        }
    }

    private fun parseBaseline(jsonStr: String): NetworkBaseline? {
        return try {
            val obj = JSONObject(jsonStr)
            NetworkBaseline(
                bssid = obj.optString("bssid"),
                ssid = obj.optString("ssid"),
                gatewayIp = obj.optString("gatewayIp"),
                gatewayMac = obj.optString("gatewayMac"),
                capabilities = obj.optString("capabilities"),
                firstSeenTimestamp = obj.optLong("firstSeenTimestamp")
            )
        } catch (_: Exception) {
            null
        }
    }

    fun clearAllBaselines() {
        prefs.edit().clear().apply()
    }
}

