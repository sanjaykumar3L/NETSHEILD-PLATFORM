package com.netshield.defense.wifi

import com.netshield.defense.discovery.NetworkBaseline
import com.netshield.defense.discovery.NetworkBaselineManager
import com.netshield.defense.verdict.DetectorResult
import com.netshield.defense.verdict.DetectorStatus

/**
 * EvilTwinDetector evaluates Wi-Fi security profile anomalies against persisted baselines:
 * - Encryption downgrades (WPA3 -> WPA2, WPA2 -> Open) -> CONFIRMED
 * - New BSSID for known SSID with mismatched vendor OUI -> LIKELY
 * - Capabilities match baseline -> CLEAR
 */
class EvilTwinDetector(private val baselineManager: NetworkBaselineManager) {

    companion object {
        private const val DETECTOR_NAME = "EvilTwin"

        fun extractOui(mac: String): String {
            val parts = mac.lowercase().split(":", "-")
            return if (parts.size >= 3) {
                "${parts[0]}:${parts[1]}:${parts[2]}"
            } else {
                ""
            }
        }

        fun parseSecurityTier(capabilities: String): Int {
            val upper = capabilities.uppercase()
            return when {
                upper.contains("SAE") || upper.contains("WPA3") -> 3
                upper.contains("PSK") || upper.contains("WPA2") || upper.contains("WPA") -> 2
                upper.contains("WEP") -> 1
                else -> 0 // Open / None
            }
        }
    }

    fun evaluate(
        ssid: String,
        currentBssid: String,
        currentCapabilities: String
    ): DetectorResult {
        if (currentBssid.isBlank() || currentBssid == "02:00:00:00:00:00") {
            return DetectorResult(
                detectorName = DETECTOR_NAME,
                status = DetectorStatus.COULD_NOT_RUN,
                evidence = "BSSID unavailable or restricted by OS permissions"
            )
        }

        val baseline = baselineManager.getBaseline(currentBssid)

        // 1. If baseline for this exact BSSID exists, check capability downgrade
        if (baseline != null) {
            val storedTier = parseSecurityTier(baseline.capabilities)
            val currentTier = parseSecurityTier(currentCapabilities)

            if (storedTier > currentTier && currentTier < 3) {
                val storedDesc = getTierDescription(storedTier)
                val currentDesc = getTierDescription(currentTier)
                return DetectorResult(
                    detectorName = DETECTOR_NAME,
                    status = DetectorStatus.CONFIRMED,
                    evidence = "Encryption downgrade detected! Network downgraded from $storedDesc to $currentDesc"
                )
            }

            return DetectorResult(
                detectorName = DETECTOR_NAME,
                status = DetectorStatus.CLEAR,
                evidence = "Wi-Fi capabilities ($currentCapabilities) match known baseline for $ssid"
            )
        }

        // 2. Exact BSSID baseline not found — check if other baselines exist for this SSID
        // To detect rogue AP / evil twin clone with same SSID but different BSSID & OUI (Directive Section 5)
        if (ssid.isNotBlank()) {
            val knownBaselines = baselineManager.getBaselinesForSsid(ssid)
            if (knownBaselines.isNotEmpty()) {
                val currentTier = parseSecurityTier(currentCapabilities)
                val highestKnownTier = knownBaselines.maxOfOrNull { parseSecurityTier(it.capabilities) } ?: 0

                // 2a. Encryption downgraded (e.g. WPA3 -> WPA2 or WPA2 -> Open) for the same SSID -> CONFIRMED
                if (highestKnownTier > currentTier) {
                    val storedDesc = getTierDescription(highestKnownTier)
                    val currentDesc = getTierDescription(currentTier)
                    return DetectorResult(
                        detectorName = DETECTOR_NAME,
                        status = DetectorStatus.CONFIRMED,
                        evidence = "Encryption downgrade detected for SSID '$ssid'! Network downgraded from $storedDesc to $currentDesc"
                    )
                }

                // 2b. Same SSID, matching encryption, but mismatched vendor OUI pattern vs known APs -> LIKELY
                val currentOui = extractOui(currentBssid)
                val knownOuis = knownBaselines.map { extractOui(it.bssid) }.filter { it.isNotBlank() }.toSet()
                if (currentOui.isNotBlank() && knownOuis.isNotEmpty() && !knownOuis.contains(currentOui)) {
                    return DetectorResult(
                        detectorName = DETECTOR_NAME,
                        status = DetectorStatus.LIKELY,
                        evidence = "New BSSID $currentBssid for SSID '$ssid' has mismatched vendor OUI ($currentOui vs known $knownOuis) — possible rogue AP"
                    )
                }
            }
        }

        return DetectorResult(
            detectorName = DETECTOR_NAME,
            status = DetectorStatus.CLEAR,
            evidence = "No suspicious evil-twin anomalies detected for $ssid ($currentBssid)"
        )
    }

    private fun getTierDescription(tier: Int): String {
        return when (tier) {
            3 -> "WPA3 (SAE)"
            2 -> "WPA2/WPA (PSK)"
            1 -> "WEP"
            else -> "Open / Unencrypted"
        }
    }
}
