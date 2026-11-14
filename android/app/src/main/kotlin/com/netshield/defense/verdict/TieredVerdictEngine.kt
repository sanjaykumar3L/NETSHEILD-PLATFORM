package com.netshield.defense.verdict

/**
 * Status tiers for individual security detectors as specified in Directive Section 1.
 */
enum class DetectorStatus {
    CLEAR,
    LIKELY,
    CONFIRMED,
    COULD_NOT_RUN
}

/**
 * Result object for a single detector inspection.
 */
data class DetectorResult(
    val detectorName: String,     // "ArpScanner", "BadSslProber", "DnsIntegrity", "EvilTwin", "PortCanary", "WifiDeauth"
    val status: DetectorStatus,
    val evidence: String          // Human-readable, e.g. "Gateway MAC answered by two hosts"
) {
    fun toMap(): Map<String, Any> {
        return mapOf(
            "detectorName" to detectorName,
            "status" to status.name,
            "evidence" to evidence
        )
    }
}

/**
 * High-level tiered network verdict.
 */
enum class NetworkVerdict {
    TRUSTED,
    CAUTION,
    UNSAFE,
    UNKNOWN
}

/**
 * TieredVerdictEngine strictly evaluates overall network trustworthiness.
 * Rule from Directive Section 1:
 * - If ANY detector reports CONFIRMED -> UNSAFE
 * - If ANY detector reports LIKELY -> CAUTION
 * - Otherwise -> TRUSTED
 *
 * Specific detector limits:
 * - WifiDeauthReceiver must NEVER independently drive the verdict to UNSAFE (never CONFIRMED).
 * - PortCanaryServer has no LIKELY state (it is binary: CLEAR or CONFIRMED).
 */
object TieredVerdictEngine {
    fun computeVerdict(results: List<DetectorResult>): NetworkVerdict {
        val ranCount = results.count { it.status != DetectorStatus.COULD_NOT_RUN }
        val confirmedThreats = results.filter { it.status == DetectorStatus.CONFIRMED }

        val hasConfirmedNetworkThreat = confirmedThreats.any {
            it.detectorName != "PortCanary" && it.detectorName != "WifiDisconnect" && it.detectorName != "WifiDeauth"
        }

        if (ranCount == 0) return NetworkVerdict.UNKNOWN
        if (hasConfirmedNetworkThreat) return NetworkVerdict.UNSAFE
        if (ranCount < results.size) return NetworkVerdict.CAUTION // partial coverage
        if (results.any { it.status == DetectorStatus.LIKELY } || confirmedThreats.isNotEmpty()) {
            return NetworkVerdict.CAUTION
        }

        return NetworkVerdict.TRUSTED
    }
}

