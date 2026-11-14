package com.netshield.defense.mitm

import com.netshield.defense.verdict.DetectorResult
import com.netshield.defense.verdict.DetectorStatus
import java.util.concurrent.ConcurrentHashMap

data class CachedProbeResult(
    val bssid: String,
    val result: DetectorResult,
    val expiresAt: Long
) {
    fun isExpired(): Boolean = System.currentTimeMillis() > expiresAt
}

/**
 * BadSslCache caches BadSslProber results per-BSSID for 24 hours (86,400,000ms)
 * as specified in NetShield Directive Section 3.3.
 * Prevents redundant costly network round-trips during background sweeps.
 */
object BadSslCache {
    private const val DEFAULT_TTL_MS = 24 * 60 * 60 * 1000L // 24 hours per spec §3.3

    private val cache = ConcurrentHashMap<String, CachedProbeResult>()

    fun get(bssid: String): DetectorResult? {
        val normalized = bssid.lowercase()
        val entry = cache[normalized] ?: return null
        if (entry.isExpired()) {
            cache.remove(normalized)
            return null
        }
        return entry.result
    }

    fun put(bssid: String, result: DetectorResult, ttlMs: Long = DEFAULT_TTL_MS) {
        val normalized = bssid.lowercase()
        cache[normalized] = CachedProbeResult(
            bssid = normalized,
            result = result,
            expiresAt = System.currentTimeMillis() + ttlMs
        )
    }

    fun invalidate(bssid: String) {
        cache.remove(bssid.lowercase())
    }

    fun clear() {
        cache.clear()
    }
}
