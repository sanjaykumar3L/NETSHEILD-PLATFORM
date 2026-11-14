package com.netshield.defense.mitm

import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.URL
import java.security.KeyStore
import java.security.cert.X509Certificate
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLHandshakeException

/**
 * BadSslProber implements Requirement R3:
 * Live BadSSL MITM Tester & Rogue CA Auditor.
 *
 * Genuinely connects to TLS endpoints with known untrusted certificates:
 * - https://self-signed.badssl.com
 * - https://untrusted-root.badssl.com
 *
 * Expected SECURE behavior:
 * Android platform TrustManager throws [javax.net.ssl.SSLHandshakeException].
 *
 * UNEXPECTED / MITM COMPROMISE behavior:
 * If the connection completes without SSLHandshakeException, a rogue root CA
 * or transparent TLS MITM interception proxy is active on the host device.
 * Triggers a CRITICAL threat alert.
 */
object BadSslProber {
    private const val TAG = "BadSslProber"

    val CANARY_ENDPOINTS = listOf(
        "https://self-signed.badssl.com",
        "https://untrusted-root.badssl.com",
        "https://expired.badssl.com",
        "https://wrong.host.badssl.com"
    )

    data class ProbeResult(
        val endpoint: String,
        val isSecure: Boolean,
        val mitmDetected: Boolean,
        val couldNotRun: Boolean = false,
        val responseCode: Int?,
        val details: String
    ) {
        fun toMap(): Map<String, Any?> = mapOf(
            "endpoint" to endpoint,
            "isSecure" to isSecure,
            "mitmDetected" to mitmDetected,
            "couldNotRun" to couldNotRun,
            "responseCode" to responseCode,
            "details" to details
        )
    }

    /**
     * Executes TLS canary probes to badssl.com endpoints and audits user root CAs.
     */
    suspend fun runProbe(
        onThreatDetected: ((threatPayload: Map<String, Any>) -> Unit)? = null
    ): List<Map<String, Any?>> = withContext(Dispatchers.IO) {
        val results = mutableListOf<Map<String, Any?>>()

        // Step 1: Audit user-installed root CAs in AndroidCAStore (Requirement C6)
        val userCas = auditUserCAs()
        if (userCas.isNotEmpty()) {
            val userAliases = userCas.mapNotNull { it["alias"] }
            Log.w(TAG, "CAUTION: User-installed root CAs found in AndroidCAStore: $userAliases")
            val caPayload = mapOf(
                "type" to "USER_CA_ALERT",
                "severity" to "CAUTION",
                "message" to "User-installed CA detected — TLS interception is possible.",
                "userCas" to userCas,
                "timestamp" to System.currentTimeMillis()
            )
            try {
                onThreatDetected?.invoke(caPayload)
            } catch (e: Exception) {
                Log.e(TAG, "Failed to invoke threat callback for user CA detection: ${e.message}")
            }
        }

        // Step 2: Probe canary endpoints
        for (endpoint in CANARY_ENDPOINTS) {
            val result = probeEndpoint(endpoint)
            val resultMap = result.toMap().toMutableMap()
            if (userCas.isNotEmpty()) {
                resultMap["userCas"] = userCas
            }
            results.add(resultMap)

            if (result.mitmDetected) {
                Log.e(TAG, "CRITICAL: MITM / Rogue CA detected on endpoint: $endpoint")
                val threatPayload = mapOf(
                    "type" to "ROGUE_CA_ALERT",
                    "severity" to "CRITICAL",
                    "endpoint" to endpoint,
                    "responseCode" to (result.responseCode ?: 200),
                    "timestamp" to System.currentTimeMillis()
                )
                try {
                    onThreatDetected?.invoke(threatPayload)
                } catch (e: Exception) {
                    Log.e(TAG, "Failed to invoke threat callback for MITM detection: ${e.message}")
                }
            }
        }

        results
    }

    /**
     * Probes an individual HTTPS endpoint using genuine Android TLS stack.
     */
    private fun probeEndpoint(urlString: String): ProbeResult {
        var connection: HttpsURLConnection? = null
        return try {
            val url = URL(urlString)
            connection = url.openConnection() as HttpsURLConnection
            connection.connectTimeout = 6000
            connection.readTimeout = 6000
            connection.instanceFollowRedirects = false
            connection.useCaches = false
            connection.connect()

            val code = connection.responseCode

            // If we reached here without SSLHandshakeException, the TLS handshake succeeded!
            // This is a CRITICAL security violation: self-signed / untrusted cert was trusted.
            ProbeResult(
                endpoint = urlString,
                isSecure = false,
                mitmDetected = true,
                couldNotRun = false,
                responseCode = code,
                details = "ROGUE_CA_INTERCEPTION: Connection succeeded (HTTP $code). Untrusted certificate was accepted by TLS stack!"
            )
        } catch (e: SSLHandshakeException) {
            // NORMAL SECURE CONDITION: Android correctly rejected invalid cert
            Log.d(TAG, "SSLHandshakeException caught as expected for $urlString: ${e.message}")
            ProbeResult(
                endpoint = urlString,
                isSecure = true,
                mitmDetected = false,
                couldNotRun = false,
                responseCode = null,
                details = "SSLHandshakeException: Certificate correctly rejected by platform TLS stack (${e.javaClass.simpleName})"
            )
        } catch (e: java.security.cert.CertificateException) {
            // Certificate validation exception
            Log.d(TAG, "CertificateException caught as expected for $urlString: ${e.message}")
            ProbeResult(
                endpoint = urlString,
                isSecure = true,
                mitmDetected = false,
                couldNotRun = false,
                responseCode = null,
                details = "CertificateException: Certificate correctly rejected by platform TLS stack (${e.javaClass.simpleName})"
            )
        } catch (e: Exception) {
            // Network error (offline, DNS failure, timeout) - C6 FIX: Non-SSLHandshakeExceptions must NOT be treated as isSecure: true!
            // Treat as COULD_NOT_RUN to eliminate false negative when proxy/firewall blocks badssl.com.
            Log.i(TAG, "Network probe unreachable for $urlString: ${e.javaClass.simpleName} - ${e.message}")
            ProbeResult(
                endpoint = urlString,
                isSecure = false,
                mitmDetected = false,
                couldNotRun = true,
                responseCode = null,
                details = "COULD_NOT_RUN: Endpoint unreachable (${e.javaClass.simpleName}: ${e.message})"
            )
        } finally {
            try { connection?.disconnect() } catch (_: Exception) {}
        }
    }

    /**
     * Audits user-installed root CA certificates in AndroidCAStore.
     * Aliases starting with "user:" represent user-trusted credentials capable
     * of intercepting TLS connections.
     */
    fun auditUserCAs(): List<Map<String, String>> {
        val userCas = mutableListOf<Map<String, String>>()
        try {
            val keyStore = KeyStore.getInstance("AndroidCAStore")
            keyStore.load(null, null)
            val aliases = keyStore.aliases()
            while (aliases.hasMoreElements()) {
                val alias = aliases.nextElement()
                if (alias.startsWith("user:")) {
                    val cert = keyStore.getCertificate(alias) as? X509Certificate
                    userCas.add(
                        mapOf(
                            "alias" to alias,
                            "subject" to (cert?.subjectDN?.name ?: "Unknown Subject"),
                            "issuer" to (cert?.issuerDN?.name ?: "Unknown Issuer"),
                            "serialNumber" to (cert?.serialNumber?.toString(16) ?: "")
                        )
                    )
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "Failed inspecting AndroidCAStore: ${e.message}")
        }
        return userCas
    }
}
