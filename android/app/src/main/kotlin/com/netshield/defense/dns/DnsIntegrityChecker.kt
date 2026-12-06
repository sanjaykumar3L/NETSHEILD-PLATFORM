package com.netshield.defense.dns

import android.util.Log
import com.netshield.defense.verdict.DetectorResult
import com.netshield.defense.verdict.DetectorStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.withContext
import okhttp3.Dns
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.net.Inet4Address
import java.net.InetAddress
import java.net.Proxy
import java.net.UnknownHostException
import java.util.concurrent.TimeUnit

/** Compares system IPv4 DNS answers with two authenticated DoH resolvers. */
object DnsIntegrityChecker {
    private const val TAG = "DnsIntegrityChecker"
    private val targetDomains = listOf(
        "cloudflare.com", "google.com", "microsoft.com", "apple.com",
        "amazon.com", "wikipedia.org", "mozilla.org", "akamai.com"
    )
    private val endpoints = listOf(
        "https://1.1.1.1/dns-query".toHttpUrl(),
        "https://dns.google/resolve".toHttpUrl()
    )
    private val googleBootstrap = listOf(
        InetAddress.getByAddress(byteArrayOf(8, 8, 8, 8)),
        InetAddress.getByAddress(byteArrayOf(8, 8, 4, 4)),
        InetAddress.getByAddress(byteArrayOf(0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0x88.toByte(), 0x88.toByte()))
    )
    private val dohClient = OkHttpClient.Builder()
        .dns(object : Dns {
            override fun lookup(hostname: String): List<InetAddress> = when (hostname) {
                "dns.google" -> googleBootstrap
                "1.1.1.1" -> listOf(InetAddress.getByAddress(byteArrayOf(1, 1, 1, 1)))
                else -> throw UnknownHostException(hostname)
            }
        })
        .proxy(Proxy.NO_PROXY)
        .followRedirects(false)
        .callTimeout(4, TimeUnit.SECONDS)
        .build()

    suspend fun checkDnsIntegrity(): DetectorResult = withContext(Dispatchers.IO) {
        val results = targetDomains.map { domain ->
            async {
                val local = try {
                    InetAddress.getAllByName(domain).filterIsInstance<Inet4Address>()
                } catch (_: UnknownHostException) {
                    emptyList()
                }

                if (local.isEmpty()) {
                    DetectorResult("DnsIntegrity", DetectorStatus.COULD_NOT_RUN, "Local lookup unavailable for $domain.")
                } else {
                    val answers = endpoints.map { endpoint -> async { queryDoh(endpoint, domain) } }.awaitAll()
                    evaluateResolverResponses(domain, local, answers)
                }
            }
        }.awaitAll()
        val finding = results.firstOrNull { it.status == DetectorStatus.CONFIRMED }
            ?: results.firstOrNull { it.status == DetectorStatus.LIKELY }
            ?: results.firstOrNull { it.status == DetectorStatus.COULD_NOT_RUN }
        finding ?: DetectorResult("DnsIntegrity", DetectorStatus.CLEAR,
            "Both DoH resolvers answered for all ${results.size} domains. No private-address anomalies observed.")
    }

    internal fun evaluateResolverResponses(
        domain: String, local: List<InetAddress>, answers: List<List<String>>
    ): DetectorResult {
        if (answers.any { it.any(::isPrivateOrBogonIpString) }) {
            return DetectorResult("DnsIntegrity", DetectorStatus.LIKELY,
                "An authenticated DoH resolver returned a non-public address for $domain.")
        }
        if (answers.size != endpoints.size || answers.any { it.isEmpty() }) {
            return DetectorResult("DnsIntegrity", DetectorStatus.COULD_NOT_RUN,
                "Both DoH resolvers did not return comparable IPv4 answers for $domain.")
        }
        return evaluateDnsResult(domain, local, answers.flatten())
    }

    /**
     * Pure evaluation logic comparing local resolver addresses against DoH verified answers.
     */
    fun evaluateDnsResult(
        targetDomain: String,
        localAddresses: List<InetAddress>,
        dohIpStrings: List<String>
    ): DetectorResult {
        if (localAddresses.isEmpty() || dohIpStrings.isEmpty()) {
            return DetectorResult(
                detectorName = "DnsIntegrity",
                status = DetectorStatus.COULD_NOT_RUN,
                evidence = "Could not resolve DNS records for comparison"
            )
        }

        val localIpStrings = localAddresses.map { it.hostAddress }

        val anyLocalIsPrivate = localAddresses.any { isPrivateOrBogon(it) }
        val anyDohIsPrivate = dohIpStrings.any { isPrivateOrBogonIpString(it) }
        val anyLocalIsCgnat = localAddresses.any { isCgnat(it) }

        if (anyDohIsPrivate) {
            return DetectorResult(
                detectorName = "DnsIntegrity",
                status = DetectorStatus.LIKELY,
                evidence = "DoH returned non-public addresses for $targetDomain; local DNS hijacking could not be confirmed."
            )
        }

        if (anyLocalIsPrivate) {
            return DetectorResult(
                detectorName = "DnsIntegrity",
                status = DetectorStatus.CONFIRMED,
                evidence = "Local DNS returned private addresses $localIpStrings for $targetDomain while both DoH references returned public addresses."
            )
        }

        if (anyLocalIsCgnat) {
            return DetectorResult(
                detectorName = "DnsIntegrity",
                status = DetectorStatus.LIKELY,
                evidence = "CGNAT Shared Address Space ($localIpStrings) returned by local resolver for $targetDomain — possible carrier proxy or walled garden, but not confirmed malicious hijacking."
            )
        }

        val overlap = localIpStrings.toSet().intersect(dohIpStrings.toSet())
        if (overlap.isNotEmpty()) {
            return DetectorResult(
                detectorName = "DnsIntegrity",
                status = DetectorStatus.CLEAR,
                evidence = "Local DNS matches DoH records for $targetDomain ($overlap)"
            )
        }

        return DetectorResult(
            detectorName = "DnsIntegrity",
            status = DetectorStatus.CLEAR,
            evidence = "Local and DoH returned different public IPv4 addresses for $targetDomain. Public address differences alone do not establish DNS tampering."
        )
    }

    private fun queryDoh(endpoint: okhttp3.HttpUrl, domain: String): List<String> {
        val url = endpoint.newBuilder().addQueryParameter("name", domain)
            .addQueryParameter("type", "A").build()
        val request = Request.Builder().url(url).header("Accept", "application/dns-json").build()
        return try {
            dohClient.newCall(request).execute().use { response ->
                if (!response.isSuccessful) return emptyList()
                val body = response.body ?: return emptyList()
                val json = JSONObject(body.string())
                if (json.optInt("Status", -1) != 0 || json.optBoolean("TC")) return emptyList()
                val answers = json.optJSONArray("Answer") ?: return emptyList()
                (0 until answers.length()).mapNotNull { index ->
                    val answer = answers.optJSONObject(index) ?: return@mapNotNull null
                    if (answer.optInt("type") != 1) return@mapNotNull null
                    answer.optString("data").takeIf { parseIpv4(it) != null }
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "DoH request to ${endpoint.host} failed", e)
            emptyList()
        }
    }

    /**
     * Checks if an IP is in RFC 1918 private, loopback, link-local, or bogon space.
     */
    fun isPrivateOrBogon(addr: InetAddress): Boolean {
        if (addr.isSiteLocalAddress || addr.isLoopbackAddress || addr.isLinkLocalAddress || addr.isAnyLocalAddress) {
            return true
        }
        val bytes = addr.address
        if (bytes.size == 4) {
            val b0 = bytes[0].toInt() and 0xFF
            val b1 = bytes[1].toInt() and 0xFF
            // 10.0.0.0/8
            if (b0 == 10) return true
            // 172.16.0.0/12
            if (b0 == 172 && (b1 in 16..31)) return true
            // 192.168.0.0/16
            if (b0 == 192 && b1 == 168) return true
            // 127.0.0.0/8 (Loopback)
            if (b0 == 127) return true
            // 169.254.0.0/16 (Link-local)
            if (b0 == 169 && b1 == 254) return true
            // 0.0.0.0/8
            if (b0 == 0) return true
        }
        return false
    }

    /**
     * Checks if an IP is in RFC 6598 Shared Address Space / Carrier-Grade NAT (100.64.0.0/10).
     */
    fun isCgnat(addr: InetAddress): Boolean {
        val bytes = addr.address
        if (bytes.size == 4) {
            val b0 = bytes[0].toInt() and 0xFF
            val b1 = bytes[1].toInt() and 0xFF
            return (b0 == 100 && (b1 in 64..127))
        }
        return false
    }

    private fun isPrivateOrBogonIpString(ip: String): Boolean =
        parseIpv4(ip)?.let { isPrivateOrBogon(it) || isCgnat(it) } ?: true

    private fun parseIpv4(value: String): InetAddress? {
        val octets = value.split('.')
        if (octets.size != 4) return null
        val bytes = ByteArray(4)
        for ((index, octet) in octets.withIndex()) {
            val number = octet.toIntOrNull()?.takeIf { it in 0..255 } ?: return null
            if (octet != number.toString()) return null
            bytes[index] = number.toByte()
        }
        return InetAddress.getByAddress(bytes)
    }
}
