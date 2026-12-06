package com.netshield.defense.service

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiManager
import android.os.Build
import android.util.Log
import com.netshield.defense.discovery.ArpScanner
import com.netshield.defense.discovery.NetworkBaselineManager
import com.netshield.defense.dns.DnsIntegrityChecker
import com.netshield.defense.mitm.BadSslCache
import com.netshield.defense.mitm.BadSslProber
import com.netshield.defense.notification.NotificationHelper
import com.netshield.defense.persistence.LedgerPersistenceManager
import com.netshield.defense.verdict.DetectorResult
import com.netshield.defense.verdict.DetectorStatus
import com.netshield.defense.verdict.NetworkVerdict
import com.netshield.defense.verdict.TieredVerdictEngine
import com.netshield.defense.wifi.EvilTwinDetector
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * DetectorSweepCoordinator coordinates all security detectors as specified in
 * NetShield Directive Section 3B.1.
 *
 * Runs event-driven sweeps on Wi-Fi connection events rather than continuous tight polling.
 * Computes tiered network verdicts and routes emergency disconnect alerts only on CONFIRMED threats.
 */
object DetectorSweepCoordinator {
    private const val TAG = "SweepCoordinator"

    private val coordinatorScope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private val sweepMutex = Mutex()

    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var isRegistered = false
    private val owners = mutableSetOf<Any>()

    @Volatile
    var lastSweepResults: List<DetectorResult> = emptyList()
        private set

    @Volatile
    var lastVerdict: NetworkVerdict = NetworkVerdict.UNKNOWN
        private set

    var isArpScannerEnabled: Boolean = true
    var isBadSslProberEnabled: Boolean = true
    var isDnsIntegrityEnabled: Boolean = true
    var isEvilTwinEnabled: Boolean = true
    var isPortCanaryEnabled: Boolean = true
    var isWifiDisconnectEnabled: Boolean = true
    @Deprecated("Renamed in Finding C8 for naming honesty")
    var isWifiDeauthEnabled: Boolean
        get() = isWifiDisconnectEnabled
        set(value) { isWifiDisconnectEnabled = value }

    fun setDetectorEnabled(detector: String, enabled: Boolean): Boolean {
        return when (detector.trim()) {
            "ArpScanner" -> { isArpScannerEnabled = enabled; true }
            "BadSslProber" -> { isBadSslProberEnabled = enabled; true }
            "DnsIntegrity" -> { isDnsIntegrityEnabled = enabled; true }
            "EvilTwin" -> { isEvilTwinEnabled = enabled; true }
            "PortCanary" -> { isPortCanaryEnabled = enabled; true }
            "WifiDisconnect", "WifiDeauth" -> { isWifiDisconnectEnabled = enabled; true }
            else -> {
                Log.w(TAG, "Unrecognized detector ID: '$detector'. Only canonical IDs are accepted.")
                false
            }
        }
    }

    /**
     * Pure function evaluating BadSSL probe results and user CA audit findings into a DetectorResult.
     */
    fun evaluateBadSsl(
        userCaFound: Boolean,
        userCaDetails: String = "User-installed CA detected",
        probeResults: List<Map<String, Any?>>,
        rogueCaFound: Boolean = false,
        rogueCaEndpoint: String = ""
    ): DetectorResult {
        return if (rogueCaFound) {
            DetectorResult(
                detectorName = "BadSslProber",
                status = DetectorStatus.CONFIRMED,
                evidence = "Untrusted SSL certificate accepted on $rogueCaEndpoint! Rogue CA or proxy active."
            )
        } else if (userCaFound) {
            DetectorResult(
                detectorName = "BadSslProber",
                status = DetectorStatus.LIKELY,
                evidence = "$userCaDetails — TLS interception is possible."
            )
        } else if (probeResults.any { it["mitmDetected"] == true }) {
            DetectorResult(
                detectorName = "BadSslProber",
                status = DetectorStatus.CONFIRMED,
                evidence = "Untrusted certificate accepted by TLS stack (MITM detected)"
            )
        } else if (probeResults.isNotEmpty() && probeResults.all { it["isSecure"] == true }) {
            DetectorResult(
                detectorName = "BadSslProber",
                status = DetectorStatus.CLEAR,
                evidence = "TLS validation intact: untrusted certificates properly rejected across all endpoints."
            )
        } else if (probeResults.any { it["couldNotRun"] == true }) {
            DetectorResult(
                detectorName = "BadSslProber",
                status = DetectorStatus.COULD_NOT_RUN,
                evidence = "Canary endpoint unreachable (network/timeout); TLS interception verification could not complete."
            )
        } else {
            DetectorResult(
                detectorName = "BadSslProber",
                status = DetectorStatus.COULD_NOT_RUN,
                evidence = "Probe could not establish remote connection."
            )
        }
    }

    val canaries = java.util.concurrent.CopyOnWriteArraySet<com.netshield.defense.canary.PortCanaryServer>()
    val receivers = java.util.concurrent.CopyOnWriteArraySet<com.netshield.defense.deauth.WifiDisconnectReceiver>()

    private fun observeCanaries(): DetectorResult {
        val results = canaries.map { it.observation() }
        val active = results.filter { it.status != DetectorStatus.COULD_NOT_RUN }
        val observations = results.filterNot { it.evidence.endsWith("Monitor stopped.") }.ifEmpty { results }
        val status = active.firstOrNull { it.status == DetectorStatus.CONFIRMED }?.status
            ?: if (observations.any { it.status == DetectorStatus.COULD_NOT_RUN }) DetectorStatus.COULD_NOT_RUN else active.firstOrNull()?.status ?: DetectorStatus.COULD_NOT_RUN
        return DetectorResult("PortCanary", status,
            observations.joinToString(" ") { it.evidence }.ifEmpty { "No port monitor is running." })
    }

    private fun observeDisconnects(): DetectorResult {
        val active = receivers.map { it.getStatus() }.filter { it["isMonitoring"] == true }
        if (active.isEmpty()) return DetectorResult("WifiDisconnect", DetectorStatus.COULD_NOT_RUN,
            "Disconnect monitor is stopped or registration failed.")
        val count = active.maxOf { it["disconnectsInLast60s"] as Int }
        val last = active.maxOf { it["lastDisconnectAt"] as Long }
        val status = if (active.any { it["recentAnomaly"] == true }) DetectorStatus.LIKELY else DetectorStatus.CLEAR
        val evidence = if (last > 0) "Last disconnect: ${java.util.Date(last)}." else "No disconnect recorded this session."
        return DetectorResult("WifiDisconnect", status, "Monitoring. $count disconnects observed in the last 60 seconds. $evidence")
    }

    var onSweepCompletedListener: ((List<DetectorResult>, NetworkVerdict) -> Unit)? = null

    /**
     * Registers the event-driven Wi-Fi connection callback.
     */
    @Synchronized
    fun start(context: Context, owner: Any) {
        owners.add(owner)
        if (isRegistered) return

        try {
            val cm = context.getSystemService(ConnectivityManager::class.java) ?: return
            val request = NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                .build()

            networkCallback = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    Log.i(TAG, "Wi-Fi network connected: running event-driven sweep.")
                    coordinatorScope.launch {
                        runFullDetectorSweep(context.applicationContext)
                    }
                }

                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                        Log.d(TAG, "Wi-Fi capabilities changed: evaluating sweep.")
                    }
                }

                override fun onLost(network: Network) {
                    Log.i(TAG, "Wi-Fi disconnected.")
                }
            }

            cm.registerNetworkCallback(request, networkCallback!!)
            isRegistered = true

            // Schedule periodic 15-min recheck with WorkManager
            LightRecheckWorker.schedulePeriodicRecheck(context)
            Log.i(TAG, "DetectorSweepCoordinator active with event-driven callback.")
        } catch (e: Exception) {
            Log.e(TAG, "Failed to register network callback: ${e.message}", e)
        }
    }

    @Synchronized
    fun stop(context: Context, owner: Any) {
        owners.remove(owner)
        if (owners.isNotEmpty() || !isRegistered) return
        try {
            val cm = context.getSystemService(ConnectivityManager::class.java)
            networkCallback?.let { cm?.unregisterNetworkCallback(it) }
            networkCallback = null
            isRegistered = false
            LightRecheckWorker.cancelPeriodicRecheck(context)
            Log.i(TAG, "DetectorSweepCoordinator stopped.")
        } catch (e: Exception) {
            Log.w(TAG, "Error unregistering network callback: ${e.message}")
        }
    }

    /**
     * Executes a full sweep across all active security detectors:
     * 1. ARP / Gateway Baseline & Duplicate MAC
     * 2. BadSSL MITM Probe (with BSSID caching)
     * 3. DNS Integrity Check (Local vs DoH)
     * 4. Evil-Twin / Security Downgrade Check
     * 5. Inbound Port Canary Status
     * 6. Wi-Fi Disconnect Anomaly Status
     */
    suspend fun runFullDetectorSweep(context: Context): Pair<List<DetectorResult>, NetworkVerdict> =
        sweepMutex.withLock {
            val results = mutableListOf<DetectorResult>()
            val baselineManager = NetworkBaselineManager(context)

            val wifiManager = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
            val connectionInfo = @Suppress("DEPRECATION") wifiManager?.connectionInfo
            val currentBssid = connectionInfo?.bssid ?: ""
            val currentSsid = connectionInfo?.ssid?.replace("\"", "") ?: ""
            val currentIpInt = connectionInfo?.ipAddress ?: 0
            val gatewayIp = if (currentIpInt != 0) {
                // Approximate gateway IP (subnet .1)
                "${currentIpInt and 0xFF}.${(currentIpInt shr 8) and 0xFF}.${(currentIpInt shr 16) and 0xFF}.1"
            } else {
                "192.168.1.1"
            }

            // Extract security capabilities from ScanResult or connectionInfo
            val scanResult = try {
                wifiManager?.scanResults?.find {
                    it.BSSID.equals(currentBssid, ignoreCase = true)
                }
            } catch (_: SecurityException) {
                null
            }
            val currentCapabilities = scanResult?.capabilities
                ?: if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && connectionInfo != null) {
                    when (connectionInfo.currentSecurityType) {
                        4 -> "WPA3-SAE"
                        2 -> "WPA2-PSK"
                        1 -> "WEP"
                        0 -> "Open"
                        else -> "WPA2-PSK"
                    }
                } else if (connectionInfo != null && connectionInfo.networkId != -1) {
                    "WPA2-PSK"
                } else {
                    "Open"
                }

            // --- 1. ARP Scanner & Baseline Verification ---
            if (isArpScannerEnabled && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                results.add(DetectorResult("ArpScanner", DetectorStatus.COULD_NOT_RUN,
                    "ARP verification unavailable on Android 10 and above."))
            } else if (!isArpScannerEnabled) {
                results.add(DetectorResult("ArpScanner", DetectorStatus.COULD_NOT_RUN, "Detector disabled in Settings."))
            } else {
                try {
                    val scanReport = ArpScanner.scanSubnet(context, timeoutMs = 150)
                    if (scanReport.couldNotRun) {
                        results.add(
                            DetectorResult(
                                detectorName = "ArpScanner",
                                status = DetectorStatus.COULD_NOT_RUN,
                                evidence = scanReport.failureReason
                                    ?: "OS restrictions prevent ARP table access on Android 10+ (fewer than 2 physical MACs resolved)."
                            )
                        )
                    } else if (scanReport.arpSpoofDetected) {
                        results.add(
                            DetectorResult(
                                detectorName = "ArpScanner",
                                status = DetectorStatus.CONFIRMED,
                                evidence = "Live ARP Poisoning detected! Rogue MAC ${scanReport.spoofedMac} claimed colliding IPs ${scanReport.collidingIps}"
                            )
                        )
                    } else {
                        // Evaluate against persisted baseline for this BSSID
                        val gatewayMac = scanReport.devices.firstOrNull { it.isGateway }?.mac
                            ?: scanReport.devices.firstOrNull()?.mac
                            ?: ""
                        val baselineResult = baselineManager.evaluateGatewayBaseline(
                            bssid = currentBssid,
                            ssid = currentSsid,
                            gatewayIp = gatewayIp,
                            gatewayMac = gatewayMac,
                            capabilities = currentCapabilities
                        )
                        results.add(
                            DetectorResult(
                                detectorName = "ArpScanner",
                                status = baselineResult.status,
                                evidence = baselineResult.evidence
                            )
                        )
                    }
                } catch (e: Exception) {
                    results.add(
                        DetectorResult(
                            detectorName = "ArpScanner",
                            status = DetectorStatus.COULD_NOT_RUN,
                            evidence = "ARP scan failed: ${e.message}"
                        )
                    )
                }
            }

            // --- 2. BadSSL TLS Interception Probe (Cached) ---
            if (!isBadSslProberEnabled) {
                results.add(DetectorResult("BadSslProber", DetectorStatus.COULD_NOT_RUN, "Detector disabled in Settings."))
            } else {
                try {
                    val cached = if (currentBssid.isNotBlank()) BadSslCache.get(currentBssid) else null
                    if (cached != null) {
                        results.add(cached)
                    } else {
                        var rogueCaFound = false
                        var rogueCaEndpoint = ""
                        var userCaFound = false
                        var userCaDetails = ""
                        val probeResults = BadSslProber.runProbe { threat ->
                            val tType = threat["type"]?.toString() ?: ""
                            if (tType == "ROGUE_CA_ALERT") {
                                rogueCaFound = true
                                rogueCaEndpoint = threat["endpoint"]?.toString() ?: ""
                            } else if (tType == "USER_CA_ALERT") {
                                userCaFound = true
                                userCaDetails = threat["message"]?.toString() ?: "User-installed CA detected"
                            }
                        }

                        val probeResult = evaluateBadSsl(
                            userCaFound = userCaFound,
                            userCaDetails = userCaDetails,
                            probeResults = probeResults,
                            rogueCaFound = rogueCaFound,
                            rogueCaEndpoint = rogueCaEndpoint
                        )

                        if (currentBssid.isNotBlank()) {
                            BadSslCache.put(currentBssid, probeResult)
                        }
                        results.add(probeResult)
                    }
                } catch (e: Exception) {
                    results.add(
                        DetectorResult(
                            detectorName = "BadSslProber",
                            status = DetectorStatus.COULD_NOT_RUN,
                            evidence = "BadSSL probe error: ${e.message}"
                        )
                    )
                }
            }

            // --- 3. DNS Integrity Checker ---
            if (!isDnsIntegrityEnabled) {
                results.add(DetectorResult("DnsIntegrity", DetectorStatus.COULD_NOT_RUN, "Detector disabled in Settings."))
            } else {
                try {
                    val dnsResult = DnsIntegrityChecker.checkDnsIntegrity("cloudflare.com")
                    results.add(dnsResult)
                } catch (e: Exception) {
                    results.add(
                        DetectorResult(
                            detectorName = "DnsIntegrity",
                            status = DetectorStatus.COULD_NOT_RUN,
                            evidence = "DNS verification error: ${e.message}"
                        )
                    )
                }
            }

            // --- 4. Evil-Twin / Security Downgrade Detector ---
            if (!isEvilTwinEnabled) {
                results.add(DetectorResult("EvilTwin", DetectorStatus.COULD_NOT_RUN, "Detector disabled in Settings."))
            } else {
                try {
                    val evilTwinDetector = EvilTwinDetector(baselineManager)
                    val evilTwinResult = evilTwinDetector.evaluate(currentSsid, currentBssid, currentCapabilities)
                    results.add(evilTwinResult)
                } catch (e: Exception) {
                    results.add(
                        DetectorResult(
                            detectorName = "EvilTwin",
                            status = DetectorStatus.COULD_NOT_RUN,
                            evidence = "Evil-Twin check error: ${e.message}"
                        )
                    )
                }
            }

            // --- 5. Inbound Port Canary Status ---
            if (!isPortCanaryEnabled) {
                results.add(DetectorResult("PortCanary", DetectorStatus.COULD_NOT_RUN, "Detector disabled in Settings."))
            } else {
                results.add(observeCanaries())
            }

            // --- 6. Wi-Fi Disconnect Anomaly Status ---
            if (!isWifiDisconnectEnabled) {
                results.add(DetectorResult("WifiDisconnect", DetectorStatus.COULD_NOT_RUN, "Detector disabled in Settings."))
            } else {
                results.add(observeDisconnects())
            }

            // Compute overall verdict
            val verdict = TieredVerdictEngine.computeVerdict(results)
            lastSweepResults = results
            lastVerdict = verdict

            // Directive Section 4: If verdict == UNSAFE, trigger disconnect offer
            if (verdict == NetworkVerdict.UNSAFE) {
                val confirmedThreat = results.firstOrNull { it.status == DetectorStatus.CONFIRMED }
                val threatName = confirmedThreat?.detectorName ?: "CONFIRMED_ATTACK"
                val evidence = confirmedThreat?.evidence ?: "Active network intrusion confirmed."

                NotificationHelper.showThreatNotification(
                    context = context,
                    title = "CRITICAL: $threatName INTRUSION!",
                    message = evidence,
                    threatType = threatName
                )

                // Persist confirmed incident to private storage (Directive Section 7)
                LedgerPersistenceManager.persistBlock(
                    context,
                    mapOf(
                        "timestamp" to System.currentTimeMillis(),
                        "threatType" to threatName,
                        "verdict" to verdict.name,
                        "evidence" to evidence,
                        "bssid" to currentBssid,
                        "ssid" to currentSsid
                    )
                )
            }

            onSweepCompletedListener?.invoke(results, verdict)
            Pair(results, verdict)
        }
}
