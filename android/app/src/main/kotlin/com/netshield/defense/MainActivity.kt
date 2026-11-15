package com.netshield.defense

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.wifi.WifiManager
import android.os.Bundle
import android.util.Log
import androidx.annotation.NonNull
import com.netshield.defense.battery.BatteryOptimizationHelper
import com.netshield.defense.canary.PortCanaryServer
import com.netshield.defense.crypto.ForensicCryptoManager
import com.netshield.defense.deauth.WifiDisconnectReceiver
import com.netshield.defense.disconnect.EmergencyDisconnectManager
import com.netshield.defense.discovery.ArpScanner
import com.netshield.defense.mitm.BadSslProber
import com.netshield.defense.notification.NotificationHelper
import com.netshield.defense.persistence.LedgerPersistenceManager
import com.netshield.defense.service.DetectorSweepCoordinator
import com.netshield.defense.service.GuardService
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodChannel
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

class MainActivity : FlutterActivity() {
    private val firewallRequest = 4872

    @Deprecated("Uses Android VPN consent result")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == firewallRequest) {
            if (resultCode == android.app.Activity.RESULT_OK) {
                startFirewallService()
            } else {
                com.netshield.defense.firewall.LocalFirewallService.state = "Stopped"
                com.netshield.defense.firewall.LocalFirewallService.details = "VPN permission was not granted."
            }
        }
    }

    private fun startFirewallService() {
        val intent = Intent(this, com.netshield.defense.firewall.LocalFirewallService::class.java)
        androidx.core.content.ContextCompat.startForegroundService(this, intent)
    }

    companion object {
        private const val TAG = "MainActivity"
        private const val SECURITY_CHANNEL = "com.netshield.defense/security_channel"
        private const val EVENTS_CHANNEL = "com.netshield.defense/security_events"
        private const val CONNECTIVITY_CHANNEL = "com.netshield.defense/connectivity_events"
    }

    private val activityScope = CoroutineScope(Dispatchers.Main + SupervisorJob())

    private var eventSink: EventChannel.EventSink? = null
    private var connectivitySink: EventChannel.EventSink? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var portCanary: PortCanaryServer? = null
    private var disconnectReceiver: WifiDisconnectReceiver? = null

    private fun getActiveConnectivityPayload(): Map<String, String> {
        val cm = applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val activeNetwork = cm?.activeNetwork
        val caps = cm?.getNetworkCapabilities(activeNetwork)
        return when {
            caps == null -> mapOf("type" to "none", "transport" to "none", "label" to "No connection")
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> {
                val wifiManager = applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
                @Suppress("DEPRECATION")
                val rawSsid = wifiManager?.connectionInfo?.ssid?.trim('"')
                val label = if (!rawSsid.isNullOrEmpty() && rawSsid != "<unknown ssid>") "Wi-Fi: $rawSsid" else "Wi-Fi connected"
                mapOf("type" to "wifi", "transport" to "wifi", "label" to label)
            }
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> {
                mapOf("type" to "cellular", "transport" to "cellular", "label" to "Mobile data")
            }
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> {
                mapOf("type" to "ethernet", "transport" to "ethernet", "label" to "Ethernet")
            }
            else -> {
                mapOf("type" to "other", "transport" to "other", "label" to "Connected")
            }
        }
    }

    private fun pushConnectivityUpdate() {
        val payload = getActiveConnectivityPayload()
        runOnUiThread {
            connectivitySink?.success(payload)
            eventSink?.success(mapOf(
                "type" to "CONNECTIVITY_CHANGED",
                "transport" to (payload["transport"] ?: "none"),
                "label" to (payload["label"] ?: "No connection")
            ))
        }
    }

    override fun configureFlutterEngine(@NonNull flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)

        val messenger = flutterEngine.dartExecutor.binaryMessenger

        // Initialize Notification Channels
        NotificationHelper.initChannels(applicationContext)

        // Directive Section 3: Battery Optimization Exemption Prompt (prompt once during initial onboarding)
        BatteryOptimizationHelper.requestBatteryExemption(this, forcePrompt = false)

        // 1. Asynchronous Security Threat Event Stream
        EventChannel(messenger, EVENTS_CHANNEL).setStreamHandler(object : EventChannel.StreamHandler {
            override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
                eventSink = events
                Log.d(TAG, "Security EventChannel stream listener registered.")
            }

            override fun onCancel(arguments: Any?) {
                eventSink = null
                Log.d(TAG, "Security EventChannel stream listener canceled.")
            }
        })

        // 2. Real-Time Network Transport Connectivity Stream (Finding H10 Defect 2)
        EventChannel(messenger, CONNECTIVITY_CHANNEL).setStreamHandler(object : EventChannel.StreamHandler {
            override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
                connectivitySink = events
                events?.success(getActiveConnectivityPayload())
                Log.d(TAG, "Connectivity EventChannel stream listener registered.")
            }

            override fun onCancel(arguments: Any?) {
                connectivitySink = null
                Log.d(TAG, "Connectivity EventChannel stream listener canceled.")
            }
        })

        // Real-time network transport callback (Finding H10 Defect 2)
        val cm = applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        try {
            networkCallback = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    pushConnectivityUpdate()
                }

                override fun onLost(network: Network) {
                    pushConnectivityUpdate()
                }

                override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                    pushConnectivityUpdate()
                }
            }
            cm?.registerDefaultNetworkCallback(networkCallback!!)
        } catch (e: Exception) {
            Log.w(TAG, "Failed to register network callback: ${e.message}")
        }

        // Event-driven detector sweep coordinator (Directive Section 3B.1)
        DetectorSweepCoordinator.start(applicationContext)
        DetectorSweepCoordinator.onSweepCompletedListener = { results, verdict ->
            runOnUiThread {
                val payload = mapOf(
                    "type" to "DETECTOR_SWEEP_COMPLETED",
                    "verdict" to verdict.name,
                    "results" to results.map { it.toMap() }
                )
                eventSink?.success(payload)
            }

            // Wire ThreatAlertActivity and Notification on UNSAFE (Finding C9)
            if (verdict == com.netshield.defense.verdict.NetworkVerdict.UNSAFE) {
                val confirmedThreat = results.firstOrNull { it.status == com.netshield.defense.verdict.DetectorStatus.CONFIRMED }
                val title = "SECURITY INTRUSION DETECTED!"
                val message = confirmedThreat?.evidence ?: "Confirmed threat vector intercepted on this connection."
                val threatType = confirmedThreat?.detectorName ?: "CONFIRMED_THREAT"

                NotificationHelper.showThreatNotification(
                    context = applicationContext,
                    title = title,
                    message = message,
                    threatType = threatType,
                    sourceAddress = "Local Network"
                )
            }
        }

        // Initialize Port Canary Server with callback to EventChannel and Tiered Notification (Directive Fix 1)
        portCanary = PortCanaryServer { threatPayload ->
            runOnUiThread {
                eventSink?.success(threatPayload)
            }
            val attackerIp = threatPayload["attackerIp"]?.toString() ?: "Unknown"
            val targetPort = threatPayload["targetPort"]?.toString() ?: "5555"

            val canaryResult = com.netshield.defense.verdict.DetectorResult(
                detectorName = "PortCanary",
                status = com.netshield.defense.verdict.DetectorStatus.CONFIRMED,
                evidence = "Inbound reconnaissance scan intercepted on port $targetPort from $attackerIp"
            )

            val mergedResults = DetectorSweepCoordinator.lastSweepResults + canaryResult
            val verdict = com.netshield.defense.verdict.TieredVerdictEngine.computeVerdict(mergedResults)

            if (verdict != com.netshield.defense.verdict.NetworkVerdict.TRUSTED) {
                if (verdict == com.netshield.defense.verdict.NetworkVerdict.UNSAFE) {
                    NotificationHelper.showThreatNotification(
                        context = applicationContext,
                        title = "SECURITY INTRUSION DETECTED!",
                        message = "Inbound probe on port $targetPort from $attackerIp during confirmed network compromise.",
                        threatType = "PORT_CANARY_PROBE",
                        sourceAddress = "$attackerIp:$targetPort"
                    )
                } else {
                    NotificationHelper.showThreatNotification(
                        context = applicationContext,
                        title = "Network Reconnaissance Probe Detected",
                        message = "Decoy canary intercepted an inbound scan on port $targetPort from $attackerIp.",
                        threatType = "PORT_CANARY_PROBE",
                        sourceAddress = "$attackerIp:$targetPort"
                    )
                }
            }

            LedgerPersistenceManager.persistBlock(
                context = applicationContext,
                detectorName = canaryResult.detectorName,
                evidence = canaryResult.evidence
            )
        }

        // Initialize Wi-Fi Disconnect Anomaly Receiver with callback to EventChannel
        disconnectReceiver = WifiDisconnectReceiver(
            context = applicationContext,
            thresholdCount = 3,
            alertCooldownMs = 20_000L
        ) { threatPayload ->
            runOnUiThread {
                eventSink?.success(threatPayload)
            }
            Log.w(TAG, "WifiDisconnectReceiver flagged disconnect anomaly (LIKELY tier).")
        }

        portCanary?.let { DetectorSweepCoordinator.canaries.add(it) }
        disconnectReceiver?.let { DetectorSweepCoordinator.receivers.add(it) }
        // 2. Imperative Command Handler (MethodChannel)
        MethodChannel(messenger, SECURITY_CHANNEL).setMethodCallHandler { call, result ->
            try {
                when (call.method) {
                    "startLocalFirewall" -> {
                        if (android.os.Build.VERSION.SDK_INT < 34) {
                            result.error("UNSUPPORTED", "Android 14 or newer is required.", null)
                        } else {
                            val consent = android.net.VpnService.prepare(this)
                            if (consent != null) {
                                com.netshield.defense.firewall.LocalFirewallService.state = "Awaiting permission"
                                @Suppress("DEPRECATION")
                                startActivityForResult(consent, firewallRequest)
                            } else {
                                com.netshield.defense.firewall.LocalFirewallService.state = "Starting"
                                startFirewallService()
                            }
                            result.success(true)
                        }
                    }
                    "stopLocalFirewall" -> {
                        stopService(Intent(this, com.netshield.defense.firewall.LocalFirewallService::class.java))
                        com.netshield.defense.firewall.LocalFirewallService.state = "Stopped"
                        com.netshield.defense.firewall.LocalFirewallService.details = "Firewall stopped."
                        result.success(true)
                    }
                    "getLocalFirewallStatus" -> {
                        val firewall = com.netshield.defense.firewall.LocalFirewallService
                        result.success(mapOf("state" to firewall.state, "details" to firewall.details,
                            "blockedPackets" to firewall.blockedPackets.get(),
                            "lastDestination" to firewall.lastDestination,
                            "lastBlockedAt" to firewall.lastBlockedAt))
                    }
                    // --- M1 Cryptographic Core Methods ---
                    "getForensicPublicKey" -> {
                        val cryptoManager = ForensicCryptoManager.getInstance()
                        val metadata = cryptoManager.getCryptoMetadata()
                        val data = mapOf(
                            "pem" to cryptoManager.getPublicKeyPem(),
                            "rawBase64" to cryptoManager.getPublicKeyRawBase64(),
                            "algorithm" to "EC",
                            "curve" to "secp256r1",
                            "security_hardware" to (metadata["security_hardware"] ?: "TEE"),
                            "strongbox_attempted" to (metadata["strongbox_attempted"] ?: true)
                        )
                        result.success(data)
                    }
                    "signLedgerBlock" -> {
                        val blockHashHex = call.argument<String>("blockHashHex")
                        if (blockHashHex.isNullOrEmpty()) {
                            result.error("INVALID_ARGUMENT", "blockHashHex is required", null)
                        } else {
                            val cryptoManager = ForensicCryptoManager.getInstance()
                            val ecdsaSig = cryptoManager.signHashEcdsa(blockHashHex)
                            val response = mapOf(
                                "ecdsaSignatureBase64" to ecdsaSig
                            )
                            result.success(response)
                        }
                    }

                    // --- M2 R1: Inbound Port Canary Honeypot ---
                    "startPortCanary" -> {
                        val port = call.argument<Int>("port") ?: 5555
                        activityScope.launch(Dispatchers.IO) {
                            val status = portCanary?.start(port) ?: mapOf("status" to "ERROR")
                            runOnUiThread {
                                result.success(status)
                            }
                        }
                    }
                    "stopPortCanary" -> {
                        activityScope.launch(Dispatchers.IO) {
                            val status = portCanary?.stop() ?: mapOf("status" to "STOPPED")
                            runOnUiThread {
                                result.success(status)
                            }
                        }
                    }

                    // --- M2 R2: Subnet Discovery & Live ARP Spoofing Detection ---
                    "scanSubnet" -> {
                        val timeoutMs = call.argument<Int>("timeoutMs") ?: 200
                        activityScope.launch {
                            try {
                                val scanReport = ArpScanner.scanSubnet(
                                    context = applicationContext,
                                    timeoutMs = timeoutMs,
                                    onThreatDetected = { threat ->
                                        runOnUiThread { eventSink?.success(threat) }
                                        val spoofedMac = threat["spoofedMac"]?.toString() ?: ""
                                        NotificationHelper.showThreatNotification(
                                            context = applicationContext,
                                            title = "CRITICAL: ARP SPOOFING DETECTED!",
                                            message = "Live ARP Poisoning detected on your Wi-Fi! Rogue MAC: $spoofedMac.",
                                            threatType = "ARP_SPOOF_DETECTED",
                                            sourceAddress = spoofedMac
                                        )
                                    }
                                )
                                val response = mapOf(
                                    "arpSpoofDetected" to scanReport.arpSpoofDetected,
                                    "spoofedMac" to scanReport.spoofedMac,
                                    "collidingIps" to scanReport.collidingIps,
                                    "totalScanned" to scanReport.totalScanned,
                                    "couldNotRun" to scanReport.couldNotRun,
                                    "failureReason" to scanReport.failureReason,
                                    "devices" to scanReport.devices.map { dev ->
                                        mapOf(
                                            "ip" to dev.ip,
                                            "mac" to dev.mac,
                                            "hostname" to dev.hostname,
                                            "vendor" to dev.vendor,
                                            "isGateway" to dev.isGateway,
                                            "isRogue" to dev.isRogue
                                        )
                                    }
                                )
                                result.success(response)
                            } catch (e: Exception) {
                                result.error("SCAN_ERROR", e.message, e.stackTraceToString())
                            }
                        }
                    }

                    // --- M2 R3: Live BadSSL MITM Probe ---
                    "testBadSslMitm" -> {
                        activityScope.launch {
                            try {
                                val probeResults = BadSslProber.runProbe { threat ->
                                    runOnUiThread { eventSink?.success(threat) }
                                    NotificationHelper.showThreatNotification(
                                        context = applicationContext,
                                        title = "CRITICAL: MITM / ROGUE CA INTERCEPTION!",
                                        message = "Untrusted SSL certificate was accepted! Active rogue CA or proxy detected.",
                                        threatType = "BADSSL_MITM_PROBE"
                                    )
                                }
                                result.success(probeResults)
                            } catch (e: Exception) {
                                result.error("MITM_PROBE_ERROR", e.message, e.stackTraceToString())
                            }
                        }
                    }

                    // --- M2 R5: Wi-Fi Disconnect Anomaly Monitor ---
                    "startDisconnectMonitor", "startDeauthMonitor" -> {
                        val status = disconnectReceiver?.start() ?: mapOf("isMonitoring" to false)
                        result.success(status)
                    }
                    "stopDisconnectMonitor", "stopDeauthMonitor" -> {
                        val status = disconnectReceiver?.stop() ?: mapOf("isMonitoring" to false)
                        result.success(status)
                    }

                    // --- Background Guard Service ---
                    "startGuardService" -> {
                        GuardService.startService(applicationContext)
                        result.success(mapOf("isGuardRunning" to true))
                    }
                    "stopGuardService" -> {
                        GuardService.stopService(applicationContext)
                        result.success(mapOf("isGuardRunning" to false))
                    }
                    "isGuardServiceRunning" -> {
                        result.success(mapOf("isGuardRunning" to GuardService.isServiceRunning))
                    }

                    // --- Emergency Disconnect Flow ---
                    "emergencyDisconnectWifi" -> {
                        val disconnectReport = EmergencyDisconnectManager.disconnectWifi(applicationContext)
                        result.success(disconnectReport)
                    }

                    // --- Directive Section 1 & 3B: Detector Sweep & Tiered Verdict ---
                    "runDetectorSweep" -> {
                        activityScope.launch {
                            try {
                                val (resultsList, verdict) = DetectorSweepCoordinator.runFullDetectorSweep(applicationContext)
                                val response = mapOf(
                                    "verdict" to verdict.name,
                                    "results" to resultsList.map { it.toMap() }
                                )
                                if (verdict == com.netshield.defense.verdict.NetworkVerdict.UNSAFE) {
                                    val confirmedThreat = resultsList.firstOrNull { it.status == com.netshield.defense.verdict.DetectorStatus.CONFIRMED }
                                    val title = "SECURITY INTRUSION DETECTED!"
                                    val message = confirmedThreat?.evidence ?: "Confirmed threat vector intercepted on this connection."
                                    val threatType = confirmedThreat?.detectorName ?: "CONFIRMED_THREAT"

                                    NotificationHelper.showThreatNotification(
                                        context = applicationContext,
                                        title = title,
                                        message = message,
                                        threatType = threatType,
                                        sourceAddress = "Local Network"
                                    )
                                }
                                runOnUiThread { result.success(response) }
                            } catch (e: Exception) {
                                runOnUiThread { result.error("SWEEP_ERROR", e.message, e.stackTraceToString()) }
                            }
                        }
                    }
                    "getNetworkVerdict" -> {
                        val response = mapOf(
                            "verdict" to DetectorSweepCoordinator.lastVerdict.name,
                            "results" to DetectorSweepCoordinator.lastSweepResults.map { it.toMap() }
                        )
                        result.success(response)
                    }
                    "getConnectivityStatus" -> {
                        result.success(getActiveConnectivityPayload())
                    }

                    // --- Directive Section 3: Battery Optimization Exemption ---
                    "isIgnoringBatteryOptimizations" -> {
                        val isIgnoring = BatteryOptimizationHelper.isIgnoringBatteryOptimizations(this)
                        result.success(mapOf("isIgnoring" to isIgnoring))
                    }
                    "requestBatteryExemption" -> {
                        val launched = BatteryOptimizationHelper.requestBatteryExemption(this, forcePrompt = true)
                        result.success(mapOf("launched" to launched))
                    }

                    // --- Directive Section 7: Incident & Ledger Persistence ---
                    "persistLedgerBlock" -> {
                        val blockMap = call.argument<Map<String, Any>>("block") ?: emptyMap()
                        val success = LedgerPersistenceManager.persistBlock(applicationContext, blockMap)
                        result.success(mapOf("success" to success))
                    }
                    "loadPersistedLedger" -> {
                        val blocks = LedgerPersistenceManager.loadAllBlocks(applicationContext)
                        result.success(blocks)
                    }
                    "verifyChainIntegrity" -> {
                        val isIntact = LedgerPersistenceManager.verifyChainIntegrity(applicationContext)
                        result.success(mapOf("isIntact" to isIntact))
                    }

                    // --- Directive Phase 4: Detector Toggles ---
                    "setDetectorEnabled" -> {
                        val detector = call.argument<String>("detector") ?: ""
                        val enabled = call.argument<Boolean>("enabled") ?: true
                        DetectorSweepCoordinator.setDetectorEnabled(detector, enabled)
                        result.success(mapOf("success" to true))
                    }

                    else -> {
                        result.notImplemented()
                    }
                }
            } catch (e: Exception) {
                result.error("SECURITY_PLATFORM_ERROR", e.message, e.stackTraceToString())
            }
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        networkCallback?.let {
            val cm = applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            try {
                cm?.unregisterNetworkCallback(it)
            } catch (_: Exception) {}
        }
        portCanary?.let { DetectorSweepCoordinator.canaries.remove(it) }
        disconnectReceiver?.let { DetectorSweepCoordinator.receivers.remove(it) }
        portCanary?.stop()
        disconnectReceiver?.stop()
        DetectorSweepCoordinator.stop(applicationContext)
        activityScope.cancel()
    }
}
