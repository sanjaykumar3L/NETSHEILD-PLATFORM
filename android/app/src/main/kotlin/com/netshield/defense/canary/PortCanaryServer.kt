package com.netshield.defense.canary

import android.os.SystemClock
import android.util.Log
import kotlinx.coroutines.*
import com.netshield.defense.verdict.DetectorResult
import com.netshield.defense.verdict.DetectorStatus
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * PortCanaryServer implements Requirement R1: Inbound Port Canary / Honeypot Trap.
 *
 * Listens on an OS-assigned port by default, or on a port selected by the user
 * in a background coroutine on [Dispatchers.IO]. When an incoming scanner/probe
 * connects, [accept] captures the remote IP and ephemeral port, closes the socket
 * immediately without reading or writing (denying payload execution or fingerprinting),
 * and dispatches a high-priority threat alert event.
 */
class PortCanaryServer(
    private val onThreatDetected: (threatPayload: Map<String, Any>) -> Unit
) {
    companion object {
        private const val TAG = "PortCanaryServer"
        const val DEFAULT_PORT = 0
        private const val ALERT_COOLDOWN_MS = 60_000L
        private const val MAX_TRACKED_SOURCES = 512

        /**
         * Pure function processing probe address details.
         * Explicitly filters loopback traffic (127.0.0.1, ::1, 127.*, localhost)
         * and invokes onThreat only for valid non-loopback connections.
         * Returns true if a threat was emitted, false if ignored.
         */
        fun handleIncomingProbeAddress(
            remoteIp: String,
            remotePort: Int,
            targetPort: Int,
            onThreat: (Map<String, Any>) -> Unit
        ): Boolean {
            val cleanIp = remoteIp.trim().lowercase()
            if (cleanIp == "127.0.0.1" || cleanIp == "::1" || cleanIp == "localhost" || cleanIp.startsWith("127.")) {
                Log.d(TAG, "Ignoring loopback port canary probe from $remoteIp:$remotePort")
                return false
            }

            Log.w(TAG, "INBOUND CANARY PROBE DETECTED from $remoteIp:$remotePort to port $targetPort!")

            val threatPayload = mapOf(
                "type" to "PORT_CANARY_PROBE",
                "severity" to "HIGH",
                "attackerIp" to remoteIp,
                "attackerPort" to remotePort,
                "targetPort" to targetPort,
                "action" to "SOCKET_CLOSED_INSTANTLY",
                "timestamp" to System.currentTimeMillis()
            )

            try {
                onThreat(threatPayload)
            } catch (e: Exception) {
                Log.e(TAG, "Failed to dispatch canary threat alert callback: ${e.message}", e)
            }
            return true
        }
    }

    private val stateLock = Any()
    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private var serverSocket: ServerSocket? = null
    private var workerJob: Job? = null
    private var requestedPort = DEFAULT_PORT
    private var bindFailure: String? = null
    private var lastProbe: String? = null
    private val lastAlertBySource = LinkedHashMap<String, Long>()

    @Synchronized
    fun start(port: Int = DEFAULT_PORT): Map<String, Any> {
        val target = if (port == 0 || port in 1024..65535) port else DEFAULT_PORT
        val socket = synchronized(stateLock) {
            if (serverSocket?.isBound == true && requestedPort == target) return getStatus()
            stop()
            requestedPort = target
            ServerSocket().also { serverSocket = it }
        }
        val ready = CountDownLatch(1)
        workerJob = scope.launch {
            try {
                socket.reuseAddress = true
                socket.bind(InetSocketAddress("0.0.0.0", target))
                ready.countDown()
                while (isActive && !socket.isClosed) {
                    handleIncomingProbe(socket.accept(), socket)
                }
            } catch (e: Exception) {
                synchronized(stateLock) {
                    if (serverSocket === socket) bindFailure = e.message ?: "Listener failed"
                }
            } finally {
                synchronized(stateLock) {
                    socket.close()
                    if (serverSocket === socket) serverSocket = null
                }
                ready.countDown()
            }
        }
        val completed = try {
            ready.await(2, TimeUnit.SECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        }
        if (!completed) {
            stop()
            synchronized(stateLock) { bindFailure = "Listener startup timed out" }
        }
        return getStatus()
    }

    fun getLocalPort(): Int = synchronized(stateLock) {
        serverSocket?.takeIf { it.isBound }?.localPort ?: requestedPort
    }

    /**
     * Handles an incoming probe: extracts remote IP and port, immediately closes the socket,
     * and dispatches a high-priority threat alert.
     */
    private fun handleIncomingProbe(client: Socket, listener: ServerSocket) {
        var remoteIp = "unknown"
        var remotePort = 0
        try {
            val remoteAddress = client.remoteSocketAddress as? InetSocketAddress
            remoteIp = remoteAddress?.address?.hostAddress ?: client.inetAddress?.hostAddress ?: "unknown"
            remotePort = remoteAddress?.port ?: client.port

            // Clean IPv6 zone if present (e.g., %wlan0)
            if (remoteIp.contains("%")) {
                remoteIp = remoteIp.substringBefore("%")
            }
        } catch (e: Exception) {
            Log.w(TAG, "Error resolving remote socket address: ${e.message}")
        } finally {
            // Instantly terminate client socket
            try {
                client.close()
            } catch (_: Exception) {}
        }

        handleIncomingProbeAddress(remoteIp, remotePort, listener.localPort) { payload ->
            synchronized(stateLock) {
                if (serverSocket !== listener) return@handleIncomingProbeAddress
                lastProbe = "Connection from $remoteIp to port ${listener.localPort} at ${java.util.Date(payload.getValue("timestamp") as Long)}."
                val now = SystemClock.elapsedRealtime()
                val previous = lastAlertBySource[remoteIp]
                if (previous != null && now - previous < ALERT_COOLDOWN_MS) return@handleIncomingProbeAddress
                lastAlertBySource.remove(remoteIp)
                if (lastAlertBySource.size >= MAX_TRACKED_SOURCES) {
                    lastAlertBySource.remove(lastAlertBySource.keys.first())
                }
                lastAlertBySource[remoteIp] = now
            }
            onThreatDetected(payload)
        }
    }

    /**
     * Stops the canary honeypot server cleanly.
     */
    @Synchronized
    fun stop(): Map<String, Any> {
        synchronized(stateLock) {
            val previous = serverSocket
            serverSocket = null
            previous?.close()
            workerJob?.cancel()
            workerJob = null
            bindFailure = null
            lastProbe = null
            lastAlertBySource.clear()
        }
        return getStatus()
    }

    fun getStatus(): Map<String, Any> = synchronized(stateLock) {
        val active = serverSocket?.let { it.isBound && !it.isClosed } == true
        val state = if (active) "LISTENING" else if (bindFailure != null) "ERROR" else "STOPPED"
        mapOf("status" to state, "isRunning" to active, "port" to getLocalPort(),
            "bindAddress" to "0.0.0.0", "error" to bindFailure.orEmpty())
    }

    fun observation(): DetectorResult = synchronized(stateLock) {
        val live = getStatus()["isRunning"] == true
        val status = when {
            !live -> DetectorStatus.COULD_NOT_RUN
            lastProbe != null -> DetectorStatus.CONFIRMED
            else -> DetectorStatus.CLEAR
        }
        val evidence = if (live) lastProbe ?: "Listening on port ${getLocalPort()}. No connections observed this session."
            else "Port $requestedPort unavailable. ${bindFailure ?: "Monitor stopped."}"
        DetectorResult("PortCanary", status, evidence)
    }
}
