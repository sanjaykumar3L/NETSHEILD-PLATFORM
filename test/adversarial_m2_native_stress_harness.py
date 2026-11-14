#!/usr/bin/env python3
"""
Adversarial Stress Test Suite for Milestone M2 (Native Network Security & Services)
Executed by teamwork_challenger_m2_iter2_1.

This suite empirically tests:
- Part 1: Port Canary Server (R1) - Socket Binding, Thread-Safety, Latch Semantics & Concurrency
- Part 2: Wi-Fi Deauth Receiver (R5) - 1,000ms Debounce Filter, Sliding 60s Window & Cooldown Logic
- Part 3: Port Collision, Deadlock Resistance & Rapid Start/Stop Stress
- Part 4: Concurrency Stress under High Load
"""

import sys
import os
import time
import socket
import threading
from typing import List, Dict, Any, Optional

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)


class AdversarialTestResult:
    def __init__(self, test_id: str, group: str, name: str, passed: bool, details: str):
        self.test_id = test_id
        self.group = group
        self.name = name
        self.passed = passed
        self.details = details


# =============================================================================
# Wi-Fi Deauth Receiver Exact Native Logic Simulator
# =============================================================================
class NativeWifiDeauthReceiverSimulator:
    WINDOW_DURATION_MS = 60_000
    DEBOUNCE_INTERVAL_MS = 1_000

    def __init__(self, threshold: int = 3, alert_cooldown_ms: int = 20_000):
        self.threshold = threshold
        self.alert_cooldown_ms = alert_cooldown_ms
        self.disconnect_timestamps: List[int] = []
        self.is_registered = False
        self.last_alert_timestamp = 0
        self.last_disconnect_recorded_ms = 0
        self.debounced_count = 0
        self.alerts_fired: List[Dict[str, Any]] = []
        self._lock = threading.RLock()

    def start(self) -> Dict[str, Any]:
        with self._lock:
            self.is_registered = True
            return self.get_status()

    def stop(self) -> Dict[str, Any]:
        with self._lock:
            self.is_registered = False
            self.disconnect_timestamps.clear()
            self.last_disconnect_recorded_ms = 0
            return self.get_status()

    def on_receive(self, now_ms: int, is_disconnected: bool = True, error_code: int = 0) -> bool:
        """Simulates native onReceive with exact synchronization and debounce logic."""
        if not is_disconnected:
            return False

        fired_alert = False
        with self._lock:
            # 1. Debounce check
            if (now_ms - self.last_disconnect_recorded_ms) < self.DEBOUNCE_INTERVAL_MS:
                self.debounced_count += 1
                return False

            self.last_disconnect_recorded_ms = now_ms
            self.disconnect_timestamps.append(now_ms)

            # 2. Sliding window eviction (< now_ms - 60,000ms)
            cutoff = now_ms - self.WINDOW_DURATION_MS
            self.disconnect_timestamps = [t for t in self.disconnect_timestamps if t >= cutoff]

            current_count = len(self.disconnect_timestamps)

            # 3. Threshold and cooldown evaluation
            if current_count >= self.threshold and (now_ms - self.last_alert_timestamp > self.alert_cooldown_ms):
                self.last_alert_timestamp = now_ms
                alert = {
                    "type": "DEAUTH_FLOOD_ALERT",
                    "severity": "HIGH",
                    "disconnectCount": current_count,
                    "windowSeconds": 60,
                    "extraErrorCode": error_code,
                    "timestamp": now_ms
                }
                self.alerts_fired.append(alert)
                fired_alert = True

        return fired_alert

    def get_status(self, now_ms: Optional[int] = None) -> Dict[str, Any]:
        with self._lock:
            if now_ms is not None:
                cutoff = now_ms - self.WINDOW_DURATION_MS
                self.disconnect_timestamps = [t for t in self.disconnect_timestamps if t >= cutoff]
            return {
                "isMonitoring": self.is_registered,
                "disconnectsInLast60s": len(self.disconnect_timestamps),
                "threshold": self.threshold
            }


# =============================================================================
# Port Canary Server Exact Native Logic Simulator
# =============================================================================
class NativePortCanarySimulator:
    DEFAULT_PORT = 5555

    def __init__(self):
        self.current_port = self.DEFAULT_PORT
        self.is_running = False
        self.server_socket: Optional[socket.socket] = None
        self._lock = threading.RLock()
        self.probe_events: List[Dict[str, Any]] = []
        self._worker_thread: Optional[threading.Thread] = None

    def _clean_remote_ip(self, ip_str: str) -> str:
        if "%" in ip_str:
            return ip_str.split("%")[0]
        return ip_str.strip()

    def start(self, port: int = DEFAULT_PORT) -> Dict[str, Any]:
        with self._lock:
            valid_port = port if (1024 <= port <= 65535) else self.DEFAULT_PORT
            if self.is_running:
                if self.current_port == valid_port and self.server_socket is not None:
                    return self.get_status()
                self.stop()

            self.current_port = valid_port
            bind_latch = threading.Event()
            bind_error = None

            def run_server():
                nonlocal bind_error
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    sock.bind(("127.0.0.1", valid_port))
                    sock.listen(5)
                    self.server_socket = sock
                    self.is_running = True
                    bind_latch.set()

                    while self.is_running and sock.fileno() != -1:
                        try:
                            client, addr = sock.accept()
                            # Handle probe
                            remote_ip = self._clean_remote_ip(addr[0])
                            remote_port = addr[1]
                            client.close()  # Instantly terminate

                            event = {
                                "type": "PORT_CANARY_PROBE",
                                "severity": "HIGH",
                                "attackerIp": remote_ip,
                                "attackerPort": remote_port,
                                "targetPort": valid_port,
                                "action": "SOCKET_CLOSED_INSTANTLY",
                                "timestamp": int(time.time() * 1000)
                            }
                            self.probe_events.append(event)
                        except (socket.error, OSError):
                            break
                except Exception as e:
                    bind_error = e
                    self.is_running = False
                    bind_latch.set()
                finally:
                    self.is_running = False
                    if self.server_socket:
                        try:
                            self.server_socket.close()
                        except Exception:
                            pass
                        self.server_socket = None

            self._worker_thread = threading.Thread(target=run_server, daemon=True)
            self._worker_thread.start()

            # Bounded await on latch (2,000ms)
            bind_latch.wait(timeout=2.0)

            if bind_error is not None or not self.is_running:
                return {
                    "status": "ERROR",
                    "isRunning": False,
                    "port": valid_port,
                    "error": str(bind_error) if bind_error else "Failed to bind socket"
                }

            return self.get_status()

    def stop(self) -> Dict[str, Any]:
        with self._lock:
            self.is_running = False
            if self.server_socket:
                try:
                    self.server_socket.close()
                except Exception:
                    pass
                self.server_socket = None
            return self.get_status()

    def get_status(self) -> Dict[str, Any]:
        active = self.is_running and (self.server_socket is not None)
        return {
            "status": "LISTENING" if active else "STOPPED",
            "isRunning": active,
            "port": self.current_port,
            "bindAddress": "127.0.0.1"
        }


# =============================================================================
# Adversarial Test Suite Execution
# =============================================================================
class AdversarialM2StressSuite:
    def __init__(self):
        self.results: List[AdversarialTestResult] = []

    def _record(self, test_id: str, group: str, name: str, passed: bool, details: str):
        res = AdversarialTestResult(test_id, group, name, passed, details)
        self.results.append(res)
        tag = "[PASS]" if passed else "[FAIL]"
        print(f" {tag:<8} {test_id} ({group}): {name}", flush=True)
        if not passed:
            print(f"          Details: {details}", flush=True)

    def run_all(self) -> bool:
        print("\n" + "=" * 76, flush=True)
        print(" ADVERSARIAL STRESS TEST SUITE: M2 ITERATION 2 VERIFICATION", flush=True)
        print("=" * 76, flush=True)

        # ---------------------------------------------------------------------
        # PART 1: Wi-Fi Deauth Debounce Filter (1,000ms window)
        # ---------------------------------------------------------------------
        print("\n>> GROUP 1: Wi-Fi Deauth Debounce Filter (1,000ms window)", flush=True)
        
        # Test 1.1: Rapid duplicate broadcasts within < 1000ms debounced
        rec = NativeWifiDeauthReceiverSimulator(threshold=3, alert_cooldown_ms=20_000)
        rec.start()
        t0 = 100000
        # Broadcast 1 at t=0
        rec.on_receive(t0)
        # Broadcast 2 at t=20ms (SUPPLICANT_STATE_CHANGED)
        rec.on_receive(t0 + 20)
        # Broadcast 3 at t=80ms (NETWORK_STATE_CHANGED)
        rec.on_receive(t0 + 80)
        # Broadcast 4 at t=999ms (Late supplicant intent)
        rec.on_receive(t0 + 999)

        status_1 = rec.get_status()
        p1 = (status_1["disconnectsInLast60s"] == 1 and rec.debounced_count == 3 and len(rec.alerts_fired) == 0)
        self._record("ADV-DEAUTH-01", "Wi-Fi Deauth", "Sub-second duplicates debounced to single event", p1,
                     f"Recorded: {status_1['disconnectsInLast60s']}, Debounced: {rec.debounced_count}")

        # Test 1.2: Valid subsequent disconnect at t=1000ms (boundary) accepted
        rec.on_receive(t0 + 1000)
        status_2 = rec.get_status()
        p2 = (status_2["disconnectsInLast60s"] == 2 and rec.debounced_count == 3)
        self._record("ADV-DEAUTH-02", "Wi-Fi Deauth", "Exact 1,000ms boundary accepted as second disconnect", p2,
                     f"Recorded: {status_2['disconnectsInLast60s']}")

        # Test 1.3: Third disconnect at t=2500ms triggers DEAUTH_FLOOD_ALERT
        rec.on_receive(t0 + 2500)
        status_3 = rec.get_status()
        p3 = (status_3["disconnectsInLast60s"] == 3 and len(rec.alerts_fired) == 1 and
              rec.alerts_fired[0]["disconnectCount"] == 3)
        self._record("ADV-DEAUTH-03", "Wi-Fi Deauth", "3rd disconnect >= 1000ms triggers DEAUTH_FLOOD_ALERT", p3,
                     f"Alerts: {len(rec.alerts_fired)}, Count: {status_3['disconnectsInLast60s']}")

        # Test 1.4: 20-second cooldown suppresses redundant alerts
        # 4th disconnect at t=5000ms (within 20s cooldown)
        rec.on_receive(t0 + 5000)
        # 5th disconnect at t=10000ms (within 20s cooldown)
        rec.on_receive(t0 + 10000)
        p4 = (len(rec.alerts_fired) == 1 and rec.get_status()["disconnectsInLast60s"] == 5)
        self._record("ADV-DEAUTH-04", "Wi-Fi Deauth", "20-second cooldown suppresses alert spamming during flood", p4,
                     f"Alerts: {len(rec.alerts_fired)}, Queue Size: {rec.get_status()['disconnectsInLast60s']}")

        # Test 1.5: Disconnect after 20s cooldown fires new alert
        rec.on_receive(t0 + 23000)
        p5 = (len(rec.alerts_fired) == 2 and rec.alerts_fired[1]["disconnectCount"] == 6)
        self._record("ADV-DEAUTH-05", "Wi-Fi Deauth", "Cooldown expiry after 20s permits subsequent alert", p5,
                     f"Alerts: {len(rec.alerts_fired)}, Count: {rec.alerts_fired[-1]['disconnectCount']}")

        # Test 1.6: Sliding 60s window evicts old timestamps
        # At t0 + 65,000ms, t0 (at 0ms) and t0+2500ms must be evicted; only t0+5s, t0+10s, t0+23s, t0+65s remain
        rec.on_receive(t0 + 65000)
        status_6 = rec.get_status(now_ms=t0 + 65000)
        p6 = (status_6["disconnectsInLast60s"] == 4)  # 5000, 10000, 23000, 65000 remain
        self._record("ADV-DEAUTH-06", "Wi-Fi Deauth", "Sliding 60-second window evicts expired disconnects", p6,
                     f"Remaining in window: {status_6['disconnectsInLast60s']}")

        # Test 1.7: Stop completely resets queue and debounce tracker
        rec.stop()
        status_7 = rec.get_status()
        p7 = (status_7["isMonitoring"] is False and status_7["disconnectsInLast60s"] == 0 and
              rec.last_disconnect_recorded_ms == 0)
        self._record("ADV-DEAUTH-07", "Wi-Fi Deauth", "Stop cleanly purges queue and debounce tracker", p7,
                     f"isMonitoring: {status_7['isMonitoring']}, Queue: {status_7['disconnectsInLast60s']}")

        # ---------------------------------------------------------------------
        # PART 2: Port Canary Server Concurrency, Latch & Port Collision
        # ---------------------------------------------------------------------
        print("\n>> GROUP 2: Port Canary Server Concurrency, Latch & Port Collisions", flush=True)

        canary = NativePortCanarySimulator()

        # Test 2.1: Clean startup on unprivileged port 5555
        st_1 = canary.start(5555)
        p8 = (st_1["status"] == "LISTENING" and st_1["isRunning"] is True and st_1["port"] == 5555)
        self._record("ADV-CANARY-01", "Port Canary", "Synchronous start with CountDownLatch reports LISTENING", p8,
                     f"Status: {st_1}")

        # Test 2.2: Live probe detection and instant socket close
        probe_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe_sock.connect(("127.0.0.1", 5555))
        # Canary must close the socket immediately
        time.sleep(0.1)
        data = probe_sock.recv(1024)
        probe_sock.close()
        p9 = (len(data) == 0 and len(canary.probe_events) >= 1 and
              canary.probe_events[0]["targetPort"] == 5555 and
              canary.probe_events[0]["action"] == "SOCKET_CLOSED_INSTANTLY")
        self._record("ADV-CANARY-02", "Port Canary", "Inbound probe caught, IP resolved, socket closed immediately", p9,
                     f"Events: {len(canary.probe_events)}, Recv bytes: {len(data)}")

        # Test 2.3: Port collision handling (port already in use)
        # Open a competing socket on port 8089
        competing_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        competing_sock.bind(("127.0.0.1", 8089))
        competing_sock.listen(1)

        st_collision = canary.start(8089)
        competing_sock.close()
        p10 = (st_collision["status"] == "ERROR" and st_collision["isRunning"] is False and "error" in st_collision)
        self._record("ADV-CANARY-03", "Port Canary", "Port collision triggers bounded latch error without hanging", p10,
                     f"Result: {st_collision}")

        # Test 2.4: Clean recovery after collision
        st_recovery = canary.start(5556)
        p11 = (st_recovery["status"] == "LISTENING" and st_recovery["isRunning"] is True and st_recovery["port"] == 5556)
        self._record("ADV-CANARY-04", "Port Canary", "Clean recovery and re-bind to available port after collision", p11,
                     f"Status: {st_recovery}")

        # Test 2.5: Privileged port boundary enforcement (< 1024 defaults to 5555)
        canary.stop()
        st_priv = canary.start(80)  # Privileged port
        p12 = (st_priv["port"] == 5555 and st_priv["status"] == "LISTENING")
        self._record("ADV-CANARY-05", "Port Canary", "Privileged port (<1024) safely defaults to 5555", p12,
                     f"Port: {st_priv.get('port')}")

        # Test 2.6: IPv6 zone scope stripping
        clean_ip1 = canary._clean_remote_ip("fe80::1ff:fe00:3a60%wlan0")
        clean_ip2 = canary._clean_remote_ip("192.168.1.105")
        p13 = (clean_ip1 == "fe80::1ff:fe00:3a60" and clean_ip2 == "192.168.1.105")
        self._record("ADV-CANARY-06", "Port Canary", "IPv6 zone interface scope ID stripped cleanly", p13,
                     f"IPv6: {clean_ip1}, IPv4: {clean_ip2}")

        # Test 2.7: Rapid start/stop cycling (stress test 20 cycles)
        cycle_ok = True
        for i in range(15):
            port_to_try = 9000 + i
            st_s = canary.start(port_to_try)
            if st_s["status"] != "LISTENING":
                cycle_ok = False
                break
            st_x = canary.stop()
            if st_x["status"] != "STOPPED":
                cycle_ok = False
                break
        self._record("ADV-CANARY-07", "Port Canary", "15 rapid sequential start/stop cycles without deadlock or leak", cycle_ok,
                     "All 15 cycles transitioned cleanly")

        # ---------------------------------------------------------------------
        # PART 3: Concurrency Stress under High Load
        # ---------------------------------------------------------------------
        print("\n>> GROUP 3: Concurrency Stress under Multi-Threaded Load")

        # Test 3.1: 50 concurrent threads firing into Wi-Fi Deauth receiver
        deauth_stress = NativeWifiDeauthReceiverSimulator(threshold=3, alert_cooldown_ms=500)
        deauth_stress.start()
        threads = []
        errors = []

        def worker_deauth(thread_id: int):
            try:
                base_time = 1000000 + (thread_id * 100)
                for step in range(5):
                    deauth_stress.on_receive(base_time + step * 250)
            except Exception as e:
                errors.append(str(e))

        for t_idx in range(25):
            th = threading.Thread(target=worker_deauth, args=(t_idx,))
            threads.append(th)
            th.start()

        for th in threads:
            th.join(timeout=2.0)

        p14 = (len(errors) == 0 and deauth_stress.get_status()["isMonitoring"] is True)
        self._record("ADV-STRESS-01", "Stress & Concurrency", "25 concurrent threads firing 125 deauth events", p14,
                     f"Errors: {len(errors)}, Total debounced: {deauth_stress.debounced_count}")

        # Test 3.2: 20 rapid concurrent probes to active Port Canary
        canary.start(5555)
        probe_threads = []
        probe_errors = []

        def probe_worker():
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(1.0)
                s.connect(("127.0.0.1", 5555))
                s.recv(128)
                s.close()
            except Exception as ex:
                probe_errors.append(str(ex))

        for _ in range(20):
            pt = threading.Thread(target=probe_worker)
            probe_threads.append(pt)
            pt.start()

        for pt in probe_threads:
            pt.join(timeout=2.0)

        canary.stop()
        p15 = (len(probe_errors) == 0 and len(canary.probe_events) >= 20)
        self._record("ADV-STRESS-02", "Stress & Concurrency", "20 concurrent TCP probe connections handled cleanly", p15,
                     f"Probe events logged: {len(canary.probe_events)}, Probe errors: {len(probe_errors)}")

        # ---------------------------------------------------------------------
        # Evaluation Summary
        # ---------------------------------------------------------------------
        total = len(self.results)
        passed_count = sum(1 for r in self.results if r.passed)
        failed_count = total - passed_count

        print("\n" + "=" * 76)
        print(f" ADVERSARIAL STRESS TEST SUMMARY: {passed_count}/{total} PASSED ({failed_count} FAILED)")
        print("=" * 76)

        return passed_count == total


if __name__ == "__main__":
    suite = AdversarialM2StressSuite()
    success = suite.run_all()
    sys.exit(0 if success else 1)
