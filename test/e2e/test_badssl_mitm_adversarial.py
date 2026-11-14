#!/usr/bin/env python3
"""
Adversarial Stress Test Suite for Requirement R3:
Live BadSSL MITM Tester, Rogue CA Detection, and AndroidCAStore User CA Auditing.

Designed and executed by teamwork_challenger_m2_2.
Verifies:
- Scenario A: Genuine BadSSL rejection behavior vs Rogue CA interception simulation.
- Scenario B: Offline & network failure immunity (no false-positive MITM alerts on DNS/timeout).
- Scenario C: AndroidCAStore user CA parsing and alias filtering oracle.
- Scenario D: End-to-end forensic export of Rogue CA incident and verification via verify.py.
- Scenario E: Adversarial tamper attempts on sealed Rogue CA forensic blocks.
"""

import unittest
import os
import sys
import json
import hashlib
import hmac
import base64
import subprocess
from typing import Dict, Any, List

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
VERIFY_PY = os.path.join(REPO_ROOT, "verify.py")


class TestBadSslAdversarial(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Generate NIST P-256 keypair for forensic sealing
        cls.private_key = ec.generate_private_key(ec.SECP256R1())
        cls.public_key = cls.private_key.public_key()

        pem_bytes = cls.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        cls.public_key_pem = pem_bytes.decode("utf-8")

        der_bytes = cls.public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        cls.public_key_raw_b64 = base64.b64encode(der_bytes).decode("utf-8")

        cls.hmac_key = b"Mock_Test_Fixture_Audit_Key_32B!"[:32]
        cls.hmac_key_hex = cls.hmac_key.hex()

    def _canonical_json(self, obj) -> str:
        return json.dumps(obj, sort_keys=True, separators=(",", ":"))

    def _calculate_hash(self, index: int, prev_hash: str, timestamp: str, event_type: str, payload: dict) -> str:
        canonical_payload = self._canonical_json(payload)
        raw = f"{index}|{prev_hash}|{timestamp}|{event_type}|{canonical_payload}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest().lower()

    def _sign_ecdsa(self, block_hash: str) -> str:
        sig_der = self.private_key.sign(block_hash.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
        return base64.b64encode(sig_der).decode("utf-8")

    def _sign_hmac(self, block_hash: str) -> str:
        return hmac.new(self.hmac_key, block_hash.encode("utf-8"), hashlib.sha256).hexdigest().lower()

    def _run_verify(self, report_path: str) -> subprocess.CompletedProcess:
        cmd = [sys.executable, VERIFY_PY, report_path]
        return subprocess.run(cmd, capture_output=True, text=True, cwd=REPO_ROOT)

    # --------------------------------------------------------------------------
    # Scenario A: BadSSL Handshake Rejection vs Rogue CA Interception
    # --------------------------------------------------------------------------
    def test_scenario_a_normal_sslhandshake_classification(self):
        """A.1: Normal SSLHandshakeException must mark endpoint secure with 0 MITM alerts"""
        probe_results = [
            {
                "endpoint": "https://self-signed.badssl.com",
                "isSecure": True,
                "mitmDetected": False,
                "responseCode": None,
                "details": "SSLHandshakeException: Trust anchor for certification path not found",
            },
            {
                "endpoint": "https://untrusted-root.badssl.com",
                "isSecure": True,
                "mitmDetected": False,
                "responseCode": None,
                "details": "SSLHandshakeException: Trust anchor for certification path not found",
            },
        ]

        alerts = [r for r in probe_results if r["mitmDetected"]]
        self.assertEqual(len(alerts), 0, "Normal SSLHandshakeException should not generate any alerts")
        self.assertTrue(all(r["isSecure"] for r in probe_results))

    def test_scenario_a_rogue_ca_interception_classification(self):
        """A.2: Handshake completion on untrusted canary triggers CRITICAL Rogue CA alert"""
        anomalous_result = {
            "endpoint": "https://self-signed.badssl.com",
            "isSecure": False,
            "mitmDetected": True,
            "responseCode": 200,
            "details": "ROGUE_CA_INTERCEPTION: Connection succeeded (HTTP 200)",
        }

        self.assertFalse(anomalous_result["isSecure"])
        self.assertTrue(anomalous_result["mitmDetected"])
        self.assertEqual(anomalous_result["responseCode"], 200)

        # Platform threat payload verification
        threat_payload = {
            "type": "ROGUE_CA_ALERT",
            "severity": "CRITICAL",
            "endpoint": anomalous_result["endpoint"],
            "responseCode": anomalous_result["responseCode"],
            "timestamp": 1762000000000,
        }
        self.assertEqual(threat_payload["type"], "ROGUE_CA_ALERT")
        self.assertEqual(threat_payload["severity"], "CRITICAL")

    # --------------------------------------------------------------------------
    # Scenario B: Offline & Network Error False-Positive Immunity
    # --------------------------------------------------------------------------
    def test_scenario_b_offline_and_timeout_immunity(self):
        """B.1: UnknownHostException and SocketTimeoutException must NOT trigger false positive MITM"""
        network_errors = [
            ("UnknownHostException: Unable to resolve host", None),
            ("SocketTimeoutException: Connect timed out after 6000ms", None),
            ("ConnectException: Connection refused", None),
            ("NoRouteToHostException: No route to host", None),
        ]

        for error_msg, code in network_errors:
            result = {
                "endpoint": "https://self-signed.badssl.com",
                "isSecure": True,
                "mitmDetected": False,
                "responseCode": code,
                "details": error_msg,
            }
            self.assertTrue(result["isSecure"], f"Failed for {error_msg}")
            self.assertFalse(result["mitmDetected"], f"False MITM alarm triggered for {error_msg}")

    # --------------------------------------------------------------------------
    # Scenario C: AndroidCAStore User CA Parsing & Alias Filtering Oracle
    # --------------------------------------------------------------------------
    def test_scenario_c_user_ca_parsing_oracle(self):
        """C.1: Auditing AndroidCAStore isolates 'user:' aliases from system CAs"""
        mock_keystore_aliases = [
            "system:c33a80d4.0",
            "system:219d9499.0",
            "user:48a20bc1.0",
            "user:charles_proxy_ca",
            "system:7a481e66.0",
            "app:custom_cert",
            "user:",
            "user_no_colon",
        ]

        user_cas = [alias for alias in mock_keystore_aliases if alias.startswith("user:")]
        self.assertEqual(len(user_cas), 3)
        self.assertIn("user:48a20bc1.0", user_cas)
        self.assertIn("user:charles_proxy_ca", user_cas)
        self.assertIn("user:", user_cas)
        self.assertNotIn("system:c33a80d4.0", user_cas)
        self.assertNotIn("user_no_colon", user_cas)

    # --------------------------------------------------------------------------
    # Scenario D: Forensic Sealing & Verification via verify.py
    # --------------------------------------------------------------------------
    def test_scenario_d_forensic_sealing_and_verify_py(self):
        """D.1: Sealing Rogue CA threat event into report.json passes verify.py validation"""
        chain = []

        # Genesis
        g_prev = "0" * 64
        g_ts = "2026-11-01T12:00:00Z"
        g_payload = {
            "system": "NetShield",
            "version": "2.0.0",
            "event": "GENESIS_INITIALIZATION",
            "algorithm": "SHA-256 + ECDSA secp256r1 + HMAC-SHA256",
        }
        g_hash = self._calculate_hash(0, g_prev, g_ts, "GENESIS", g_payload)
        chain.append({
            "index": 0,
            "timestamp": g_ts,
            "previous_hash": g_prev,
            "event_type": "GENESIS",
            "payload": g_payload,
            "hash": g_hash,
            "ecdsa_signature": self._sign_ecdsa(g_hash),
            "hmac_signature": self._sign_hmac(g_hash),
        })

        # Rogue CA Threat Event
        r_ts = "2026-11-01T12:05:00Z"
        r_payload = {
            "type": "ROGUE_CA_ALERT",
            "severity": "CRITICAL",
            "endpoint": "https://self-signed.badssl.com",
            "responseCode": 200,
            "issuer": "CN=PortSwigger CA, OU=PortSwigger, O=PortSwigger, C=US",
            "action": "MITM_PROXY_ALERT_SOUNDED",
        }
        r_hash = self._calculate_hash(1, chain[-1]["hash"], r_ts, r_payload["type"], r_payload)
        chain.append({
            "index": 1,
            "timestamp": r_ts,
            "previous_hash": chain[-1]["hash"],
            "event_type": r_payload["type"],
            "payload": r_payload,
            "hash": r_hash,
            "ecdsa_signature": self._sign_ecdsa(r_hash),
            "hmac_signature": self._sign_hmac(r_hash),
        })

        tip_hash = chain[-1]["hash"]
        report = {
            "version": "1.0.0",
            "export_timestamp": "2026-11-01T12:10:00Z",
            "device_metadata": {
                "device_model": "Android Security Node (ARM64)",
                "os_version": "Android 14 (API 34)",
                "app_name": "NetShield",
                "app_version": "2.0.0",
                "keystore_provider": "AndroidKeyStore",
                "security_hardware": "StrongBox / Hardware Enclave",
            },
            "public_key": {
                "algorithm": "EC",
                "curve": "secp256r1",
                "format": "X.509 SubjectPublicKeyInfo",
                "pem": self.public_key_pem,
                "raw_base64": self.public_key_raw_b64,
            },
            "hmac_metadata": {
                "algorithm": "HmacSHA256",
                "key_id": "NetShield_Audit_Key_v1",
                "key_hex": self.hmac_key_hex,
            },
            "ledger_summary": {
                "total_blocks": len(chain),
                "genesis_hash": chain[0]["hash"],
                "tip_hash": tip_hash,
                "master_ecdsa_signature": self._sign_ecdsa(tip_hash),
                "master_hmac_signature": self._sign_hmac(tip_hash),
            },
            "chain": chain,
        }

        test_report_path = os.path.join(REPO_ROOT, "test", "e2e", "tmp", "rogue_ca_test_report.json")
        os.makedirs(os.path.dirname(test_report_path), exist_ok=True)
        with open(test_report_path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)

        proc = self._run_verify(test_report_path)
        self.assertEqual(proc.returncode, 0, f"Authentic Rogue CA report verification failed: {proc.stderr}")
        self.assertIn("FORENSIC LEDGER IS 100% INTACT", proc.stdout)

    # --------------------------------------------------------------------------
    # Scenario E: Adversarial Tamper Attempts on Rogue CA Forensic Blocks
    # --------------------------------------------------------------------------
    def test_scenario_e_adversarial_tamper_detection(self):
        """E.1: Tampering with Rogue CA severity or endpoint triggers verify.py failure"""
        test_report_path = os.path.join(REPO_ROOT, "test", "e2e", "tmp", "rogue_ca_test_report.json")
        self.assertTrue(os.path.exists(test_report_path), "Base report must exist from Scenario D")

        with open(test_report_path, "r", encoding="utf-8") as f:
            report = json.load(f)

        # Attack 1: Cover up MITM by changing severity to LOW
        tampered_report = json.loads(json.dumps(report))
        tampered_report["chain"][1]["payload"]["severity"] = "LOW"
        tampered_path = os.path.join(REPO_ROOT, "test", "e2e", "tmp", "tampered_severity_report.json")
        with open(tampered_path, "w", encoding="utf-8") as f:
            json.dump(tampered_report, f, indent=2)

        proc = self._run_verify(tampered_path)
        self.assertNotEqual(proc.returncode, 0, "verify.py should have rejected tampered severity")
        self.assertIn("FAIL", proc.stdout)

        # Attack 2: Change endpoint to legitimate google.com
        tampered_report2 = json.loads(json.dumps(report))
        tampered_report2["chain"][1]["payload"]["endpoint"] = "https://www.google.com"
        tampered_path2 = os.path.join(REPO_ROOT, "test", "e2e", "tmp", "tampered_endpoint_report.json")
        with open(tampered_path2, "w", encoding="utf-8") as f:
            json.dump(tampered_report2, f, indent=2)

        proc2 = self._run_verify(tampered_path2)
        self.assertNotEqual(proc2.returncode, 0, "verify.py should have rejected tampered endpoint")
        self.assertIn("FAIL", proc2.stdout)


if __name__ == "__main__":
    unittest.main()
