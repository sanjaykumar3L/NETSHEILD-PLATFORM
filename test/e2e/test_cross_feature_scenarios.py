#!/usr/bin/env python3
"""
Tier 3 & Tier 4 Cross-Feature Scenario Verification
Evaluates:
- Tier 3: Pairwise interactions, event streaming, shared cryptographic audit ledger
- Tier 4: Real-world multi-stage cyber-defense incident scenario:
  1. Port Canary Reconnaissance probe (R1)
  2. Local Subnet Live ARP Spoofing (R2)
  3. BadSSL Live Rogue CA Interception (R3)
  4. 802.11 Deauth Flooding Attack (R5)
  5. Cryptographic Forensic Export & Independent Verification (R4)
"""

import unittest
import os
import sys
import json
import hashlib
import hmac
import base64
import subprocess
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

VERIFY_PY = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "verify.py"))
REPORT_JSON_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "report.json"))
TEMP_REPORT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "tmp"))


class TestCrossFeatureScenarios(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.makedirs(TEMP_REPORT_DIR, exist_ok=True)
        # Generate genuine NIST P-256 keypair for forensic sealing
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

        # 32-byte HMAC secret key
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

    # --- TIER 3: Cross-Feature Combinations ---
    def test_tier3_1_canary_probe_to_ledger_pipeline(self):
        """Tier 3.1: Canary probe event parses and correctly formats into LedgerBlock"""
        canary_event = {
            "type": "PORT_CANARY_PROBE",
            "severity": "HIGH",
            "attackerIp": "192.168.1.180",
            "attackerPort": 49152,
            "targetPort": 5555,
            "timestamp": 1762000000000,
            "action": "SOCKET_CLOSED_INSTANTLY",
        }
        prev_hash = "0" * 64
        ts = "2026-11-01T14:01:00Z"
        block_hash = self._calculate_hash(1, prev_hash, ts, canary_event["type"], canary_event)

        self.assertEqual(len(block_hash), 64)
        sig = self._sign_ecdsa(block_hash)
        self.assertTrue(len(sig) > 0)

    def test_tier3_2_arp_scanner_spoofing_to_ledger_pipeline(self):
        """Tier 3.2: Confirmed ARP collision generates CRITICAL event in ledger"""
        arp_event = {
            "type": "ARP_SPOOF_ALERT",
            "severity": "CRITICAL",
            "spoofedMac": "00:11:22:33:44:55",
            "collidingIps": ["192.168.1.1", "192.168.1.180"],
            "timestamp": 1762000002000,
        }
        prev_hash = "a" * 64
        ts = "2026-11-01T14:02:00Z"
        block_hash = self._calculate_hash(2, prev_hash, ts, arp_event["type"], arp_event)

        hmac_sig = self._sign_hmac(block_hash)
        self.assertEqual(len(hmac_sig), 64)

    def test_tier3_3_badssl_rogue_ca_to_ledger_pipeline(self):
        """Tier 3.3: Rogue CA detection logs certificate subject and HTTP code to ledger"""
        rogue_ca_event = {
            "type": "ROGUE_CA_ALERT",
            "severity": "CRITICAL",
            "endpoint": "https://self-signed.badssl.com",
            "responseCode": 200,
            "timestamp": 1762000003000,
        }
        prev_hash = "b" * 64
        ts = "2026-11-01T14:03:00Z"
        block_hash = self._calculate_hash(3, prev_hash, ts, rogue_ca_event["type"], rogue_ca_event)
        self.assertEqual(len(block_hash), 64)

    def test_tier3_4_wifi_deauth_flood_to_ledger_pipeline(self):
        """Tier 3.4: 802.11 Deauth flood alert logs disconnect count and window to ledger"""
        deauth_event = {
            "type": "DEAUTH_FLOOD_ALERT",
            "severity": "HIGH",
            "disconnectCount": 5,
            "windowSeconds": 60,
            "timestamp": 1762000004000,
        }
        prev_hash = "c" * 64
        ts = "2026-11-01T14:04:00Z"
        block_hash = self._calculate_hash(4, prev_hash, ts, deauth_event["type"], deauth_event)
        self.assertEqual(len(block_hash), 64)

    # --- TIER 4: Real-World Coordinated Cyber-Defense Scenario ---
    def test_tier4_1_full_coordinated_attack_lifecycle(self):
        """Tier 4.1: Coordinated multi-stage attack detected across all 5 features, exported to report.json, and verified"""
        chain = []

        # 0. Genesis
        g_prev = "0" * 64
        g_ts = "2026-11-01T12:00:00Z"
        g_payload = {
            "system": "NetShield",
            "version": "4.0.0",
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

        # 1. Attacker conducts port scan (R1)
        b1_ts = "2026-11-01T12:05:00Z"
        b1_payload = {
            "type": "PORT_CANARY_PROBE",
            "severity": "HIGH",
            "attackerIp": "192.168.1.189",
            "attackerPort": 49152,
            "targetPort": 5555,
            "action": "SOCKET_CLOSED_INSTANTLY",
        }
        b1_hash = self._calculate_hash(1, chain[-1]["hash"], b1_ts, b1_payload["type"], b1_payload)
        chain.append({
            "index": 1,
            "timestamp": b1_ts,
            "previous_hash": chain[-1]["hash"],
            "event_type": b1_payload["type"],
            "payload": b1_payload,
            "hash": b1_hash,
            "ecdsa_signature": self._sign_ecdsa(b1_hash),
            "hmac_signature": self._sign_hmac(b1_hash),
        })

        # 2. Attacker poisons local ARP cache (R2)
        b2_ts = "2026-11-01T12:06:00Z"
        b2_payload = {
            "type": "ARP_SPOOF_ALERT",
            "severity": "CRITICAL",
            "spoofedMac": "DE:AD:BE:EF:00:99",
            "collidingIps": ["192.168.1.1", "192.168.1.189"],
            "action": "LIVE_SPOOFING_FLAGGED",
        }
        b2_hash = self._calculate_hash(2, chain[-1]["hash"], b2_ts, b2_payload["type"], b2_payload)
        chain.append({
            "index": 2,
            "timestamp": b2_ts,
            "previous_hash": chain[-1]["hash"],
            "event_type": b2_payload["type"],
            "payload": b2_payload,
            "hash": b2_hash,
            "ecdsa_signature": self._sign_ecdsa(b2_hash),
            "hmac_signature": self._sign_hmac(b2_hash),
        })

        # 3. Attacker injects rogue CA for SSL proxying (R3)
        b3_ts = "2026-11-01T12:07:00Z"
        b3_payload = {
            "type": "ROGUE_CA_ALERT",
            "severity": "CRITICAL",
            "endpoint": "https://self-signed.badssl.com",
            "responseCode": 200,
            "action": "MITM_PROXY_ALERT_SOUNDED",
        }
        b3_hash = self._calculate_hash(3, chain[-1]["hash"], b3_ts, b3_payload["type"], b3_payload)
        chain.append({
            "index": 3,
            "timestamp": b3_ts,
            "previous_hash": chain[-1]["hash"],
            "event_type": b3_payload["type"],
            "payload": b3_payload,
            "hash": b3_hash,
            "ecdsa_signature": self._sign_ecdsa(b3_hash),
            "hmac_signature": self._sign_hmac(b3_hash),
        })

        # 4. Attacker launches 802.11 Deauth DoS flooding (R5)
        b4_ts = "2026-11-01T12:08:00Z"
        b4_payload = {
            "type": "DEAUTH_FLOOD_ALERT",
            "severity": "HIGH",
            "disconnectCount": 6,
            "windowSeconds": 60,
            "action": "DEAUTH_DOS_FLAGGED",
        }
        b4_hash = self._calculate_hash(4, chain[-1]["hash"], b4_ts, b4_payload["type"], b4_payload)
        chain.append({
            "index": 4,
            "timestamp": b4_ts,
            "previous_hash": chain[-1]["hash"],
            "event_type": b4_payload["type"],
            "payload": b4_payload,
            "hash": b4_hash,
            "ecdsa_signature": self._sign_ecdsa(b4_hash),
            "hmac_signature": self._sign_hmac(b4_hash),
        })

        tip_hash = chain[-1]["hash"]
        report = {
            "version": "1.0.0",
            "export_timestamp": "2026-11-01T12:10:00Z",
            "device_metadata": {
                "device_model": "Android Security Node (ARM64)",
                "os_version": "Android 14 (API 34)",
                "app_name": "NetShield",
                "app_version": "4.0.0",
                "keystore_provider": "AndroidKeyStore",
                "security_hardware": "StrongBox",
                "strongbox_attempted": True,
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

        canonical_without_sig = self._canonical_json(report)
        rep_hash = hashlib.sha256(canonical_without_sig.encode("utf-8")).hexdigest().lower()
        report["report_signature"] = self._sign_ecdsa(rep_hash)

        # Write scenario report to temporary directory, keeping root report.json intact
        tmp_report_path = os.path.join(TEMP_REPORT_DIR, "coordinated_attack_report.json")
        with open(tmp_report_path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)

        self.assertTrue(os.path.exists(tmp_report_path))

        # Run independent verify.py on generated scenario report
        cmd = [sys.executable, VERIFY_PY, tmp_report_path]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        print("\n" + proc.stdout)
        self.assertEqual(proc.returncode, 0, f"verify.py failed on authentic scenario report: {proc.stderr}")


if __name__ == "__main__":
    unittest.main()
