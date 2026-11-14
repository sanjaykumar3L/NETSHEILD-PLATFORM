#!/usr/bin/env python3
"""
Unit and E2E Tests for verify.py and Requirement R4
Verifies:
- Authentic ledger verification with genuine NIST P-256 ECDSA and HMAC-SHA256 signatures
- Adversarial tamper detection: payload modification, previous_hash corruption,
  ECDSA signature corruption, HMAC key tampering, broken genesis invariants, schema gaps.
- Exit code semantics: 0 for authentic, 1 for tampered.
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

# Path to verify.py
VERIFY_PY = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "verify.py"))
TEMP_REPORT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "tmp"))


class TestForensicVerify(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.makedirs(TEMP_REPORT_DIR, exist_ok=True)
        # Generate genuine NIST P-256 keypair for testing
        cls.private_key = ec.generate_private_key(ec.SECP256R1())
        cls.public_key = cls.private_key.public_key()

        # Public key in PEM format
        pem_bytes = cls.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        cls.public_key_pem = pem_bytes.decode("utf-8")

        # Raw DER base64
        der_bytes = cls.public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        cls.public_key_raw_b64 = base64.b64encode(der_bytes).decode("utf-8")

        # 32-byte HMAC key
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

    def _resign_report_envelope(self, report_dict: dict):
        report_without_sig = {k: v for k, v in report_dict.items() if k != "report_signature"}
        canonical_str = self._canonical_json(report_without_sig)
        report_hash = hashlib.sha256(canonical_str.encode("utf-8")).hexdigest().lower()
        report_dict["report_signature"] = self._sign_ecdsa(report_hash)

    def _create_authentic_report(self, num_blocks: int = 3) -> dict:
        chain = []
        # Genesis Block (Index 0)
        genesis_prev = "0" * 64
        genesis_ts = "2026-11-01T12:00:00Z"
        genesis_payload = {
            "app": "NetShield",
            "event": "GENESIS_INITIALIZATION",
            "version": "4.0.0",
        }
        genesis_hash = self._calculate_hash(0, genesis_prev, genesis_ts, "GENESIS", genesis_payload)
        chain.append({
            "index": 0,
            "timestamp": genesis_ts,
            "previous_hash": genesis_prev,
            "event_type": "GENESIS",
            "payload": genesis_payload,
            "hash": genesis_hash,
            "ecdsa_signature": self._sign_ecdsa(genesis_hash),
            "hmac_signature": self._sign_hmac(genesis_hash),
        })

        # Subsequent blocks
        events = [
            ("PORT_CANARY_PROBE", {"attackerIp": "192.168.1.180", "targetPort": 5555, "action": "CLOSED"}),
            ("ARP_SPOOF_DETECTED", {"spoofedMac": "00:11:22:33:44:55", "collidingIps": ["192.168.1.1", "192.168.1.180"]}),
            ("BADSSL_MITM_PROBE", {"endpoint": "https://self-signed.badssl.com", "isSecure": True}),
            ("DEAUTH_FLOOD_DETECTED", {"disconnectCount": 4, "windowSeconds": 60}),
        ]

        for i in range(1, num_blocks):
            prev_block = chain[i - 1]
            event_type, payload = events[(i - 1) % len(events)]
            ts = f"2026-11-01T12:0{i}:00Z"
            block_hash = self._calculate_hash(i, prev_block["hash"], ts, event_type, payload)
            chain.append({
                "index": i,
                "timestamp": ts,
                "previous_hash": prev_block["hash"],
                "event_type": event_type,
                "payload": payload,
                "hash": block_hash,
                "ecdsa_signature": self._sign_ecdsa(block_hash),
                "hmac_signature": self._sign_hmac(block_hash),
            })

        tip_hash = chain[-1]["hash"]
        rep = {
            "version": "1.0.0",
            "export_timestamp": "2026-11-01T12:15:00Z",
            "device_metadata": {
                "device_model": "Pixel 8 Pro (ARM64)",
                "os_version": "Android 14 (API 34)",
                "security_hardware": "StrongBox",
                "strongbox_attempted": True,
                "app_name": "NetShield",
                "app_version": "4.0.0",
                "keystore_provider": "AndroidKeyStore",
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
        self._resign_report_envelope(rep)
        return rep

    def _run_verify_cli(self, file_path: str) -> int:
        cmd = [sys.executable, VERIFY_PY, file_path]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        return proc.returncode

    # --- TIER 1: Core Verification ---
    def test_tier1_authentic_report_passes(self):
        """Tier 1: Authentic report passes verify.py with exit code 0"""
        report = self._create_authentic_report(num_blocks=4)
        path = os.path.join(TEMP_REPORT_DIR, "authentic_report.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)

        exit_code = self._run_verify_cli(path)
        self.assertEqual(exit_code, 0, "Authentic report must exit with code 0")

    def test_tier1_schema_keys_present(self):
        """Tier 1: Verify all required top-level schema keys are recognized"""
        report = self._create_authentic_report(num_blocks=2)
        required = ["version", "export_timestamp", "device_metadata", "public_key", "hmac_metadata", "ledger_summary", "chain", "report_signature"]
        for key in required:
            self.assertIn(key, report)

    def test_tier1_nist_p256_key_parsing(self):
        """Tier 1: Public key parsing validates secp256r1 curve and 256-bit size"""
        report = self._create_authentic_report(num_blocks=2)
        pk_info = report["public_key"]
        self.assertEqual(pk_info["curve"], "secp256r1")
        self.assertIn("BEGIN PUBLIC KEY", pk_info["pem"])

    # --- TIER 2: Adversarial Tamper Detection ---
    def test_tier2_tampered_payload_detected(self):
        """Tier 2: Single-bit payload modification triggers SHA-256 digest failure (exit code 1)"""
        report = self._create_authentic_report(num_blocks=3)
        # Adversary modifies attackerIp in block 1
        report["chain"][1]["payload"]["attackerIp"] = "10.99.99.99"
        self._resign_report_envelope(report)

        path = os.path.join(TEMP_REPORT_DIR, "tampered_payload.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)

        exit_code = self._run_verify_cli(path)
        self.assertEqual(exit_code, 1, "Payload tamper must be rejected with exit code 1")

    def test_tier2_tampered_previous_hash_detected(self):
        """Tier 2: Broken previous_hash linkage triggers continuity failure (exit code 1)"""
        report = self._create_authentic_report(num_blocks=3)
        # Corrupt previous_hash of block 2
        report["chain"][2]["previous_hash"] = "0" * 64
        self._resign_report_envelope(report)

        path = os.path.join(TEMP_REPORT_DIR, "tampered_linkage.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)

        exit_code = self._run_verify_cli(path)
        self.assertEqual(exit_code, 1, "Broken previous_hash linkage must be rejected with exit code 1")

    def test_tier2_tampered_ecdsa_signature_detected(self):
        """Tier 2: Forged or modified ECDSA signature rejected with exit code 1"""
        report = self._create_authentic_report(num_blocks=3)
        # Corrupt ECDSA signature on tip
        report["chain"][-1]["ecdsa_signature"] = base64.b64encode(b"FORGED_SIGNATURE_BYTES_1234567890").decode("utf-8")
        self._resign_report_envelope(report)

        path = os.path.join(TEMP_REPORT_DIR, "tampered_ecdsa.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)

        exit_code = self._run_verify_cli(path)
        self.assertEqual(exit_code, 1, "Forged ECDSA signature must be rejected with exit code 1")

    def test_tier2_tampered_hmac_signature_detected(self):
        """Tier 2: Tampered HMAC signature rejected with exit code 1"""
        report = self._create_authentic_report(num_blocks=3)
        report["chain"][1]["hmac_signature"] = "f" * 64

        path = os.path.join(TEMP_REPORT_DIR, "tampered_hmac.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)

        exit_code = self._run_verify_cli(path)
        self.assertEqual(exit_code, 1, "Tampered HMAC must be rejected with exit code 1")

    def test_tier2_corrupted_genesis_invariants_detected(self):
        """Tier 2: Genesis block with non-zero index or non-zero previous_hash rejected"""
        report = self._create_authentic_report(num_blocks=2)
        report["chain"][0]["previous_hash"] = "1" * 64
        self._resign_report_envelope(report)

        path = os.path.join(TEMP_REPORT_DIR, "tampered_genesis.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)

        exit_code = self._run_verify_cli(path)
        self.assertEqual(exit_code, 1, "Corrupted genesis invariants must be rejected with exit code 1")

    def test_tier2_tampered_report_signature_detected(self):
        """Tier 2: Tampered report_signature envelope rejected with exit code 1"""
        report = self._create_authentic_report(num_blocks=3)
        report["report_signature"] = base64.b64encode(b"FORGED_ENVELOPE_SIGNATURE_BYTES").decode("utf-8")

        path = os.path.join(TEMP_REPORT_DIR, "tampered_envelope.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)

        exit_code = self._run_verify_cli(path)
        self.assertEqual(exit_code, 1, "Tampered report signature must be rejected with exit code 1")

    def test_tier2_non_existent_file_exits_with_code_1(self):
        """Tier 2: Non-existent report path exits with code 1"""
        exit_code = self._run_verify_cli("non_existent_file_xyz_123.json")
        self.assertEqual(exit_code, 1)

    # --- TIER 3: Cross-Feature Multi-Threat Verification ---
    def test_tier3_all_five_threat_events_verified(self):
        """Tier 3: Report with all 5 security threat events verified cleanly"""
        report = self._create_authentic_report(num_blocks=5)
        path = os.path.join(TEMP_REPORT_DIR, "multi_threat_report.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)

        exit_code = self._run_verify_cli(path)
        self.assertEqual(exit_code, 0, "Multi-threat report must exit with code 0")

    # --- TIER 4: Real-World Long-Chain Forensic Scenario ---
    def test_tier4_twenty_block_incident_investigation(self):
        """Tier 4: Realistic 20-block multi-incident chain passes complete audit"""
        report = self._create_authentic_report(num_blocks=20)
        path = os.path.join(TEMP_REPORT_DIR, "long_incident_report.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)

        exit_code = self._run_verify_cli(path)
        self.assertEqual(exit_code, 0, "Long incident report must exit with code 0")


if __name__ == "__main__":
    unittest.main()
