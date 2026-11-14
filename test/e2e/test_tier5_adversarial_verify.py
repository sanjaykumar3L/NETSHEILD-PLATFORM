#!/usr/bin/env python3
"""
NetShield Forensic Ledger Tier 5 Adversarial Verification Test Suite
Target: verify.py (Requirement R4)

Tests:
1. Cryptographic attack vectors:
   - Truncated ECDSA DER signatures
   - Bit-flipped ECDSA DER signatures
   - Corrupted ASN.1 sequence headers
   - Non-EC public keys (RSA 2048-bit)
   - Invalid EC curve public keys (secp384r1)
   - Malformed / corrupted PEM strings
   - Non-hex HMAC key metadata
   - Wrong-length (16-byte, 48-byte) HMAC keys
   - Forged HMAC digests
2. Schema & Structure attack vectors:
   - Malformed JSON files (syntax errors, truncated files, empty files)
   - Missing required top-level schema keys
   - Empty chain ([])
   - Broken summary invariants (total_blocks mismatch, genesis_hash mismatch, tip_hash mismatch)
   - Corrupted master ECDSA and master HMAC signatures over ledger tip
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
from cryptography.hazmat.primitives.asymmetric import ec, rsa

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
VERIFY_PY = os.path.join(PROJECT_ROOT, "verify.py")
TEMP_REPORT_DIR = os.path.join(os.path.dirname(__file__), "tmp")


class TestTier5AdversarialVerify(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.makedirs(TEMP_REPORT_DIR, exist_ok=True)

        # Generate genuine NIST P-256 (secp256r1) keypair for baseline
        cls.ec_private_key = ec.generate_private_key(ec.SECP256R1())
        cls.ec_public_key = cls.ec_private_key.public_key()
        cls.ec_public_pem = cls.ec_public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")
        cls.ec_public_raw_b64 = base64.b64encode(
            cls.ec_public_key.public_bytes(
                encoding=serialization.Encoding.DER,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        ).decode("utf-8")

        # 32-byte HMAC key
        cls.hmac_key = b"Mock_Test_Fixture_Audit_Key_32B!"[:32]
        cls.hmac_key_hex = cls.hmac_key.hex()

        # Generate RSA 2048 keypair for curve spoofing attack
        cls.rsa_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.rsa_public_pem = cls.rsa_private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")

        # Generate SECP384R1 keypair for wrong-curve attack
        cls.p384_private_key = ec.generate_private_key(ec.SECP384R1())
        cls.p384_public_pem = cls.p384_private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")

    def _canonical_json(self, obj) -> str:
        return json.dumps(obj, sort_keys=True, separators=(",", ":"))

    def _calculate_hash(self, index: int, prev_hash: str, timestamp: str, event_type: str, payload: dict) -> str:
        canonical_payload = self._canonical_json(payload)
        raw = f"{index}|{prev_hash}|{timestamp}|{event_type}|{canonical_payload}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest().lower()

    def _sign_ecdsa(self, block_hash: str) -> str:
        sig_der = self.ec_private_key.sign(block_hash.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
        return base64.b64encode(sig_der).decode("utf-8")

    def _sign_hmac(self, block_hash: str) -> str:
        return hmac.new(self.hmac_key, block_hash.encode("utf-8"), hashlib.sha256).hexdigest().lower()

    def _create_base_report(self, num_blocks: int = 3) -> dict:
        chain = []
        # Genesis block
        genesis_prev = "0" * 64
        genesis_ts = "2026-11-01T12:00:00Z"
        genesis_payload = {"app": "NetShield", "event": "GENESIS_INITIALIZATION", "version": "2.0.0"}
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

        events = [
            ("PORT_CANARY_PROBE", {"attackerIp": "192.168.1.180", "targetPort": 5555}),
            ("ARP_SPOOF_DETECTED", {"spoofedMac": "00:11:22:33:44:55", "collidingIps": ["192.168.1.1", "192.168.1.50"]}),
            ("BADSSL_MITM_PROBE", {"endpoint": "https://self-signed.badssl.com", "isSecure": True}),
        ]

        for i in range(1, num_blocks):
            prev = chain[i - 1]
            ev_type, payload = events[(i - 1) % len(events)]
            ts = f"2026-11-01T12:0{i}:00Z"
            b_hash = self._calculate_hash(i, prev["hash"], ts, ev_type, payload)
            chain.append({
                "index": i,
                "timestamp": ts,
                "previous_hash": prev["hash"],
                "event_type": ev_type,
                "payload": payload,
                "hash": b_hash,
                "ecdsa_signature": self._sign_ecdsa(b_hash),
                "hmac_signature": self._sign_hmac(b_hash),
            })

        tip_hash = chain[-1]["hash"]
        return {
            "version": "1.0.0",
            "export_timestamp": "2026-11-01T12:30:00Z",
            "device_metadata": {
                "device_model": "Adversarial Test Target",
                "os_version": "Android 14 (API 34)",
                "security_hardware": "StrongBox / Hardware KeyStore",
                "app_name": "NetShield",
                "app_version": "2.0.0",
            },
            "public_key": {
                "algorithm": "EC",
                "curve": "secp256r1",
                "format": "X.509 SubjectPublicKeyInfo",
                "pem": self.ec_public_pem,
                "raw_base64": self.ec_public_raw_b64,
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

    def _run_verify(self, report_dict_or_path) -> int:
        if isinstance(report_dict_or_path, str):
            path = report_dict_or_path
        else:
            path = os.path.join(TEMP_REPORT_DIR, "tier5_temp_report.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(report_dict_or_path, f, indent=2)

        cmd = [sys.executable, VERIFY_PY, path]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        return proc.returncode

    # =========================================================================
    # Group 1: Cryptographic Attack Vectors (ECDSA, Curves, HMAC)
    # =========================================================================

    def test_t5_truncated_ecdsa_der_signature_rejected(self):
        """T5.CRYPTO.1: Truncated ECDSA DER signature is rejected with exit code 1"""
        report = self._create_base_report(num_blocks=3)
        # Squeeze DER signature to 10 bytes
        raw_sig = base64.b64decode(report["chain"][1]["ecdsa_signature"])
        truncated_sig = base64.b64encode(raw_sig[:10]).decode("utf-8")
        report["chain"][1]["ecdsa_signature"] = truncated_sig

        exit_code = self._run_verify(report)
        self.assertEqual(exit_code, 1, "Truncated ECDSA DER signature must be rejected")

    def test_t5_bit_flipped_ecdsa_der_signature_rejected(self):
        """T5.CRYPTO.2: Single bit flip in ECDSA DER signature is rejected with exit code 1"""
        report = self._create_base_report(num_blocks=3)
        raw_sig = bytearray(base64.b64decode(report["chain"][1]["ecdsa_signature"]))
        # Flip a bit in the s-scalar (near the end of the DER structure)
        raw_sig[-5] ^= 0x01
        report["chain"][1]["ecdsa_signature"] = base64.b64encode(raw_sig).decode("utf-8")

        exit_code = self._run_verify(report)
        self.assertEqual(exit_code, 1, "Bit-flipped ECDSA signature must be rejected")

    def test_t5_corrupted_asn1_sequence_header_rejected(self):
        """T5.CRYPTO.3: Corrupted ASN.1 sequence tag (0x30 -> 0x31) is rejected with exit code 1"""
        report = self._create_base_report(num_blocks=3)
        raw_sig = bytearray(base64.b64decode(report["chain"][1]["ecdsa_signature"]))
        # Replace 0x30 (SEQUENCE tag) with 0x31
        raw_sig[0] = 0x31
        report["chain"][1]["ecdsa_signature"] = base64.b64encode(raw_sig).decode("utf-8")

        exit_code = self._run_verify(report)
        self.assertEqual(exit_code, 1, "Invalid ASN.1 DER tag must be rejected")

    def test_t5_rsa_public_key_pem_rejected(self):
        """T5.CRYPTO.4: RSA public key PEM substituted for EC key is rejected with exit code 1"""
        report = self._create_base_report(num_blocks=3)
        report["public_key"]["pem"] = self.rsa_public_pem
        report["public_key"]["algorithm"] = "RSA"

        exit_code = self._run_verify(report)
        self.assertEqual(exit_code, 1, "Non-EC (RSA) public key must be rejected")

    def test_t5_wrong_ec_curve_secp384r1_rejected(self):
        """T5.CRYPTO.5: Public key using non-approved curve (secp384r1) is rejected with exit code 1"""
        report = self._create_base_report(num_blocks=3)
        report["public_key"]["pem"] = self.p384_public_pem
        report["public_key"]["curve"] = "secp384r1"

        exit_code = self._run_verify(report)
        self.assertEqual(exit_code, 1, "Non-secp256r1 curve must be rejected")

    def test_t5_corrupted_public_key_pem_header_rejected(self):
        """T5.CRYPTO.6: Corrupted PEM header / invalid PEM format is rejected with exit code 1"""
        report = self._create_base_report(num_blocks=2)
        report["public_key"]["pem"] = "-----BEGIN CORRUPTED KEY-----\nNOT_BASE_64!!!\n-----END CORRUPTED KEY-----"

        exit_code = self._run_verify(report)
        self.assertEqual(exit_code, 1, "Corrupted PEM header must be rejected")

    def test_t5_non_hex_hmac_key_rejected(self):
        """T5.CRYPTO.7: Non-hex characters in HMAC metadata key_hex are rejected with exit code 1"""
        report = self._create_base_report(num_blocks=2)
        report["hmac_metadata"]["key_hex"] = "ZZZZ" * 16

        exit_code = self._run_verify(report)
        self.assertEqual(exit_code, 1, "Non-hex HMAC key must be rejected")

    def test_t5_invalid_length_hmac_key_rejected(self):
        """T5.CRYPTO.8: 16-byte (32 hex) HMAC key (expected 32-byte / 64 hex) is rejected with exit code 1"""
        report = self._create_base_report(num_blocks=2)
        report["hmac_metadata"]["key_hex"] = "ab" * 16  # Only 16 bytes

        exit_code = self._run_verify(report)
        self.assertEqual(exit_code, 1, "16-byte HMAC key must be rejected")

    def test_t5_forged_random_hmac_digest_rejected(self):
        """T5.CRYPTO.9: Forged random 64-char hex HMAC signature on block is rejected with exit code 1"""
        report = self._create_base_report(num_blocks=3)
        report["chain"][1]["hmac_signature"] = "deadbeefcafebabedeadbeefcafebabedeadbeefcafebabedeadbeefcafebabe"

        exit_code = self._run_verify(report)
        self.assertEqual(exit_code, 1, "Forged HMAC signature must be rejected")

    # =========================================================================
    # Group 2: Schema & Structure Attack Vectors
    # =========================================================================

    def test_t5_malformed_json_syntax_error_rejected(self):
        """T5.SCHEMA.1: Malformed JSON syntax error in report file is rejected with exit code 1"""
        path = os.path.join(TEMP_REPORT_DIR, "malformed_syntax.json")
        with open(path, "w", encoding="utf-8") as f:
            f.write('{"version": "1.0.0", "chain": [')  # Unclosed JSON

        exit_code = self._run_verify(path)
        self.assertEqual(exit_code, 1, "Malformed JSON syntax must exit with code 1")

    def test_t5_empty_json_file_rejected(self):
        """T5.SCHEMA.2: 0-byte empty file is rejected with exit code 1"""
        path = os.path.join(TEMP_REPORT_DIR, "empty_file.json")
        with open(path, "w", encoding="utf-8") as f:
            f.write("")

        exit_code = self._run_verify(path)
        self.assertEqual(exit_code, 1, "Empty JSON file must exit with code 1")

    def test_t5_missing_schema_keys_systematic_rejection(self):
        """T5.SCHEMA.3: Missing any top-level schema key is individually rejected with exit code 1"""
        required_keys = ["version", "export_timestamp", "device_metadata", "public_key", "chain", "ledger_summary"]
        for key in required_keys:
            report = self._create_base_report(num_blocks=2)
            del report[key]

            exit_code = self._run_verify(report)
            self.assertEqual(exit_code, 1, f"Missing required top-level key '{key}' must exit with code 1")

    def test_t5_empty_chain_rejected(self):
        """T5.SCHEMA.4: Empty chain list ('chain': []) is rejected with exit code 1"""
        report = self._create_base_report(num_blocks=2)
        report["chain"] = []

        exit_code = self._run_verify(report)
        self.assertEqual(exit_code, 1, "Empty chain must exit with code 1")

    # =========================================================================
    # Group 3: Summary & Master Integrity Attacks
    # =========================================================================

    def test_t5_summary_total_blocks_mismatch_rejected(self):
        """T5.SUMMARY.1: Ledger summary total_blocks count mismatch is rejected with exit code 1"""
        report = self._create_base_report(num_blocks=3)
        report["ledger_summary"]["total_blocks"] = 99  # Actual is 3

        exit_code = self._run_verify(report)
        self.assertEqual(exit_code, 1, "total_blocks count mismatch must exit with code 1")

    def test_t5_summary_genesis_hash_mismatch_rejected(self):
        """T5.SUMMARY.2: Ledger summary genesis_hash mismatch is rejected with exit code 1"""
        report = self._create_base_report(num_blocks=3)
        report["ledger_summary"]["genesis_hash"] = "0" * 64

        exit_code = self._run_verify(report)
        self.assertEqual(exit_code, 1, "genesis_hash mismatch must exit with code 1")

    def test_t5_summary_tip_hash_mismatch_rejected(self):
        """T5.SUMMARY.3: Ledger summary tip_hash mismatch is rejected with exit code 1"""
        report = self._create_base_report(num_blocks=3)
        report["ledger_summary"]["tip_hash"] = "f" * 64

        exit_code = self._run_verify(report)
        self.assertEqual(exit_code, 1, "tip_hash mismatch must exit with code 1")

    def test_t5_summary_master_ecdsa_signature_tampered_rejected(self):
        """T5.SUMMARY.4: Bit-flipped master ECDSA signature over tip hash is rejected with exit code 1"""
        report = self._create_base_report(num_blocks=3)
        raw_sig = bytearray(base64.b64decode(report["ledger_summary"]["master_ecdsa_signature"]))
        raw_sig[-4] ^= 0x01
        report["ledger_summary"]["master_ecdsa_signature"] = base64.b64encode(raw_sig).decode("utf-8")

        exit_code = self._run_verify(report)
        self.assertEqual(exit_code, 1, "Tampered master ECDSA signature must exit with code 1")

    def test_t5_summary_master_hmac_signature_tampered_rejected(self):
        """T5.SUMMARY.5: Bit-flipped master HMAC signature over tip hash is rejected with exit code 1"""
        report = self._create_base_report(num_blocks=3)
        report["ledger_summary"]["master_hmac_signature"] = "deadbeef" * 8

        exit_code = self._run_verify(report)
        self.assertEqual(exit_code, 1, "Tampered master HMAC signature must exit with code 1")


if __name__ == "__main__":
    unittest.main(verbosity=2)
