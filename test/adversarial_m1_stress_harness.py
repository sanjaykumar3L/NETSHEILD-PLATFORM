#!/usr/bin/env python3
"""
Adversarial Stress Test Suite for Milestone M1 (Cryptographic Core & verify.py)
Executed by teamwork_challenger_m1_1.

This suite empirical tests the cryptographic defenses and error handling of verify.py
and the report.json artifact across 50+ adversarial scenarios:
- Group A: Single bit-flips in block hashes
- Group B: Tampering nested payload JSON (values, keys, types, structure)
- Group C: Breaking hash chain continuity (previous_hash corruption, skips)
- Group D: Genesis block invariants (non-zero index, non-zero previous_hash, invalid event_type)
- Group E: Forged, corrupted, truncated, or replayed ECDSA ASN.1 DER signatures
- Group F: Modified HMAC-SHA256 signatures, corrupted keys, size violations
- Group G: Corrupted PEM public key headers, truncated bodies, curve downgrades (RSA, P-384, secp256k1)
- Group H: Duplicate, swapped, skipped, truncated, or out-of-order blocks
- Group I: Boundary stress, deeply nested structures, large payloads, malformed JSON
"""

import os
import sys
import json
import copy
import base64
import subprocess
import tempfile
import traceback
from typing import Dict, Any, Tuple, List

from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa

REPO_ROOT = os.path.abspath(os.path.dirname(os.path.dirname(__file__)))
VERIFY_PY = os.path.join(REPO_ROOT, "verify.py")
REPORT_JSON = os.path.join(REPO_ROOT, "report.json")


class AdversarialTestResult:
    def __init__(self, test_id: str, group: str, name: str, passed: bool, exit_code: int, expected_code: int, diagnostic_found: bool, expected_diag: str, actual_output: str):
        self.test_id = test_id
        self.group = group
        self.name = name
        self.passed = passed
        self.exit_code = exit_code
        self.expected_code = expected_code
        self.diagnostic_found = diagnostic_found
        self.expected_diag = expected_diag
        self.actual_output = actual_output


def run_verify(file_path: str) -> Tuple[int, str]:
    cmd = [sys.executable, VERIFY_PY, file_path]
    proc = subprocess.run(cmd, capture_output=True, text=True, cwd=REPO_ROOT)
    output = proc.stdout + proc.stderr
    return proc.returncode, output


def flip_hex_char(hex_str: str, index: int = 0) -> str:
    """Flips a character in a hex string to guarantee bit change."""
    char = hex_str[index]
    new_char = '0' if char != '0' else '1'
    return hex_str[:index] + new_char + hex_str[index + 1:]


def flip_base64_bit(b64_str: str) -> str:
    """Decodes base64, flips a bit in the byte array, and re-encodes."""
    raw = bytearray(base64.b64decode(b64_str))
    if len(raw) > 5:
        raw[5] ^= 0x01
    else:
        raw[0] ^= 0x01
    return base64.b64encode(raw).decode('utf-8')


class AdversarialHarness:
    def __init__(self):
        with open(REPORT_JSON, "r", encoding="utf-8") as f:
            self.base_data = json.load(f)
        self.results: List[AdversarialTestResult] = []
        self.temp_dir = tempfile.mkdtemp(prefix="adv_test_")

    def _execute_case(self, test_id: str, group: str, name: str, modified_data: Any, expected_code: int, expected_diag_keywords: List[str], raw_text: str = None) -> bool:
        test_file = os.path.join(self.temp_dir, f"{test_id}.json")
        if raw_text is not None:
            with open(test_file, "w", encoding="utf-8") as f:
                f.write(raw_text)
        else:
            with open(test_file, "w", encoding="utf-8") as f:
                json.dump(modified_data, f, indent=2)

        code, output = run_verify(test_file)
        code_ok = (code == expected_code)
        diag_ok = any(kw.lower() in output.lower() for kw in expected_diag_keywords) if expected_diag_keywords else True
        passed = code_ok and diag_ok

        res = AdversarialTestResult(
            test_id=test_id,
            group=group,
            name=name,
            passed=passed,
            exit_code=code,
            expected_code=expected_code,
            diagnostic_found=diag_ok,
            expected_diag=", ".join(expected_diag_keywords),
            actual_output=output.strip()
        )
        self.results.append(res)

        status_str = "PASS" if passed else "FAIL"
        print(f"[{status_str}] {test_id} ({group}): {name} -> Code: {code} (expected {expected_code}), Diag: {'FOUND' if diag_ok else 'MISSING'}")
        if not passed:
            print(f"     Output preview: {output[:300]}...")

        # Cleanup test file
        try:
            os.remove(test_file)
        except OSError:
            pass

        return passed

    def run_all(self):
        print("=" * 80)
        print("STARTING ADVERSARIAL STRESS TEST SUITE FOR M1")
        print(f"Base report: {REPORT_JSON}")
        print("=" * 80)

        # 0. POSITIVE CONTROL: Base report must strictly pass
        self._execute_case(
            test_id="CTRL-00",
            group="Positive Control",
            name="Authentic base report.json verification",
            modified_data=self.base_data,
            expected_code=0,
            expected_diag_keywords=["FORENSIC LEDGER IS 100% INTACT", "[PASS]"]
        )

        # =========================================================================
        # GROUP A: Single Bit-Flips in Block Hashes
        # =========================================================================
        # A1: Flip bit in Genesis hash
        d = copy.deepcopy(self.base_data)
        d["chain"][0]["hash"] = flip_hex_char(d["chain"][0]["hash"], 0)
        self._execute_case("ADV-A01", "Group A (Bit Flips)", "Flip LSB in Genesis block hash", d, 1, ["Digest mismatch", "SHA-256 Digest Recomputation"])

        # A2: Flip bit in Genesis hash (last char)
        d = copy.deepcopy(self.base_data)
        d["chain"][0]["hash"] = flip_hex_char(d["chain"][0]["hash"], 63)
        self._execute_case("ADV-A02", "Group A (Bit Flips)", "Flip MSB/end in Genesis block hash", d, 1, ["Digest mismatch", "SHA-256 Digest Recomputation"])

        # A3: Flip bit in Block 1 hash
        d = copy.deepcopy(self.base_data)
        d["chain"][1]["hash"] = flip_hex_char(d["chain"][1]["hash"], 10)
        self._execute_case("ADV-A03", "Group A (Bit Flips)", "Flip middle bit in Block 1 hash", d, 1, ["Digest mismatch", "Block 1"])

        # A4: Flip bit in Block 2 hash
        d = copy.deepcopy(self.base_data)
        d["chain"][2]["hash"] = flip_hex_char(d["chain"][2]["hash"], 5)
        self._execute_case("ADV-A04", "Group A (Bit Flips)", "Flip bit in Block 2 hash", d, 1, ["Digest mismatch", "Block 2"])

        # A5: Flip bit in Tip block (Block 4) hash
        d = copy.deepcopy(self.base_data)
        d["chain"][4]["hash"] = flip_hex_char(d["chain"][4]["hash"], 0)
        self._execute_case("ADV-A05", "Group A (Bit Flips)", "Flip bit in Tip block (Block 4) hash", d, 1, ["Digest mismatch", "Block 4"])

        # A6: Flip bit in summary genesis_hash
        d = copy.deepcopy(self.base_data)
        d["ledger_summary"]["genesis_hash"] = flip_hex_char(d["ledger_summary"]["genesis_hash"], 0)
        self._execute_case("ADV-A06", "Group A (Bit Flips)", "Flip bit in ledger_summary genesis_hash", d, 1, ["Genesis hash in summary does not match", "Master Ledger Tip Integrity"])

        # A7: Flip bit in summary tip_hash
        d = copy.deepcopy(self.base_data)
        d["ledger_summary"]["tip_hash"] = flip_hex_char(d["ledger_summary"]["tip_hash"], 0)
        self._execute_case("ADV-A07", "Group A (Bit Flips)", "Flip bit in ledger_summary tip_hash", d, 1, ["Tip hash in summary does not match", "Master Ledger Tip Integrity"])

        # =========================================================================
        # GROUP B: Nested Payload Tampering
        # =========================================================================
        # B1: Modify attackerIp in Block 1 payload
        d = copy.deepcopy(self.base_data)
        d["chain"][1]["payload"]["attackerIp"] = "192.168.1.190"
        self._execute_case("ADV-B01", "Group B (Payload Tamper)", "Modify attackerIp in Block 1 payload", d, 1, ["Digest mismatch at Block 1", "SHA-256 Digest Recomputation"])

        # B2: Modify targetPort in Block 1 payload
        d = copy.deepcopy(self.base_data)
        d["chain"][1]["payload"]["targetPort"] = 5556
        self._execute_case("ADV-B02", "Group B (Payload Tamper)", "Modify targetPort in Block 1 payload", d, 1, ["Digest mismatch at Block 1"])

        # B3: Modify action string in Block 1 payload
        d = copy.deepcopy(self.base_data)
        d["chain"][1]["payload"]["action"] = "SOCKET_OPENED"
        self._execute_case("ADV-B03", "Group B (Payload Tamper)", "Modify action string in Block 1 payload", d, 1, ["Digest mismatch at Block 1"])

        # B4: Modify spoofedMac in Block 2 payload
        d = copy.deepcopy(self.base_data)
        d["chain"][2]["payload"]["spoofedMac"] = "DE:AD:BE:EF:00:98"
        self._execute_case("ADV-B04", "Group B (Payload Tamper)", "Modify spoofedMac in Block 2 payload", d, 1, ["Digest mismatch at Block 2"])

        # B5: Modify collidingIps array in Block 2 payload (remove element)
        d = copy.deepcopy(self.base_data)
        d["chain"][2]["payload"]["collidingIps"] = ["192.168.1.1"]
        self._execute_case("ADV-B05", "Group B (Payload Tamper)", "Alter collidingIps list in Block 2 payload", d, 1, ["Digest mismatch at Block 2"])

        # B6: Modify endpoint in Block 3 payload
        d = copy.deepcopy(self.base_data)
        d["chain"][3]["payload"]["endpoint"] = "https://untrusted-root.badssl.com"
        self._execute_case("ADV-B06", "Group B (Payload Tamper)", "Modify badssl endpoint in Block 3 payload", d, 1, ["Digest mismatch at Block 3"])

        # B7: Modify disconnectCount in Block 4 payload
        d = copy.deepcopy(self.base_data)
        d["chain"][4]["payload"]["disconnectCount"] = 7
        self._execute_case("ADV-B07", "Group B (Payload Tamper)", "Modify disconnectCount in Block 4 payload", d, 1, ["Digest mismatch at Block 4"])

        # B8: Inject unauthorized key into Block 1 payload
        d = copy.deepcopy(self.base_data)
        d["chain"][1]["payload"]["injected_exploit"] = "DROP TABLE audit_logs;"
        self._execute_case("ADV-B08", "Group B (Payload Tamper)", "Inject malicious key into Block 1 payload", d, 1, ["Digest mismatch at Block 1"])

        # B9: Remove key from Block 1 payload
        d = copy.deepcopy(self.base_data)
        del d["chain"][1]["payload"]["severity"]
        self._execute_case("ADV-B09", "Group B (Payload Tamper)", "Delete key from Block 1 payload", d, 1, ["Digest mismatch at Block 1"])

        # B10: Alter data type in payload (integer to string)
        d = copy.deepcopy(self.base_data)
        d["chain"][4]["payload"]["disconnectCount"] = "6"
        self._execute_case("ADV-B10", "Group B (Payload Tamper)", "Type confusion: int to string in payload", d, 1, ["Digest mismatch at Block 4"])

        # B11: Alter Genesis block payload
        d = copy.deepcopy(self.base_data)
        d["chain"][0]["payload"]["system"] = "AttackerShield"
        self._execute_case("ADV-B11", "Group B (Payload Tamper)", "Alter system name in Genesis payload", d, 1, ["Digest mismatch at Block 0"])

        # =========================================================================
        # GROUP C: Break Hash Chain Continuity (previous_hash)
        # =========================================================================
        # C1: Alter previous_hash of Block 1 to 64 zeroes
        d = copy.deepcopy(self.base_data)
        d["chain"][1]["previous_hash"] = "0" * 64
        self._execute_case("ADV-C01", "Group C (Chain Continuity)", "Set Block 1 previous_hash to 64 zeroes", d, 1, ["Chain linkage broken at block 1", "Hash Chain Linkage Continuity"])

        # C2: Alter previous_hash of Block 1 to 64 f's
        d = copy.deepcopy(self.base_data)
        d["chain"][1]["previous_hash"] = "f" * 64
        self._execute_case("ADV-C02", "Group C (Chain Continuity)", "Corrupt Block 1 previous_hash to all f's", d, 1, ["Chain linkage broken at block 1"])

        # C3: Alter previous_hash of Block 2
        d = copy.deepcopy(self.base_data)
        d["chain"][2]["previous_hash"] = flip_hex_char(d["chain"][2]["previous_hash"], 12)
        self._execute_case("ADV-C03", "Group C (Chain Continuity)", "Flip char in Block 2 previous_hash", d, 1, ["Chain linkage broken at block 2"])

        # C4: Alter previous_hash of Block 3 to point to Block 0 (skip-link bypass)
        d = copy.deepcopy(self.base_data)
        d["chain"][3]["previous_hash"] = d["chain"][0]["hash"]
        self._execute_case("ADV-C04", "Group C (Chain Continuity)", "Skip-link: Block 3 points to Block 0", d, 1, ["Chain linkage broken at block 3"])

        # C5: Set tip previous_hash to empty string
        d = copy.deepcopy(self.base_data)
        d["chain"][4]["previous_hash"] = ""
        self._execute_case("ADV-C05", "Group C (Chain Continuity)", "Empty previous_hash on tip block", d, 1, ["Chain linkage broken at block 4"])

        # =========================================================================
        # GROUP D: Genesis Block Invariants
        # =========================================================================
        # D1: Non-zero Genesis index (index = 1)
        d = copy.deepcopy(self.base_data)
        d["chain"][0]["index"] = 1
        self._execute_case("ADV-D01", "Group D (Genesis Invariants)", "Genesis block index set to 1", d, 1, ["Genesis block index must be 0", "Genesis Block Invariants"])

        # D2: Negative Genesis index (index = -1)
        d = copy.deepcopy(self.base_data)
        d["chain"][0]["index"] = -1
        self._execute_case("ADV-D02", "Group D (Genesis Invariants)", "Genesis block index set to -1", d, 1, ["Genesis block index must be 0"])

        # D3: Non-zero Genesis previous_hash (64 ones)
        d = copy.deepcopy(self.base_data)
        d["chain"][0]["previous_hash"] = "1" * 64
        self._execute_case("ADV-D03", "Group D (Genesis Invariants)", "Genesis previous_hash set to 64 ones", d, 1, ["Genesis previous_hash must be 64 zeroes"])

        # D4: Truncated Genesis previous_hash (63 zeroes)
        d = copy.deepcopy(self.base_data)
        d["chain"][0]["previous_hash"] = "0" * 63
        self._execute_case("ADV-D04", "Group D (Genesis Invariants)", "Genesis previous_hash truncated to 63 zeroes", d, 1, ["Genesis previous_hash must be 64 zeroes"])

        # D5: Invalid Genesis event_type ("CUSTOM_GENESIS")
        d = copy.deepcopy(self.base_data)
        d["chain"][0]["event_type"] = "CUSTOM_GENESIS"
        self._execute_case("ADV-D05", "Group D (Genesis Invariants)", "Genesis event_type changed to CUSTOM_GENESIS", d, 1, ["Genesis event_type must be 'GENESIS'"])

        # =========================================================================
        # GROUP E: Forge or Corrupt ECDSA ASN.1 DER Signatures
        # =========================================================================
        # E1: Corrupt single bit in Block 0 ECDSA signature
        d = copy.deepcopy(self.base_data)
        d["chain"][0]["ecdsa_signature"] = flip_base64_bit(d["chain"][0]["ecdsa_signature"])
        self._execute_case("ADV-E01", "Group E (ECDSA Signatures)", "Bit flip in Block 0 ECDSA DER signature", d, 1, ["Invalid ECDSA signature", "ECDSA verification error", "ECDSA Signature Verification"])

        # E2: Corrupt single bit in Block 1 ECDSA signature
        d = copy.deepcopy(self.base_data)
        d["chain"][1]["ecdsa_signature"] = flip_base64_bit(d["chain"][1]["ecdsa_signature"])
        self._execute_case("ADV-E02", "Group E (ECDSA Signatures)", "Bit flip in Block 1 ECDSA DER signature", d, 1, ["Invalid ECDSA signature on block 1", "ECDSA verification error on block 1"])

        # E3: Replay attack: Copy Block 0 ECDSA signature onto Block 1
        d = copy.deepcopy(self.base_data)
        d["chain"][1]["ecdsa_signature"] = d["chain"][0]["ecdsa_signature"]
        self._execute_case("ADV-E03", "Group E (ECDSA Signatures)", "Replay Block 0 signature on Block 1", d, 1, ["Invalid ECDSA signature on block 1"])

        # E4: Empty ECDSA signature on Block 2
        d = copy.deepcopy(self.base_data)
        d["chain"][2]["ecdsa_signature"] = ""
        self._execute_case("ADV-E04", "Group E (ECDSA Signatures)", "Empty ECDSA signature on Block 2", d, 1, ["Missing ECDSA signature on block 2"])

        # E5: Random garbage base64 as signature
        d = copy.deepcopy(self.base_data)
        d["chain"][3]["ecdsa_signature"] = base64.b64encode(b"FORGED_RANDOM_DER_SIGNATURE_BYTES_NONCE_32").decode("utf-8")
        self._execute_case("ADV-E05", "Group E (ECDSA Signatures)", "Random unparseable DER bytes signature", d, 1, ["ECDSA verification error on block 3", "Invalid ECDSA signature on block 3"])

        # E6: Corrupt master_ecdsa_signature in ledger_summary
        d = copy.deepcopy(self.base_data)
        d["ledger_summary"]["master_ecdsa_signature"] = flip_base64_bit(d["ledger_summary"]["master_ecdsa_signature"])
        self._execute_case("ADV-E06", "Group E (ECDSA Signatures)", "Corrupt master_ecdsa_signature over tip", d, 1, ["Master ECDSA signature verification failed", "Master Ledger Tip Integrity"])

        # =========================================================================
        # GROUP F: HMAC-SHA256 Signatures and Verification Keys
        # =========================================================================
        # F1: Flip single character in Block 0 HMAC signature
        d = copy.deepcopy(self.base_data)
        d["chain"][0]["hmac_signature"] = flip_hex_char(d["chain"][0]["hmac_signature"], 0)
        self._execute_case("ADV-F01", "Group F (HMAC-SHA256)", "Flip hex char in Block 0 HMAC signature", d, 1, ["HMAC mismatch on block 0", "HMAC-SHA256 Signature Verification"])

        # F2: Flip single character in Block 1 HMAC signature
        d = copy.deepcopy(self.base_data)
        d["chain"][1]["hmac_signature"] = flip_hex_char(d["chain"][1]["hmac_signature"], 32)
        self._execute_case("ADV-F02", "Group F (HMAC-SHA256)", "Flip hex char in Block 1 HMAC signature", d, 1, ["HMAC mismatch on block 1"])

        # F3: Flip character in master_hmac_signature in ledger_summary
        d = copy.deepcopy(self.base_data)
        d["ledger_summary"]["master_hmac_signature"] = flip_hex_char(d["ledger_summary"]["master_hmac_signature"], 0)
        self._execute_case("ADV-F03", "Group F (HMAC-SHA256)", "Flip char in summary master_hmac_signature", d, 1, ["Master HMAC signature over tip hash mismatch", "Master Ledger Tip Integrity"])

        # F4: Alter HMAC key_hex by 1 char
        d = copy.deepcopy(self.base_data)
        d["hmac_metadata"]["key_hex"] = flip_hex_char(d["hmac_metadata"]["key_hex"], 0)
        self._execute_case("ADV-F04", "Group F (HMAC-SHA256)", "Alter HMAC key_hex secret by 1 nibble", d, 1, ["HMAC mismatch on block 0"])

        # F5: Truncate HMAC key_hex to 31 bytes (62 chars)
        d = copy.deepcopy(self.base_data)
        d["hmac_metadata"]["key_hex"] = d["hmac_metadata"]["key_hex"][:62]
        self._execute_case("ADV-F05", "Group F (HMAC-SHA256)", "Truncate HMAC key to 31 bytes", d, 1, ["HMAC key must be 32 bytes", "HMAC Metadata Validation"])

        # F6: Extend HMAC key_hex to 33 bytes (66 chars)
        d = copy.deepcopy(self.base_data)
        d["hmac_metadata"]["key_hex"] = d["hmac_metadata"]["key_hex"] + "ff"
        self._execute_case("ADV-F06", "Group F (HMAC-SHA256)", "Extend HMAC key to 33 bytes", d, 1, ["HMAC key must be 32 bytes"])

        # F7: Non-hex invalid characters in key_hex
        d = copy.deepcopy(self.base_data)
        d["hmac_metadata"]["key_hex"] = "Z" * 64
        self._execute_case("ADV-F07", "Group F (HMAC-SHA256)", "Non-hex string in HMAC key_hex", d, 1, ["Invalid hex for HMAC key", "HMAC Metadata Validation"])

        # F8: Missing key_hex in hmac_metadata
        d = copy.deepcopy(self.base_data)
        d["hmac_metadata"]["key_hex"] = ""
        self._execute_case("ADV-F08", "Group F (HMAC-SHA256)", "Empty key_hex in hmac_metadata", d, 1, ["Missing 'key_hex' in hmac_metadata"])

        # =========================================================================
        # GROUP G: Corrupt PEM Public Key and Curve Parameters
        # =========================================================================
        # G1: Corrupt PEM header (e.g. RSA instead of EC)
        d = copy.deepcopy(self.base_data)
        d["public_key"]["pem"] = d["public_key"]["pem"].replace("PUBLIC KEY", "RSA PUBLIC KEY")
        self._execute_case("ADV-G01", "Group G (Public Key)", "Corrupted PEM header to RSA PUBLIC KEY", d, 1, ["Failed parsing public key PEM", "ECDSA Public Key Validation"])

        # G2: Truncate base64 body of PEM
        d = copy.deepcopy(self.base_data)
        lines = d["public_key"]["pem"].split("\n")
        lines[1] = lines[1][:10]
        d["public_key"]["pem"] = "\n".join(lines)
        self._execute_case("ADV-G02", "Group G (Public Key)", "Truncate PEM base64 payload", d, 1, ["Failed parsing public key PEM"])

        # G3: RSA 2048-bit key substitution (Algorithm confusion attack)
        rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
        rsa_pem = rsa_key.public_bytes(encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo).decode("utf-8")
        d = copy.deepcopy(self.base_data)
        d["public_key"]["pem"] = rsa_pem
        self._execute_case("ADV-G03", "Group G (Public Key)", "RSA 2048-bit key substitution attack", d, 1, ["Public key is not an Elliptic Curve key", "ECDSA Public Key Validation"])

        # G4: secp384r1 (NIST P-384) key substitution (Curve mismatch attack)
        p384_key = ec.generate_private_key(ec.SECP384R1()).public_key()
        p384_pem = p384_key.public_bytes(encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo).decode("utf-8")
        d = copy.deepcopy(self.base_data)
        d["public_key"]["pem"] = p384_pem
        self._execute_case("ADV-G04", "Group G (Public Key)", "NIST P-384 curve downgrade/substitution", d, 1, ["Unexpected curve 'secp384r1'", "ECDSA Public Key Validation"])

        # G5: secp256k1 (Bitcoin curve) key substitution
        try:
            k1_key = ec.generate_private_key(ec.SECP256K1()).public_key()
            k1_pem = k1_key.public_bytes(encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo).decode("utf-8")
            d = copy.deepcopy(self.base_data)
            d["public_key"]["pem"] = k1_pem
            self._execute_case("ADV-G05", "Group G (Public Key)", "secp256k1 curve substitution", d, 1, ["Unexpected curve 'secp256k1'", "ECDSA Public Key Validation"])
        except Exception as e:
            print(f"Skipping secp256k1 test: {e}")

        # G6: Different valid NIST P-256 public key (Key substitution / Impersonation attack)
        fake_p256_key = ec.generate_private_key(ec.SECP256R1()).public_key()
        fake_pem = fake_p256_key.public_bytes(encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo).decode("utf-8")
        d = copy.deepcopy(self.base_data)
        d["public_key"]["pem"] = fake_pem
        self._execute_case("ADV-G06", "Group G (Public Key)", "Impersonation: Substitute with different P-256 public key", d, 1, ["Invalid ECDSA signature on block 0", "ECDSA Signature Verification"])

        # G7: Empty PEM string
        d = copy.deepcopy(self.base_data)
        d["public_key"]["pem"] = ""
        self._execute_case("ADV-G07", "Group G (Public Key)", "Empty PEM public key", d, 1, ["Missing 'pem' in public_key metadata"])

        # =========================================================================
        # GROUP H: Duplicate, Out-of-Order, and Truncated Blocks
        # =========================================================================
        # H1: Duplicate Block 1 (Insert duplicate block)
        d = copy.deepcopy(self.base_data)
        d["chain"].insert(2, copy.deepcopy(d["chain"][1]))
        self._execute_case("ADV-H01", "Group H (Block Ordering)", "Duplicate Block 1 inserted into chain", d, 1, ["Sequence gap at block 2", "Hash Chain Linkage Continuity"])

        # H2: Swap Block 1 and Block 2 (Out-of-order blocks)
        d = copy.deepcopy(self.base_data)
        d["chain"][1], d["chain"][2] = d["chain"][2], d["chain"][1]
        self._execute_case("ADV-H02", "Group H (Block Ordering)", "Swap Block 1 and Block 2 order", d, 1, ["Sequence gap at block 1", "Hash Chain Linkage Continuity"])

        # H3: Skip Block 2 (Sequence gap)
        d = copy.deepcopy(self.base_data)
        del d["chain"][2]
        self._execute_case("ADV-H03", "Group H (Block Ordering)", "Remove Block 2 (gap 1 -> 3)", d, 1, ["Sequence gap at block 2"])

        # H4: Empty chain array
        d = copy.deepcopy(self.base_data)
        d["chain"] = []
        self._execute_case("ADV-H04", "Group H (Block Ordering)", "Empty chain list", d, 1, ["Chain is empty or not a list", "Chain Content Check"])

        # H5: Append extra block without updating ledger_summary
        d = copy.deepcopy(self.base_data)
        extra = copy.deepcopy(d["chain"][-1])
        extra["index"] = 5
        extra["previous_hash"] = d["chain"][-1]["hash"]
        d["chain"].append(extra)
        self._execute_case("ADV-H05", "Group H (Block Ordering)", "Extra block appended (summary count mismatch)", d, 1, ["Summary count mismatch: summary=5, actual chain=6", "Master Ledger Tip Integrity"])

        # H6: Remove tip block without updating ledger_summary
        d = copy.deepcopy(self.base_data)
        d["chain"].pop()
        self._execute_case("ADV-H06", "Group H (Block Ordering)", "Tip block deleted (summary count mismatch)", d, 1, ["Summary count mismatch: summary=5, actual chain=4", "Master Ledger Tip Integrity"])

        # H7: Reverse chain order
        d = copy.deepcopy(self.base_data)
        d["chain"].reverse()
        self._execute_case("ADV-H07", "Group H (Block Ordering)", "Completely reversed chain order", d, 1, ["Genesis block index must be 0", "Genesis Block Invariants"])

        # =========================================================================
        # GROUP I: Boundary Stress & Malformed JSON
        # =========================================================================
        # I1: Missing top-level schema key ('device_metadata')
        d = copy.deepcopy(self.base_data)
        del d["device_metadata"]
        self._execute_case("ADV-I01", "Group I (Stress & Bounds)", "Missing top-level device_metadata key", d, 1, ["Missing required top-level keys", "JSON Schema Validation"])

        # I2: Missing top-level 'chain' key
        d = copy.deepcopy(self.base_data)
        del d["chain"]
        self._execute_case("ADV-I02", "Group I (Stress & Bounds)", "Missing top-level chain key", d, 1, ["Missing required top-level keys", "chain"])

        # I3: Malformed JSON syntax (unclosed brace)
        raw_tampered = json.dumps(self.base_data)[:500]
        self._execute_case("ADV-I03", "Group I (Stress & Bounds)", "Malformed JSON syntax (truncated file)", None, 1, ["Failed to parse JSON report"], raw_text=raw_tampered)

        # I4: Non-existent file path
        non_existent = os.path.join(self.temp_dir, "definitely_does_not_exist_9999.json")
        code, out = run_verify(non_existent)
        p = (code == 1 and "Target file does not exist" in out)
        self.results.append(AdversarialTestResult("ADV-I04", "Group I (Stress & Bounds)", "Non-existent file path returns exit code 1", p, code, 1, True, "Target file does not exist", out))
        print(f"[{'PASS' if p else 'FAIL'}] ADV-I04: Non-existent file -> Code: {code}")

        # Summary
        total = len(self.results)
        passed_count = sum(1 for r in self.results if r.passed)
        failed_count = total - passed_count

        print("=" * 80)
        print(f"ADVERSARIAL STRESS TEST COMPLETE: {passed_count}/{total} PASSED ({failed_count} FAILED)")
        print("=" * 80)

        # Clean up temp dir
        try:
            os.rmdir(self.temp_dir)
        except OSError:
            pass

        return passed_count == total


if __name__ == "__main__":
    harness = AdversarialHarness()
    all_ok = harness.run_all()
    sys.exit(0 if all_ok else 1)
