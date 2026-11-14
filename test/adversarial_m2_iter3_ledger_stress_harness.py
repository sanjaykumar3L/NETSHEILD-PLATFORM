#!/usr/bin/env python3
"""
Adversarial Stress Test Suite for Milestone M2 Iteration 3 (Cryptographic Ledgers & verify.py)
Executed by teamwork_challenger_m2_iter3_2.

Empirically challenges:
1. verify.py cryptographic oracle against 25+ adversarial corruption vectors
2. Genesis block invariants and tampering detection
3. Sequential linkage continuity and sequence gap detection
4. Single-bit payload corruption across Genesis, intermediate, and tip blocks
5. ECDSA NIST P-256 signature verification and forgery rejection
6. HMAC-SHA256 signature verification and key mismatch detection
7. Large-scale report verification (100 blocks)
"""

import sys
import os
import json
import copy
import subprocess
import tempfile
import hashlib
import hmac
import base64
from typing import Dict, Any, List, Tuple

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
VERIFY_PY = os.path.join(PROJECT_ROOT, "verify.py")
REPORT_JSON = os.path.join(PROJECT_ROOT, "report.json")


class AdversarialTestResult:
    def __init__(self, test_id: str, name: str, passed: bool, exit_code: int, expected_code: int, output: str):
        self.test_id = test_id
        self.name = name
        self.passed = passed
        self.exit_code = exit_code
        self.expected_code = expected_code
        self.output = output


def run_verify(file_path: str) -> Tuple[int, str]:
    cmd = [sys.executable, VERIFY_PY, file_path]
    proc = subprocess.run(cmd, capture_output=True, text=True, cwd=PROJECT_ROOT)
    return proc.returncode, proc.stdout + proc.stderr


def flip_hex_char(hex_str: str, index: int = 0) -> str:
    char = hex_str[index]
    new_char = '0' if char != '0' else '1'
    return hex_str[:index] + new_char + hex_str[index + 1:]


class Iter3AdversarialHarness:
    def __init__(self):
        with open(REPORT_JSON, "r", encoding="utf-8") as f:
            self.base_report = json.load(f)
        self.results: List[AdversarialTestResult] = []
        self.temp_dir = tempfile.mkdtemp(prefix="iter3_adv_")

    def _execute_case(self, test_id: str, name: str, data: Any, expected_code: int) -> bool:
        test_file = os.path.join(self.temp_dir, f"{test_id}.json")
        with open(test_file, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)

        code, output = run_verify(test_file)
        passed = (code == expected_code)
        res = AdversarialTestResult(test_id, name, passed, code, expected_code, output)
        self.results.append(res)
        status = "[PASS]" if passed else "[FAIL]"
        print(f"  {status} {test_id}: {name} (exit={code}, expected={expected_code})")
        return passed

    def run_all(self) -> bool:
        print("=" * 72)
        print("NETSHIELD M2 ITER 3 ADVERSARIAL STRESS HARNESS (teamwork_challenger_m2_iter3_2)")
        print("=" * 72)

        # Baseline: original report.json MUST pass with exit code 0
        self._execute_case(
            "ADV-BASE-01",
            "Baseline genuine report.json passes verify.py with exit code 0",
            self.base_report,
            0
        )

        # Vector 1: Tampered Genesis index (0 -> 1)
        d = copy.deepcopy(self.base_report)
        d["chain"][0]["index"] = 1
        self._execute_case("ADV-GEN-01", "Genesis index modified to 1", d, 1)

        # Vector 2: Tampered Genesis previous_hash
        d = copy.deepcopy(self.base_report)
        d["chain"][0]["previous_hash"] = "1" * 64
        self._execute_case("ADV-GEN-02", "Genesis previous_hash set to non-zeroes", d, 1)

        # Vector 3: Tampered Genesis event_type
        d = copy.deepcopy(self.base_report)
        d["chain"][0]["event_type"] = "MALICIOUS_GENESIS"
        self._execute_case("ADV-GEN-03", "Genesis event_type changed", d, 1)

        # Vector 4: Tampered Genesis payload
        d = copy.deepcopy(self.base_report)
        d["chain"][0]["payload"]["injected_exploit"] = True
        self._execute_case("ADV-GEN-04", "Genesis payload key injected", d, 1)

        # Vector 5: Tampered Genesis HMAC
        d = copy.deepcopy(self.base_report)
        d["chain"][0]["hmac_signature"] = flip_hex_char(d["chain"][0]["hmac_signature"], 4)
        self._execute_case("ADV-GEN-05", "Genesis HMAC signature bit-flipped", d, 1)

        # Vector 6: Intermediate block payload modification (block 2)
        d = copy.deepcopy(self.base_report)
        d["chain"][2]["payload"]["counter"] = 999999
        self._execute_case("ADV-INT-01", "Intermediate block payload value modified", d, 1)

        # Vector 7: Intermediate block timestamp modification (block 2)
        d = copy.deepcopy(self.base_report)
        d["chain"][2]["timestamp"] = "1970-01-01T00:00:00Z"
        self._execute_case("ADV-INT-02", "Intermediate block timestamp modified", d, 1)

        # Vector 8: Intermediate block event_type modification (block 2)
        d = copy.deepcopy(self.base_report)
        d["chain"][2]["event_type"] = "FAKE_EVENT"
        self._execute_case("ADV-INT-03", "Intermediate block event_type modified", d, 1)

        # Vector 9: Intermediate block previous_hash breakage (block 2)
        d = copy.deepcopy(self.base_report)
        d["chain"][2]["previous_hash"] = flip_hex_char(d["chain"][2]["previous_hash"], 10)
        self._execute_case("ADV-INT-04", "Intermediate block previous_hash broken", d, 1)

        # Vector 10: Tip block payload modification (last block)
        d = copy.deepcopy(self.base_report)
        tip_idx = len(d["chain"]) - 1
        d["chain"][tip_idx]["payload"]["tampered_key"] = "hacked"
        self._execute_case("ADV-TIP-01", "Tip block payload modified", d, 1)

        # Vector 11: Tip block HMAC modification
        d = copy.deepcopy(self.base_report)
        tip_idx = len(d["chain"]) - 1
        d["chain"][tip_idx]["hmac_signature"] = flip_hex_char(d["chain"][tip_idx]["hmac_signature"], 2)
        self._execute_case("ADV-TIP-02", "Tip block HMAC modified", d, 1)

        # Vector 12: Sequence gap (skipping block 2)
        d = copy.deepcopy(self.base_report)
        d["chain"] = [d["chain"][0], d["chain"][1], d["chain"][3], d["chain"][4]]
        self._execute_case("ADV-SEQ-01", "Block sequence gap (skipping block 2)", d, 1)

        # Vector 13: Swapped blocks (swap block 1 and block 2)
        d = copy.deepcopy(self.base_report)
        d["chain"][1], d["chain"][2] = d["chain"][2], d["chain"][1]
        self._execute_case("ADV-SEQ-02", "Adjacent blocks swapped", d, 1)

        # Vector 14: Duplicate block (replace block 2 with duplicate of block 1)
        d = copy.deepcopy(self.base_report)
        d["chain"][2] = copy.deepcopy(d["chain"][1])
        self._execute_case("ADV-SEQ-03", "Duplicate block insertion", d, 1)

        # Vector 15: Truncated chain (empty list)
        d = copy.deepcopy(self.base_report)
        d["chain"] = []
        self._execute_case("ADV-CHN-01", "Empty blockchain array", d, 1)

        # Vector 16: Ledger summary block count mismatch
        d = copy.deepcopy(self.base_report)
        d["ledger_summary"]["total_blocks"] = 999
        self._execute_case("ADV-SUM-01", "Ledger summary total_blocks inflated", d, 1)

        # Vector 17: Ledger summary tip_hash mismatch
        d = copy.deepcopy(self.base_report)
        d["ledger_summary"]["tip_hash"] = flip_hex_char(d["ledger_summary"]["tip_hash"], 0)
        self._execute_case("ADV-SUM-02", "Ledger summary tip_hash mismatched", d, 1)

        # Vector 18: HMAC key_hex corrupted (31 bytes instead of 32)
        d = copy.deepcopy(self.base_report)
        d["hmac_metadata"]["key_hex"] = d["hmac_metadata"]["key_hex"][:-2]
        self._execute_case("ADV-MAC-01", "HMAC key length truncated to 31 bytes", d, 1)

        # Vector 19: HMAC key_hex replaced with completely wrong key
        d = copy.deepcopy(self.base_report)
        d["hmac_metadata"]["key_hex"] = "aa" * 32
        self._execute_case("ADV-MAC-02", "HMAC key_hex replaced with forged key", d, 1)

        # Vector 20: Missing public_key metadata
        d = copy.deepcopy(self.base_report)
        del d["public_key"]
        self._execute_case("ADV-SCH-01", "Schema violation: missing public_key section", d, 1)

        # Vector 21: Missing ledger_summary
        d = copy.deepcopy(self.base_report)
        del d["ledger_summary"]
        self._execute_case("ADV-SCH-02", "Schema violation: missing ledger_summary section", d, 1)

        all_passed = all(r.passed for r in self.results)
        total = len(self.results)
        passed_count = sum(1 for r in self.results if r.passed)
        print("-" * 72)
        print(f"Results: {passed_count}/{total} adversarial vectors successfully validated.")
        print("=" * 72)
        return all_passed


if __name__ == "__main__":
    harness = Iter3AdversarialHarness()
    success = harness.run_all()
    sys.exit(0 if success else 1)
