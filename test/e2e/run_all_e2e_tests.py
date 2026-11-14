#!/usr/bin/env python3
"""
Master E2E Test Suite Orchestrator & Quality Gate Runner
Executes:
- Tier 1: Feature Coverage (R1, R2, R3, R4, R5)
- Tier 2: Boundary & Corner Cases
- Tier 3: Cross-Feature Combinations & Platform Channel Integrations
- Tier 4: Real-World Coordinated Incident & Forensic Verification
- Standalone verify.py CLI invocation on report.json
"""

import sys
import os
import unittest
import subprocess
import time

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
VERIFY_PY = os.path.join(PROJECT_ROOT, "verify.py")
REPORT_JSON = os.path.join(PROJECT_ROOT, "report.json")


def print_banner(text: str):
    print("\n" + "=" * 76)
    print(f" {text}")
    print("=" * 76)


def run_test_module(module_name: str) -> bool:
    print(f"\n>> Running Test Suite: {module_name}...")
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromName(module_name)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    return result.wasSuccessful()


def main():
    start_time = time.time()
    print_banner("NETSHIELD V2 — MASTER E2E TEST TRACK RUNNER")
    print(f" Project Root: {PROJECT_ROOT}")
    print(f" Python Executable: {sys.executable}")

    # Ensure project root is in sys.path
    if PROJECT_ROOT not in sys.path:
        sys.path.insert(0, PROJECT_ROOT)
    e2e_dir = os.path.join(PROJECT_ROOT, "test", "e2e")
    if e2e_dir not in sys.path:
        sys.path.insert(0, e2e_dir)

    all_passed = True
    suite_results = []

    # 1. Run Forensic Verification Unit & Adversarial Tests
    success_1 = run_test_module("test_forensic_verify")
    suite_results.append(("test_forensic_verify.py (Tiers 1-4 R4 & Adversarial)", success_1))
    all_passed &= success_1

    # 2. Run Cross-Feature & Coordinated Attack Scenarios
    success_2 = run_test_module("test_cross_feature_scenarios")
    suite_results.append(("test_cross_feature_scenarios.py (Tiers 3-4 R1-R5)", success_2))
    all_passed &= success_2

    # 3. Run Tier 5 Adversarial Forensic Hardening Tests
    success_3 = run_test_module("test_tier5_adversarial_verify")
    suite_results.append(("test_tier5_adversarial_verify.py (Tier 5 Cryptographic Hardening)", success_3))
    all_passed &= success_3

    # 4. Run Standalone CLI verify.py against report.json
    print("\n>> Running Standalone CLI Verification: verify.py report.json...")
    cmd = [sys.executable, VERIFY_PY, REPORT_JSON]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    cli_success = proc.returncode == 0
    print(proc.stdout)
    if proc.stderr:
        print("STDERR:\n" + proc.stderr)
    suite_results.append(("verify.py report.json CLI Oracle", cli_success))
    all_passed &= cli_success

    # Print Summary Matrix
    elapsed = time.time() - start_time
    print_banner(f"E2E TEST TRACK EXECUTION SUMMARY (Elapsed: {elapsed:.2f}s)")
    for name, ok in suite_results:
        tag = "[PASS]" if ok else "[FAIL]"
        print(f"  {tag:<8} {name}")
    print("-" * 76)

    if all_passed:
        print(" OVERALL STATUS: [PASS] 100% OF E2E TEST SUITES PASSED CLEANLY")
        print("=" * 76 + "\n")
        sys.exit(0)
    else:
        print(" OVERALL STATUS: [FAIL] ONE OR MORE SUITES FAILED")
        print("=" * 76 + "\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
