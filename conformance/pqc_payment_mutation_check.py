#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Mutation check for algovoi_waf/pqc_payment.py — PQC payment binding.

Proves every security-relevant guard REACHABLE through the public API of
check_payment_pqc and encapsulate_payment_ref is covered by a test that
kills a mutant flipping that guard. Deliberately excluded: the
``isinstance(ref, dict)`` fail-closed guard in check_payment_pqc — it is
defense-in-depth behind ``check_payment``'s own presence validation (with
``require=True`` a non-dict reference is rejected before the guard can
run), so no mutant flipping it is observable and a mutant row for it could
only ever SURVIVE. The availability guards (``_require_pqc_available`` and
the ``kem is None`` fallbacks) are excluded for the same reason: where
ML-KEM is available they never fire, so a flipped guard is unobservable in
this gate environment and a mutant row could only SURVIVE; they still fail
closed by raising into ``check_payment_pqc``'s catch, which converts the
failure to ``valid: False``. Follows the byte-exact, single-anchor pattern of
pqc_scope_mutation_check.py, with one addition: a pytest run that
collected zero tests (rc 5) or hit a usage error (rc 4) counts as
UNPROVEN, never as KILLED — a -k expression that matches nothing must
not masquerade as a kill.

Run from the package root (the directory holding algovoi_waf/ and tests/),
with an interpreter that has pytest and the ML-KEM toolchain::

    python conformance/pqc_payment_mutation_check.py

Each row first requires its covering test to pass on unmutated code (a
baseline that is not green would make every later verdict meaningless —
an environment failure would read as KILLED), then disables one guard in
the source module, requires the covering test to fail, and restores the
original bytes exactly via an unconditional finally. A guard that no test
kills is not a guard, so a SURVIVED row is a defect in the suite.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

SRC_FILE = "algovoi_waf/pqc_payment.py"
TEST_FILE = "tests/test_pqc_modules.py"
TEST_DIR = Path(TEST_FILE).parent

# Each mutant: (mutant_id, old_code, new_code, test_methods that must kill it)
MUTANTS = [
    (
        # The exact defect the red-team battery caught: check_payment's
        # ref_field is keyword-only, so a positional second argument is a
        # TypeError on every call. No test may tolerate it.
        "PQCPAY01_ARITY",
        "base_result = check_payment(message, ref_field=ref_field, now=now)",
        "base_result = check_payment(message, ref_field, now=now)  # MUTANT: positional ref_field",
        ["test_valid_message_with_caller_key_no_longer_crashes"],
    ),
    (
        "PQCPAY02_BASE_REJECT_BYPASS",
        "    if not base_result.ok:",
        "    if False:  # MUTANT: skip base validation reject",
        ["test_rejects_expired_payment"],
    ),
    (
        "PQCPAY03_GATE_INVERTED",
        "    if caller_kem_pk is None:",
        "    if caller_kem_pk is not None:  # MUTANT: inverted encapsulation gate",
        ["test_valid_message_without_caller_key_skips_encapsulation"],
    ),
    (
        "PQCPAY04_FAIL_OPEN_ON_ENC_ERROR",
        '        return {"valid": False, "error": f"payment encapsulation failed: {e}"}',
        '        return {"valid": True, "shared_secret": None}  # MUTANT: fail open',
        ["test_fails_closed_on_garbage_caller_kem_pk"],
    ),
    (
        # The encapsulated bytes must be the SAME bytes check_payment
        # validated; a different field lookup breaks that binding.
        "PQCPAY05_WRONG_REF_FIELD",
        "        ref = find_field(message, ref_field)",
        '        ref = find_field(message, ref_field + "_MUTANT")  # MUTANT: wrong field',
        ["test_valid_message_with_caller_key_no_longer_crashes"],
    ),
    (
        # The no-encapsulation contract is the exact dict shape; dropping
        # the shared_secret key changes the public API.
        "PQCPAY06_DROP_SHARED_SECRET_KEY",
        '        return {"valid": True, "shared_secret": None}',
        '        return {"valid": True}  # MUTANT: drop shared_secret key',
        ["test_valid_message_without_caller_key_skips_encapsulation"],
    ),
    (
        # The receipt's embedded integrity tag is the only signal that
        # catches a wrong key (ML-KEM yields a different secret, not an
        # error).  Disabling its verification must fail the wrong-key test.
        "PQCPAY07_DROP_EMBEDDED_TAG_INTEGRITY",
        "    if secret_hash:",
        "    if False and secret_hash:  # MUTANT: skip embedded tag verification",
        ["test_wrong_key_fails_closed_on_embedded_tag"],
    ),
]


def run_tests(test_methods: list[str]) -> str:
    """Run pytest for the given test methods.

    Returns "KILLED" (only on pytest rc 1: tests failed), "SURVIVED"
    (tests passed), or "UNPROVEN" (pytest collected nothing, hit a usage
    or internal error — rc 2/3/4/5, including the collection errors a
    missing dependency causes — or every selected test skipped, so the
    mutant was never exercised).
    """
    if not test_methods:
        return "UNPROVEN"

    k_expr = " or ".join(test_methods)
    cmd = [
        sys.executable, "-m", "pytest", TEST_FILE,
        "-k", k_expr, "-v", "--tb=no", "-q",
    ]
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    # kem_binding lives in the sibling bubble package's src/ directory.
    # Without it the payment tests SKIP, and a skip is not a kill: put the
    # source on the path explicitly (harmless where it is already installed).
    # Resolve from SRC_FILE's absolute location, not the relative TEST_DIR,
    # so the sibling lookup works regardless of how the harness was invoked.
    waf_root = Path(SRC_FILE).resolve().parent.parent
    bubble_src = waf_root.parent / "bubble" / "src"
    if bubble_src.is_dir():
        existing = env.get("PYTHONPATH")
        env["PYTHONPATH"] = (
            str(bubble_src) + (os.pathsep + existing if existing else "")
        )
    try:
        result = subprocess.run(
            cmd, cwd=str(waf_root), capture_output=True, text=True,
            timeout=120, env=env,
        )
    except subprocess.TimeoutExpired:
        return "UNPROVEN"
    out = (result.stdout or "") + (result.stderr or "")
    if result.returncode == 1:
        return "KILLED"
    if result.returncode != 0 or "no tests ran" in out:
        return "UNPROVEN"
    # Every selected test skipped -> the mutant was never exercised.
    if re.search(r"\d+ skipped", out) and "passed" not in out:
        return "UNPROVEN"
    return "SURVIVED"


def apply_mutant(source_path: Path, old: str, new: str) -> bool:
    """Apply a single mutant. The anchor must occur exactly once."""
    content = source_path.read_text(encoding="utf-8")
    if content.count(old) != 1:
        print(f"  Anchor not unique: found {content.count(old)} occurrences")
        return False
    source_path.write_text(content.replace(old, new), encoding="utf-8")
    return True


def restore_file(source_path: Path, original: str) -> None:
    source_path.write_text(original, encoding="utf-8")


def main() -> None:
    source_path = Path(SRC_FILE)
    if not source_path.exists():
        print(f"ERROR: Source file not found: {source_path} "
              "(run from the package root, the dir holding algovoi_waf/ and tests/)")
        sys.exit(1)

    original = source_path.read_text(encoding="utf-8")
    results = []
    try:
        for mutant_id, old, new, test_methods in MUTANTS:
            print(f"Testing {mutant_id}...", end=" ", flush=True)
            if run_tests(test_methods) != "SURVIVED":
                print("UNPROVEN (baseline not green on unmutated code)")
                results.append((mutant_id, "UNPROVEN", test_methods))
                continue
            if not apply_mutant(source_path, old, new):
                print("UNAPPLIED (anchor not unique)")
                results.append((mutant_id, "UNAPPLIED", test_methods))
                continue
            try:
                status = run_tests(test_methods)
            finally:
                restore_file(source_path, original)
            print(status)
            results.append((mutant_id, status, test_methods))
    finally:
        # Unconditional restore: a crash mid-matrix must never leave the
        # mutant bytes on disk.
        restore_file(source_path, original)

    total = len(results)
    killed = sum(1 for _, s, _ in results if s == "KILLED")
    survived = sum(1 for _, s, _ in results if s == "SURVIVED")
    unapplied = sum(1 for _, s, _ in results if s == "UNAPPLIED")
    unproven = sum(1 for _, s, _ in results if s == "UNPROVEN")

    print("\n------------------------------------------------------------")
    print(f"SUMMARY: mutants={total} killed={killed} survived={survived} "
          f"unapplied={unapplied} unproven={unproven} "
          f"score={killed / total * 100:.1f}%")

    result_data = {
        "module": "pqc_payment",
        "source": str(source_path),
        "test_file": str(TEST_FILE),
        "total_mutants": total,
        "killed": killed,
        "survived": survived,
        "unapplied": unapplied,
        "unproven": unproven,
        "score": killed / total * 100 if total > 0 else 0,
        "details": [
            {"mutant_id": mid, "status": status, "test_methods": tms}
            for mid, status, tms in results
        ],
    }
    output_path = Path("pqc_payment-mutation-result.json")
    output_path.write_text(json.dumps(result_data, indent=2))
    print(f"Result written to {output_path}")

    # A surviving or unproven mutant means the suite does not pin the guard.
    if survived or unproven or unapplied:
        sys.exit(1)


if __name__ == "__main__":
    main()