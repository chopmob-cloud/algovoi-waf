#!/usr/bin/env python3
"""Mutation check for pqc_scope.py — PQC Object Scope Enforcement."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import shutil
from pathlib import Path
from typing import Any


SRC_FILE = "algovoi_waf/pqc_scope.py"
TEST_FILE = "tests/test_pqc_scope.py"
TEST_DIR = Path(TEST_FILE).parent


# Each mutant: (mutant_id, old_code, new_code, test_methods)
# test_methods: list of test method names that should kill this mutant
MUTANTS = [
    # Profile dependency checks
    (
        "PQCSC01_PROFILE_HABITAT",
        '        if verified.get("habitat") != self.profile.habitat:',
        '        if False:  # MUTANT: disable habitat check',
        ["test_denies_when_habitat_mismatch"],
    ),
    (
        "PQCSC02_PROFILE_HABITAT_TYPE",
        '        if verified.get("habitat") != self.profile.habitat:',
        '        if verified.get("habitat") is not self.profile.habitat:  # MUTANT: identity check',
        ["test_allows_when_habitat_and_subject_equal_but_distinct_objects"],
    ),
    # Caller identity binding
    (
        "PQCSC03_SUBJECT_ID",
        '        if verified.get("subject_id") != caller:',
        '        if False:  # MUTANT: disable subject check',
        ["test_denies_when_subject_mismatch"],
    ),
    (
        "PQCSC04_SUBJECT_ID_TYPE",
        '        if verified.get("subject_id") != caller:',
        '        if verified.get("subject_id") is not caller:  # MUTANT: identity check',
        ["test_allows_when_habitat_and_subject_equal_but_distinct_objects"],
    ),
    # Certificate chain requirement
    (
        "PQCSC05_CERT_REQUIRED",
        '        if not caller_chain:',
        '        if False:  # MUTANT: skip cert requirement',
        ["test_denies_when_no_caller_cert"],
    ),
    (
        "PQCSC06_CERT_REQUIRED_TYPE",
        '        if not caller_chain:',
        '        if caller_chain is not None:  # MUTANT: inverted logic',
        ["test_denies_when_no_caller_cert"],
    ),
    # Verify chain failure handling
    (
        "PQCSC07_VERIFY_CHAIN_EXCEPT",
        '        except BubCertError as e:',
        '        except Exception as e:  # MUTANT: catch all exceptions',
        ["test_unexpected_exception_from_verify_chain_propagates"],
    ),
    (
        "PQCSC08_VERIFY_CHAIN_NO_EXCEPT",
        '        except BubCertError as e:',
        '        except:  # MUTANT: bare except',
        ["test_unexpected_exception_from_verify_chain_propagates"],
    ),
    # PQC unavailable handling
    (
        "PQCSC09_PQC_UNAVAILABLE",
        '        if verify_chain is None:',
        '        if False:  # MUTANT: skip unavailable check',
        ["test_denies_when_pqc_unavailable"],
    ),
    # Base decision check
    (
        "PQCSC10_BASE_DECISION",
        '        if not base_decision.allowed:',
        '        if False:  # MUTANT: ignore base decision',
        ["test_denies_when_base_denies"],
    ),
    (
        "PQCSC11_BASE_DECISION_INVERTED",
        '        if not base_decision.allowed:',
        '        if base_decision.allowed:  # MUTANT: inverted logic',
        ["test_denies_when_base_denies"],
    ),
    # Allow decision
    (
        "PQCSC12_ALLOW_REASON",
        '        return ScopeDecision(True, base_decision.object_id, "allow")',
        '        return ScopeDecision(True, base_decision.object_id, "mutant-allow")',
        ["test_allows_when_base_allows_and_cert_valid"],
    ),
    # set_caller_chain
    (
        "PQCSC13_SET_CHAIN",
        '        self._current_caller_chain = chain',
        '        pass  # MUTANT: don\'t store chain',
        ["test_set_caller_cert"],
    ),
    # Create factory
    (
        "PQCSC14_CREATE_FACTORY",
        '    return PQCObjectScope(',
        '    return None if True else PQCObjectScope(  # MUTANT: return None',
        ["test_returns_initialized_scope"],
    ),
]


def run_tests(test_methods: list[str]) -> str:
    """Run pytest for the given test methods.

    Returns "KILLED" (only on pytest rc 1: tests failed), "SURVIVED"
    (tests passed), or "UNPROVEN" (pytest collected nothing, hit a usage
    or internal error -- rc 2/3/4/5, including the collection errors a
    missing dependency causes -- or every selected test skipped, so the
    mutant was never exercised).
    """
    if not test_methods:
        return "UNPROVEN"

    k_expr = " or ".join(test_methods)
    # Use the current Python interpreter (container's python)
    python_cmd = sys.executable
    cmd = [
        python_cmd,
        "-m",
        "pytest",
        TEST_FILE,
        "-k",
        k_expr,
        "-v",
        "--tb=no",
        "-q",
    ]
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    # bubble_pki lives in the sibling bubble package's src/ directory.
    # Without it the scope tests SKIP (a skip is not a kill, and the
    # catch-broadening mutants PQCSC07/08 would read UNPROVEN): put the
    # source on the path explicitly (harmless where it is installed).
    waf_root = Path(SRC_FILE).resolve().parent.parent
    bubble_src = waf_root.parent / "bubble" / "src"
    if bubble_src.is_dir():
        existing = env.get("PYTHONPATH")
        env["PYTHONPATH"] = (
            str(bubble_src) + (os.pathsep + existing if existing else "")
        )
    try:
        result = subprocess.run(
            cmd,
            cwd=str(waf_root),
            capture_output=True,
            text=True,
            timeout=60,
            env=env,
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
    """Apply a single mutant to the source file. Return True if applied."""
    content = source_path.read_text(encoding="utf-8")
    if content.count(old) != 1:
        print(f"  Anchor not unique: found {content.count(old)} occurrences")
        return False
    content = content.replace(old, new)
    source_path.write_text(content, encoding="utf-8")
    return True


def restore_file(source_path: Path, original: str) -> None:
    """Restore the original source file."""
    source_path.write_text(original, encoding="utf-8")


def main():
    source_path = Path(SRC_FILE)
    if not source_path.exists():
        print(f"ERROR: Source file not found: {source_path}")
        sys.exit(1)

    original = source_path.read_text(encoding="utf-8")

    results = []
    for mutant_id, old, new, test_methods in MUTANTS:
        print(f"Testing {mutant_id}...", end=" ", flush=True)

        if run_tests(test_methods) != "SURVIVED":
            # The tests are not green on unmutated code: every later verdict
            # on this row would be meaningless (an environment failure would
            # read as a kill). Stop the row instead.
            print("UNPROVEN (baseline not green on unmutated code)")
            results.append((mutant_id, "UNPROVEN", test_methods))
            continue

        try:
            if not apply_mutant(source_path, old, new):
                print("UNAPPLIED (Mutant anchor not unique)")
                results.append((mutant_id, "UNAPPLIED", []))
                continue
            status = run_tests(test_methods)
            print(status)
            results.append((mutant_id, status, test_methods))
        finally:
            # Unconditional restore: a crash mid-matrix (e.g. a pytest
            # timeout) must never leave the mutant bytes on disk.
            restore_file(source_path, original)

    # Summary
    total = len(results)
    killed = sum(1 for _, s, _ in results if s == "KILLED")
    survived = sum(1 for _, s, _ in results if s == "SURVIVED")
    unapplied = sum(1 for _, s, _ in results if s == "UNAPPLIED")
    unproven = sum(1 for _, s, _ in results if s == "UNPROVEN")

    print("\n------------------------------------------------------------")
    print(f"SUMMARY: mutants={total} killed={killed} survived={survived} "
          f"unapplied={unapplied} unproven={unproven} score={killed/total*100:.1f}%")

    # Write JSON result
    result_data = {
        "module": "pqc_scope",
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

    output_path = Path("pqc_scope-mutation-result.json")
    output_path.write_text(json.dumps(result_data, indent=2))
    print(f"Result written to {output_path}")

    # A surviving, unapplied or unproven mutant means the suite does not pin
    # the guard -- or the environment could not prove it. Fail loudly.
    if survived or unapplied or unproven:
        sys.exit(1)


if __name__ == "__main__":
    main()