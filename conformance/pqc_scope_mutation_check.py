#!/usr/bin/env python3
"""Mutation check for pqc_scope.py — PQC Object Scope Enforcement."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import shutil
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_FILE = str(REPO_ROOT / "algovoi_waf" / "pqc_scope.py")
TEST_FILE = str(REPO_ROOT / "tests" / "test_pqc_scope.py")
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
        ["test_denies_when_habitat_mismatch"],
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
        ["test_denies_when_subject_mismatch"],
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
        '        except BubCertError:',
        '        except Exception as e:  # MUTANT: catch all exceptions',
        ["test_denies_when_verify_chain_fails"],
    ),
    (
        "PQCSC08_VERIFY_CHAIN_NO_EXCEPT",
        '        except BubCertError:',
        '        except:  # MUTANT: bare except',
        ["test_denies_when_verify_chain_fails"],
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
        '    return None  # MUTANT: return None',
        ["test_returns_initialized_scope"],
    ),
]


def run_tests(test_methods: list[str]) -> bool:
    """Run pytest with the given test methods. Return True if tests FAIL (mutant killed)."""
    if not test_methods:
        return False

    k_expr = " or ".join(test_methods)
    # Use the current Python interpreter (container's python)
    python_cmd = sys.executable
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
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
    result = subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    # Mutant is KILLED if tests fail (returncode != 0)
    return result.returncode != 0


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

        if not apply_mutant(source_path, old, new):
            print("UNAPPLIED (Mutant anchor not unique)")
            results.append((mutant_id, "UNAPPLIED", []))
            continue

        killed = run_tests(test_methods)
        status = "KILLED" if killed else "SURVIVED"
        print(status)
        results.append((mutant_id, status, test_methods))

        # Restore
        restore_file(source_path, original)

    # Summary
    total = len(results)
    killed = sum(1 for _, s, _ in results if s == "KILLED")
    survived = sum(1 for _, s, _ in results if s == "SURVIVED")
    unapplied = sum(1 for _, s, _ in results if s == "UNAPPLIED")

    print("\n------------------------------------------------------------")
    print(f"SUMMARY: mutants={total} killed={killed} survived={survived} unapplied={unapplied} score={killed/total*100:.1f}%")

    # Write JSON result
    result_data = {
        "module": "pqc_scope",
        "source": str(source_path),
        "test_file": str(TEST_FILE),
        "total_mutants": total,
        "killed": killed,
        "survived": survived,
        "unapplied": unapplied,
        "score": killed / total * 100 if total > 0 else 0,
        "details": [
            {"mutant_id": mid, "status": status, "test_methods": tms}
            for mid, status, tms in results
        ],
    }

    output_path = REPO_ROOT / "pqc_scope-mutation-result.json"
    output_path.write_text(json.dumps(result_data, indent=2))
    print(f"Result written to {output_path}")


if __name__ == "__main__":
    main()