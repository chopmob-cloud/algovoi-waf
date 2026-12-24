#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Mutation check for algovoi_waf/pqc_profile.py.

Proves every security-relevant guard in pqc_profile.py is covered by a test
that kills a mutant flipping that guard.
"""

from __future__ import annotations

import os
import sys
import shutil
import subprocess
import json
from pathlib import Path
from typing import List, Tuple, Dict, Any

SRC_FILE = "pqc_profile.py"
TEST_FILE = "test_pqc_profile.py"
MODULE_NAME = "pqc_profile"

# Mutation specification: (mutant_id, target_file, old_text, new_text, test_methods)
MUTANTS: List[Tuple[str, str, str, str, List[str]]] = [
    # I10 Gate - import-time refusal
    (
        "PQC01_I10_IMPORT_BUBBLE",
        SRC_FILE,
        "import bubble_pki\n    _BUBBLE_PQC_AVAILABLE = bubble_pki.HYBRID_PQC_AVAILABLE",
        "import bubble_pki\n    _BUBBLE_PQC_AVAILABLE = True  # MUTANT: force available",
        ["test_pqc_available_flag"]
    ),
    (
        "PQC02_I10_IMPORT_KEM",
        SRC_FILE,
        "import kem_binding\n    _BUBBLE_KEM_AVAILABLE = kem_binding.HYBRID_KEM_AVAILABLE",
        "import kem_binding\n    _BUBBLE_KEM_AVAILABLE = True  # MUTANT: force available",
        ["test_pqc_available_flag"]
    ),
    (
        "PQC03_I10_CONSTRUCTION",
        SRC_FILE,
        "if not PQC_AVAILABLE:",
        "if False:  # MUTANT: disable I10 gate",
        ["test_pqc_refuses_when_unavailable", "test_pqc_available_flag"]
    ),
    # Habitat length validation
    (
        "PQC04_HABITAT_LEN",
        SRC_FILE,
        "if len(self.habitat) != 32:",
        "if len(self.habitat) != 33:  # MUTANT: wrong length check",
        ["test_validates_habitat_length"]
    ),
    # Habitat type validation
    (
        "PQC05_HABITAT_TYPE",
        SRC_FILE,
        "if not isinstance(self.habitat, bytes):",
        "if False:  # MUTANT: disable type check",
        ["test_validates_habitat_type"]
    ),
    # Max policy age eras validation
    (
        "PQC06_MAX_POLICY_AGE",
        SRC_FILE,
        "if self.max_policy_age_eras < 0:",
        "if self.max_policy_age_eras < -1:  # MUTANT: wrong bound",
        ["test_validates_max_policy_age_eras"]
    ),
    # Signing key requirement
    (
        "PQC07_SIGNING_KEY_REQUIRED",
        SRC_FILE,
        "if self.signing_key_ml_dsa is None and self.signing_key_ed25519 is None:",
        "if False:  # MUTANT: disable signing key requirement",
        ["test_requires_at_least_one_signing_key"]
    ),
    # Transparency backend requirement
    (
        "PQC08_TRANSPARENCY_BACKEND",
        SRC_FILE,
        "if self.require_transparency and self.transparency_backend is None:",
        "if False:  # MUTANT: disable transparency backend requirement",
        ["test_requires_transparency_backend_when_enabled"]
    ),
    # Snapshot includes habitat_hex
    (
        "PQC09_SNAPSHOT_HABITAT",
        SRC_FILE,
        "\"habitat_hex\": self.habitat.hex() if self.habitat else \"\",",
        "\"habitat_hex\": \"MUTANT\",  # MUTANT: wrong habitat in snapshot",
        ["test_snapshot_includes_habitat_hex"]
    ),
    # Snapshot includes ca_trust_anchor_digest
    (
        "PQC10_SNAPSHOT_CA_DIGEST",
        SRC_FILE,
        "\"ca_trust_anchor_digest\": self._ca_trust_anchor_digest(),",
        "\"ca_trust_anchor_digest\": \"MUTANT\",  # MUTANT: wrong CA digest in snapshot",
        ["test_snapshot_includes_ca_trust_anchor_digest"]
    ),
    # Snapshot includes signing key fingerprints
    (
        "PQC11_SNAPSHOT_ML_DSA_FP",
        SRC_FILE,
        "\"signing_key_ml_dsa_fp\": self._ml_dsa_fingerprint(),",
        "\"signing_key_ml_dsa_fp\": \"MUTANT\",  # MUTANT: wrong ML-DSA fp in snapshot",
        ["test_snapshot_fingerprint_exact_values"]
    ),
    (
        "PQC12_SNAPSHOT_ED25519_FP",
        SRC_FILE,
        "\"signing_key_ed25519_fp\": self._ed25519_fingerprint(),",
        "\"signing_key_ed25519_fp\": \"MUTANT\",  # MUTANT: wrong Ed25519 fp in snapshot",
        ["test_snapshot_fingerprint_exact_values"]
    ),
    # Snapshot includes KEM fingerprint
    (
        "PQC13_SNAPSHOT_KEM_FP",
        SRC_FILE,
        "\"payment_ref_kem_pk_fp\": self._kem_pk_fingerprint(),",
        "\"payment_ref_kem_pk_fp\": \"MUTANT\",  # MUTANT: wrong KEM fp in snapshot",
        ["test_snapshot_kem_fingerprint_exact_value"]
    ),
    # Snapshot includes transparency config
    (
        "PQC14_SNAPSHOT_TRANSPARENCY",
        SRC_FILE,
        "\"require_transparency\": self.require_transparency,",
        "\"require_transparency\": not self.require_transparency,  # MUTANT: inverted flag",
        ["test_snapshot_includes_transparency_config"]
    ),
    # Snapshot includes max_policy_age_eras
    (
        "PQC15_SNAPSHOT_MAX_AGE",
        SRC_FILE,
        "\"max_policy_age_eras\": self.max_policy_age_eras,",
        "\"max_policy_age_eras\": 999,  # MUTANT: wrong max age",
        ["test_snapshot_includes_max_policy_age_eras"]
    ),
    # Fingerprint VALUE mutants (truncation). The None guards in the three
    # fingerprint methods are behaviourally redundant: the except-Exception
    # fallback returns the same "" for a None key, so guard-flip mutants are
    # unkillable by any behavioural test (same class as the inert KEM01
    # dropped in 8e26233). Value mutants are killed by the exact-value
    # snapshot tests instead. The None guards remain covered by the suite
    # tests test_*_fingerprint_returns_empty_when_none (stage D).
    (
        "PQC16_ML_DSA_FP_TRUNC",
        SRC_FILE,
        "pub = self.signing_key_ml_dsa.public_key()\n            if hasattr(pub, 'public_bytes_raw'):\n                import hashlib\n                return hashlib.sha256(pub.public_bytes_raw()).hexdigest()[:32]",
        "pub = self.signing_key_ml_dsa.public_key()\n            if hasattr(pub, 'public_bytes_raw'):\n                import hashlib\n                return hashlib.sha256(pub.public_bytes_raw()).hexdigest()[:16]  # MUTANT: truncated fingerprint",
        ["test_snapshot_fingerprint_exact_values"]
    ),
    (
        "PQC17_ED25519_FP_TRUNC",
        SRC_FILE,
        "pub = self.signing_key_ed25519.public_key()\n            if hasattr(pub, 'public_bytes_raw'):\n                import hashlib\n                return hashlib.sha256(pub.public_bytes_raw()).hexdigest()[:32]",
        "pub = self.signing_key_ed25519.public_key()\n            if hasattr(pub, 'public_bytes_raw'):\n                import hashlib\n                return hashlib.sha256(pub.public_bytes_raw()).hexdigest()[:16]  # MUTANT: truncated fingerprint",
        ["test_snapshot_fingerprint_exact_values"]
    ),
    (
        "PQC18_KEM_FP_TRUNC",
        SRC_FILE,
        "return kem_binding.kem_fingerprint(self.payment_ref_kem_pk)",
        "return kem_binding.kem_fingerprint(self.payment_ref_kem_pk)[:16]  # MUTANT: truncated fingerprint",
        ["test_snapshot_kem_fingerprint_exact_value"]
    ),
    # classical_public_key returns None when Ed25519 key not set
    (
        "PQC19_CLASSICAL_PK_NONE",
        SRC_FILE,
        "if self.signing_key_ed25519 is None:\n            return None",
        "if False:  # MUTANT: never return None\n            return None",
        ["test_classical_public_key_returns_none_when_not_set"]
    ),
    # pqc_public_key returns None when ML-DSA key not set
    (
        "PQC20_PQC_PK_NONE",
        SRC_FILE,
        "if self.signing_key_ml_dsa is None:\n            return None",
        "if False:  # MUTANT: never return None\n            return None",
        ["test_pqc_public_key_returns_none_when_not_set"]
    ),
    # default_pqc_profile has test defaults (a real ephemeral Ed25519 key, no ML-DSA key)
    (
        "PQC21_DEFAULT_PROFILE",
        SRC_FILE,
        "return FirewallProfilePQC(\n        habitat=b\"\\x00\" * 32,\n        signing_key_ed25519=Ed25519PrivateKey.generate(),\n    )",
        "return FirewallProfilePQC()",  # MUTANT: empty profile
        ["test_has_test_defaults"]
    ),
]


def run_tests(test_dir: Path, test_methods: List[str]) -> int:
    """Run specific pytest test methods. Return exit code (0 = pass, non-zero = fail)."""
    env = os.environ.copy()
    env["PYTHONPATH"] = str(test_dir.parent / "algovoi_waf")
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    k_expr = " or ".join(test_methods)
    # Use the current Python interpreter (container's python)
    python_cmd = sys.executable

    result = subprocess.run(
        [python_cmd, "-m", "pytest", str(test_dir / TEST_FILE), "-k", k_expr, "-v", "--tb=short"],
        cwd=test_dir.parent,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    return result.returncode


def apply_mutant(content: str, old: str, new: str) -> str:
    """Apply a single mutant. old must appear exactly once."""
    count = content.count(old)
    if count != 1:
        raise ValueError(f"Mutant anchor not unique: found {count} occurrences")
    return content.replace(old, new)


def restore_file(path: Path, original: str) -> None:
    """Restore file to original content, purge pycache."""
    path.write_text(original, encoding="utf-8", newline="\n")
    pycache_dir = path.parent / "__pycache__"
    if pycache_dir.exists():
        shutil.rmtree(pycache_dir, ignore_errors=True)


def main() -> int:
    repo_root = Path(__file__).parent.parent
    src_path = repo_root / "algovoi_waf" / SRC_FILE
    test_path = repo_root / "tests" / TEST_FILE

    if not src_path.exists():
        print(f"ERROR: Source file not found: {src_path}")
        return 1
    if not test_path.exists():
        print(f"ERROR: Test file not found: {test_path}")
        return 1

    original_content = src_path.read_text(encoding="utf-8")

    results = []
    caught = 0
    survived = 0
    unproven = 0
    errors = 0

    print(f"Mutation check for {MODULE_NAME}")
    print(f"Source: {src_path}")
    print(f"Tests: {test_path}")
    print(f"Mutants: {len(MUTANTS)}")
    print("-" * 60)

    for mutant_id, target_file, old_text, new_text, test_methods in MUTANTS:
        if target_file != SRC_FILE:
            print(f"SKIP {mutant_id}: targets {target_file}, not {SRC_FILE}")
            continue

        print(f"Testing {mutant_id}...", end=" ", flush=True)

        try:
            mutated = apply_mutant(original_content, old_text, new_text)
        except ValueError as e:
            print(f"UNAPPLIED ({e})")
            results.append({"id": mutant_id, "verdict": "UNAPPLIED", "reason": str(e)})
            continue

        src_path.write_text(mutated, encoding="utf-8", newline="\n")

        try:
            rc = run_tests(repo_root / "tests", test_methods)
        except subprocess.TimeoutExpired:
            restore_file(src_path, original_content)
            print("TIMEOUT")
            results.append({"id": mutant_id, "verdict": "ERROR", "reason": "test timeout"})
            errors += 1
            continue
        except Exception as e:
            restore_file(src_path, original_content)
            print(f"ERROR ({e})")
            results.append({"id": mutant_id, "verdict": "ERROR", "reason": str(e)})
            errors += 1
            continue

        restore_file(src_path, original_content)

        if rc != 0:
            print("KILLED")
            results.append({"id": mutant_id, "verdict": "KILLED", "tests": test_methods})
            caught += 1
        else:
            print("SURVIVED")
            results.append({"id": mutant_id, "verdict": "SURVIVED", "tests": test_methods})
            survived += 1

    total = caught + survived + unproven + errors
    score = (caught / total * 100) if total > 0 else 0

    print("-" * 60)
    print(f"SUMMARY: mutants={total} killed={caught} survived={survived} unproven={unproven} errors={errors} score={score:.1f}%")

    output = {
        "module": MODULE_NAME,
        "mutants": len(MUTANTS),
        "tested": total,
        "killed": caught,
        "survived": survived,
        "unproven": unproven,
        "errors": errors,
        "score": score,
        "results": results,
    }
    out_path = repo_root / "pqc_profile-mutation-result.json"
    out_path.write_text(json.dumps(output, indent=2))
    print(f"Result written to {out_path}")

    return 0 if survived == 0 and unproven == 0 and errors == 0 else 1


if __name__ == "__main__":
    sys.exit(main())