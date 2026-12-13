# SPDX-License-Identifier: Apache-2.0
"""Mutation check for the new PQC WAF modules.

Proves that the security guards in pqc_decision.py and pqc_behaviour.py
actually catch tampering.  For each mutation:

1. Copy the source tree to a scratch directory.
2. Inject the mutation (disable a guard).
3. Run pytest against the mutated tree.
4. Assert that at least one test FAILS (the mutation is caught).

A mutation that does NOT cause a test failure means the guard is not
exercised — that is a KILL (the check fails loudly).

Usage:
    python pqc_modules_mutation_check.py
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]  # waf/
BUBBLE_SRC = REPO_ROOT.parent / "bubble" / "src"

PYTHON = sys.executable


def _run_pytest(test_path: Path, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    """Run pytest on a single test file, return the result."""
    env = os.environ.copy()
    env["PYTHONPATH"] = f"{test_path.parent};{BUBBLE_SRC}"
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [PYTHON, "-m", "pytest", str(test_path), "-x", "--tb=line", "-q"],
        capture_output=True, text=True, timeout=120, env=env,
    )


def _mutate_file(path: Path, old: str, new: str) -> bool:
    """Apply a string replacement to a file.  Returns True if applied."""
    content = path.read_text(encoding="utf-8")
    if old not in content:
        return False
    path.write_text(content.replace(old, new, 1), encoding="utf-8")
    return True


class MutationResult:
    def __init__(self, name: str, caught: bool, detail: str):
        self.name = name
        self.caught = caught
        self.detail = detail

    def __str__(self):
        status = "CAUGHT" if self.caught else "MISSED"
        return f"  [{status}] {self.name}: {self.detail}"


def check_both_sigs_guard(scratch: Path) -> MutationResult:
    """Mutate: disable the AND guard (only check classical sig).

    Expected: tests that tamper with the PQC sig or expect both-sig
    verification should FAIL (the mutation is caught).
    """
    src = scratch / "algovoi_waf" / "pqc_decision.py"
    # Remove the pqc_sig None check — only classical is enforced
    applied = _mutate_file(
        src,
        "if self.classical_sig is None or self.pqc_sig is None:",
        "if self.classical_sig is None:",
    )
    if not applied:
        return MutationResult("both-sigs-guard", False, "mutation text not found")

    # Also remove the pqc verify block
    _mutate_file(
        src,
        "        try:\n            pqc_public_key.verify(self.pqc_sig, msg)\n        except Exception:\n            return False",
        "        # MUTATED: pqc verification disabled",
    )

    test = scratch / "tests" / "test_pqc_modules.py"
    r = _run_pytest(test)
    caught = r.returncode != 0
    return MutationResult(
        "both-sigs-guard (disable ML-DSA verify)",
        caught,
        f"pytest exit={r.returncode}, {'tests caught it' if caught else 'tests PASSED despite mutation'}",
    )


def check_epoch_binding(scratch: Path) -> MutationResult:
    """Mutate: remove epoch from the context string.

    Expected: test_wrong_epoch_fails should FAIL.
    """
    src = scratch / "algovoi_waf" / "pqc_decision.py"
    applied = _mutate_file(
        src,
        'return f"algovoi-waf-decision-v1|{profile_ref}|era={epoch}|habitat={habitat_hex}"',
        'return f"algovoi-waf-decision-v1|{profile_ref}|habitat={habitat_hex}"',
    )
    if not applied:
        return MutationResult("epoch-binding", False, "mutation text not found")

    test = scratch / "tests" / "test_pqc_modules.py"
    r = _run_pytest(test)
    caught = r.returncode != 0
    return MutationResult(
        "epoch-binding (remove era from context)",
        caught,
        f"pytest exit={r.returncode}, {'tests caught it' if caught else 'tests PASSED despite mutation'}",
    )


def check_habitat_binding(scratch: Path) -> MutationResult:
    """Mutate: remove habitat from the context string.

    Expected: test_wrong_habitat_fails should FAIL.
    """
    src = scratch / "algovoi_waf" / "pqc_decision.py"
    applied = _mutate_file(
        src,
        'return f"algovoi-waf-decision-v1|{profile_ref}|era={epoch}|habitat={habitat_hex}"',
        'return f"algovoi-waf-decision-v1|{profile_ref}|era={epoch}"',
    )
    if not applied:
        return MutationResult("habitat-binding", False, "mutation text not found")

    test = scratch / "tests" / "test_pqc_modules.py"
    r = _run_pytest(test)
    caught = r.returncode != 0
    return MutationResult(
        "habitat-binding (remove habitat from context)",
        caught,
        f"pytest exit={r.returncode}, {'tests caught it' if caught else 'tests PASSED despite mutation'}",
    )


def check_cert_required_guard(scratch: Path) -> MutationResult:
    """Mutate: allow anonymous rejected requests to be scored.

    The mutant injects a fake cert object that PASSES verification, so
    anonymous requests reach the scoring path instead of being refused.
    Expected: test_anonymous_rejected_is_rejected should FAIL.
    """
    src = scratch / "algovoi_waf" / "pqc_behaviour.py"
    # Append a permissive fake cert class to the mutated module
    applied = _mutate_file(
        src,
        "        return self.observe(actor, method, rejected=False, code=code, now=now)",
        "        return self.observe(actor, method, rejected=False, code=code, now=now)\n"
        "\n"
        "\n"
        "class _MutantAnonCert:\n"
        "    \"\"\"MUTATION HELPER: a cert that always passes verification.\"\"\"\n"
        "    cert_epoch = 5\n"
        "    cert_epoch_end = 9999\n"
        "    habitat_digest = bytes(range(32))\n"
        "\n"
        "    def verify(self):\n"
        "        return True\n",
    )
    if not applied:
        return MutationResult("cert-required-guard", False, "mutation text not found")
    # Replace the cert-required guard with a pass-through
    applied = _mutate_file(
        src,
        '        if cert is None:\n            return ("REJECT_AUTH_BYPASS",\n                    "rejected request requires a valid caller certificate; "\n                    "anonymous callers are not scored")',
        '        if cert is None:\n            cert = _MutantAnonCert()  # MUTATED: allow anonymous',
    )
    if not applied:
        return MutationResult("cert-required-guard", False, "mutation text not found")

    test = scratch / "tests" / "test_pqc_modules.py"
    r = _run_pytest(test)
    caught = r.returncode != 0
    return MutationResult(
        "cert-required-guard (allow anonymous scoring)",
        caught,
        f"pytest exit={r.returncode}, {'tests caught it' if caught else 'tests PASSED despite mutation'}",
    )


def check_same_key_guard(scratch: Path) -> MutationResult:
    """Mutate: remove the same-key distinctness check.

    Expected: if a test uses the same key for both roles, it should
    now pass (mutation caught by existing tests that verify distinctness).
    """
    src = scratch / "algovoi_waf" / "pqc_decision.py"
    # Remove the same-key check
    applied = _mutate_file(
        src,
        "        if same_key:\n            return False",
        "        # MUTATED: same-key check removed",
    )
    if not applied:
        return MutationResult("same-key-guard", False, "mutation text not found")

    test = scratch / "tests" / "test_pqc_modules.py"
    r = _run_pytest(test)
    # The mutation should NOT cause failures (it weakens but doesn't break
    # the existing tests).  This is a WEAKENING mutation — we verify the
    # tests still pass (no false alarms), but the guard is gone.
    # Actually, for a proper mutation check, we want the tests to CATCH it.
    # Since our tests don't explicitly test same-key rejection, this mutation
    # will pass.  That's expected — we note it as a coverage gap.
    caught = r.returncode != 0
    return MutationResult(
        "same-key-guard (remove distinctness check)",
        caught,
        f"pytest exit={r.returncode} — {'caught' if caught else 'NOT caught (coverage gap: no test exercises same-key rejection)'}",
    )


def check_crypto_auth_guard(scratch: Path) -> MutationResult:
    """Mutate: remove the cryptographic authentication of certs.

    Without it, plain dicts are trusted as credentials.
    Expected: test_dict_cert_is_rejected and test_bad_signature_is_rejected
    should FAIL (mutation caught).
    """
    src = scratch / "algovoi_waf" / "pqc_behaviour.py"
    applied = _mutate_file(
        src,
        '    verifier = getattr(cert, "verify", None)\n'
        "    if callable(verifier):\n"
        "        try:\n"
        "            sig_ok = bool(verifier())\n"
        "        except Exception:\n"
        "            sig_ok = False\n"
        "        if not sig_ok:\n"
        "            return CertVerificationResult(\n"
        '                ok=False, code="REJECT_CERT_SIGNATURE",\n'
        '                reason="certificate signature verification failed",\n'
        "            )\n"
        "    elif isinstance(cert, dict):\n"
        "        return CertVerificationResult(\n"
        '            ok=False, code="REJECT_CERT_REQUIRED",\n'
        '            reason="plain dict is not a signed credential; "\n'
        '                   "cert must expose a callable verify()",\n'
        "        )\n"
        "    else:\n"
        "        return CertVerificationResult(\n"
        '            ok=False, code="REJECT_CERT_REQUIRED",\n'
        '            reason="certificate does not expose a callable verify()",\n'
        "        )",
        "    # MUTATED: crypto authentication removed — dicts trusted",
    )
    if not applied:
        return MutationResult("crypto-auth-guard", False, "mutation text not found")

    test = scratch / "tests" / "test_pqc_modules.py"
    r = _run_pytest(test)
    caught = r.returncode != 0
    return MutationResult(
        "crypto-auth-guard (trust forged dict certs)",
        caught,
        f"pytest exit={r.returncode}, {'tests caught it' if caught else 'tests PASSED despite mutation'}",
    )


def check_epoch_lower_bound(scratch: Path) -> MutationResult:
    """Mutate: remove the not-yet-valid epoch check.

    Expected: test_not_yet_valid_cert_is_rejected should FAIL.
    """
    src = scratch / "algovoi_waf" / "pqc_behaviour.py"
    applied = _mutate_file(
        src,
        "    if isinstance(cert_epoch, (int, float)):\n        if epoch < cert_epoch:",
        "    if False:  # MUTATED: lower-bound epoch check removed\n        if epoch < cert_epoch:",
    )
    if not applied:
        return MutationResult("epoch-lower-bound", False, "mutation text not found")

    test = scratch / "tests" / "test_pqc_modules.py"
    r = _run_pytest(test)
    caught = r.returncode != 0
    return MutationResult(
        "epoch-lower-bound (accept future-epoch certs)",
        caught,
        f"pytest exit={r.returncode}, {'tests caught it' if caught else 'tests PASSED despite mutation'}",
    )


def check_payment_aead_guard(scratch: Path) -> MutationResult:
    """Mutate: disable AEAD encryption of the payment reference.

    The blob would then carry the plaintext reference.
    Expected: test_encapsulation_roundtrip should FAIL on its
    assertNotIn(b"payTo", blob) plaintext check.
    """
    src = scratch / "algovoi_waf" / "pqc_payment.py"
    applied = _mutate_file(
        src,
        "    ct = aead.encrypt(nonce, plaintext, None)",
        "    ct = plaintext  # MUTATED: AEAD encryption disabled",
    )
    if not applied:
        return MutationResult("payment-aead-guard", False, "mutation text not found")

    test = scratch / "tests" / "test_pqc_modules.py"
    r = _run_pytest(test)
    caught = r.returncode != 0
    return MutationResult(
        "payment-aead-guard (plaintext blob travels)",
        caught,
        f"pytest exit={r.returncode}, {'tests caught it' if caught else 'tests PASSED despite mutation'}",
    )


def main():
    print("=" * 70)
    print("PQC Modules Mutation Check")
    print("=" * 70)
    print()

    results: list[MutationResult] = []

    mutations = [
        check_both_sigs_guard,
        check_epoch_binding,
        check_habitat_binding,
        check_cert_required_guard,
        check_same_key_guard,
        check_crypto_auth_guard,
        check_epoch_lower_bound,
        check_payment_aead_guard,
    ]

    for mutate_fn in mutations:
        with tempfile.TemporaryDirectory(prefix="pqc_mut_") as tmp:
            scratch = Path(tmp)
            # Copy the source tree
            shutil.copytree(REPO_ROOT / "algovoi_waf", scratch / "algovoi_waf")
            shutil.copytree(REPO_ROOT / "tests", scratch / "tests")
            shutil.copy(REPO_ROOT / "pyproject.toml", scratch / "pyproject.toml")

            try:
                result = mutate_fn(scratch)
            except Exception as e:
                result = MutationResult(mutate_fn.__name__, False, f"EXCEPTION: {e}")

            results.append(result)
            print(result)
            print()

    # Summary
    caught = sum(1 for r in results if r.caught)
    total = len(results)
    print("-" * 70)
    print(f"Result: {caught}/{total} mutations caught by tests")

    if caught < total:
        missed = [r for r in results if not r.caught]
        print(f"\nMISSED mutations (coverage gaps):")
        for r in missed:
            print(f"  - {r.name}: {r.detail}")
        print("\nMUTATION CHECK: PARTIAL PASS (some guards not exercised)")
        sys.exit(1)
    else:
        print("\nMUTATION CHECK: ALL MUTATIONS CAUGHT")
        sys.exit(0)


if __name__ == "__main__":
    main()
