#!/usr/bin/env python3
"""pqc_decision_mutation_check.py — prove each PQS decision guard is load-bearing.

For every guard in pqc_decision.py, disable it with a single-anchor mutation and
require the covering test to fail; then restore the exact bytes and require the
file green again.  A guard whose mutation leaves the suite green is reported
MISSED (fail-open) and the run exits non-zero.

Anchors are byte-exact and asserted to occur exactly once, so a drifted anchor
is reported UNAPPLIED (unproven) rather than silently skipped.  __pycache__ is
purged before every run and PYTHONDONTWRITEBYTECODE is set, so a restored module
is never shadowed by a stale .pyc holding the mutant.
"""

import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
SRC = ROOT / "waf" / "algovoi_waf" / "pqc_decision.py"
TESTFILE = "waf/tests/test_pqc_modules.py"
PY = sys.executable
ENV = dict(os.environ, PYTHONPATH=str(ROOT / "waf") + os.pathsep + str(ROOT / "bubble" / "src"), PYTHONDONTWRITEBYTECODE="1")

# id, byte-exact old anchor, replacement, covering test node id
MUTATIONS = [
    {
        "id": "D1-i10-gate",
        "old": b"    _require_pqc_available()\n\n    # Hash the message",
        "new": b"    pass  # MUT-D1: I10 gate disabled\n\n    # Hash the message",
        "test": "TestPQCUnavailable::test_sign_decision_raises_when_pqc_unavailable",
    },
    {
        "id": "D2-ed25519-verify",
        "old": b"            classical_pk.verify(self.classical_sig, payload)\n        except (InvalidSignature, Exception):\n            return False",
        "new": b"            pass  # MUT-D2: Ed25519 verification disabled\n        except (InvalidSignature, Exception):\n            return False",
        "test": "TestGateDecision::test_ed25519_signature_is_verified",
    },
    {
        "id": "D3-mldsa-verify",
        "old": b"            pqc_pk.verify(self.pqc_sig, payload)\n        except (InvalidSignature, Exception):\n            return False",
        "new": b"            pass  # MUT-D3: ML-DSA-65 verification disabled\n        except (InvalidSignature, Exception):\n            return False",
        "test": "TestGateDecision::test_mldsa_signature_is_verified",
    },
]


def purge_pycache():
    for cache in (ROOT / "waf" / "algovoi_waf").rglob("__pycache__"):
        for f in cache.glob("pqc_decision*.pyc"):
            try:
                f.unlink()
            except FileNotFoundError:
                pass


def run_pytest(node):
    purge_pycache()
    target = TESTFILE if not node else f"{TESTFILE}::{node}"
    r = subprocess.run(
        [PY, "-m", "pytest", target, "-q"],
        cwd=str(ROOT), env=ENV, capture_output=True, text=True,
        encoding="utf-8", errors="replace",
    )
    return r.returncode, (r.stdout + r.stderr)


def main():
    orig = SRC.read_bytes()
    results = []

    # Control: the unmutated file must be fully green, else nothing below means anything.
    rc, out = run_pytest("")
    control_green = rc == 0 and "failed" not in out.lower()
    print(f"[control] unmutated PQC decision suite rc={rc} green={control_green}")
    if not control_green:
        print(out[-2000:])
        print("CONTROL FAILED — abort")
        return 2

    for m in MUTATIONS:
        cnt = orig.count(m["old"])
        if cnt != 1:
            results.append({"id": m["id"], "state": "UNAPPLIED",
                            "count": cnt, "test": m["test"]})
            print(f"[{m['id']}] UNAPPLIED (anchor count={cnt})")
            continue
        mutated = orig.replace(m["old"], m["new"])
        SRC.write_bytes(mutated)
        try:
            rc, out = run_pytest(m["test"])
        finally:
            SRC.write_bytes(orig)
        caught = rc != 0 and "failed" in out.lower()
        tail = [ln for ln in out.strip().splitlines() if ln.strip()][-3:]
        state = "CAUGHT" if caught else "MISSED"
        results.append({"id": m["id"], "state": state, "rc": rc,
                        "test": m["test"], "tail": tail})
        print(f"[{m['id']}] {state} (rc={rc})")

    # Prove the restore is byte-identical, and the restored tree is green.
    restored = SRC.read_bytes() == orig
    rc, out = run_pytest("")
    restored_green = rc == 0 and "failed" not in out.lower()
    print(f"[restore] byte-identical={restored} green={restored_green}")

    caught = sum(1 for r in results if r["state"] == "CAUGHT")
    total = len(MUTATIONS)
    missed = [r["id"] for r in results if r["state"] != "CAUGHT"]
    print(f"\nSUMMARY: {caught}/{total} caught; missed/unapplied={missed}")

    log = {
        "control_green": control_green, "restored_identical": restored,
        "restored_green": restored_green, "caught": caught, "total": total,
        "missed": missed, "results": results,
    }
    out_path = ROOT / "pqc-decision-mutation-result.json"
    out_path.write_text(json.dumps(log, indent=2))

    ok = caught == total and restored and restored_green and control_green
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())