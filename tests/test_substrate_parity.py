"""Parity test: the pinned profile_ref must survive the real substrate backend.

profile_ref is a content address over the JCS canonical bytes of the profile
snapshot.  When ``algovoi-substrate`` is not installed, gate.py falls back to a
stdlib canonicaliser; when it IS installed, gate.py uses the real RFC 8785
implementation.  Both must produce the SAME address, or a pinned reference would
silently change depending on the deployment.

This test enforces that invariant.  It skips cleanly when substrate is absent
(the stdlib fallback is then the only backend and the conformance verifier
already covers it).

    python tests/test_substrate_parity.py
"""

import hashlib
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from algovoi_waf import DEFAULT_PROFILE, profile_ref

# The real-backend half of this test needs the optional `substrate` extra.  It is
# marked rather than left to skip, because a skip inside the published sdist
# reads as a pass on a recipient's machine.  The portable gate runs
# `-m "not substrate"`; the marked set runs where algovoi-substrate is installed.
try:
    import pytest
    _substrate_required = pytest.mark.substrate
except ImportError:                 # script mode, no pytest installed
    def _substrate_required(fn):
        return fn


def _stub_ref(snapshot: dict) -> str:
    raw = json.dumps(snapshot, separators=(",", ":"), sort_keys=True,
                     ensure_ascii=False).encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


@_substrate_required
def test_substrate_parity() -> None:
    snap = DEFAULT_PROFILE.snapshot()

    # The stdlib fallback address (always available).
    stub = _stub_ref(snap)
    # gate.profile_ref uses whichever backend is installed.
    live = profile_ref()
    assert stub == live, f"stdlib fallback {stub} != live {live}"

    try:
        from algovoi_substrate import canonicalize_bytes, sha256_jcs
    except ImportError:
        raise unittest.SkipTest("algovoi-substrate not installed; stdlib fallback verified")

    # Real RFC 8785 bytes must equal the stdlib bytes for this snapshot...
    real_bytes = canonicalize_bytes(snap)
    stub_bytes = json.dumps(snap, separators=(",", ":"), sort_keys=True,
                            ensure_ascii=False).encode("utf-8")
    assert real_bytes == stub_bytes, "real JCS bytes diverge from stdlib bytes"
    # ...and the real content address must equal the pinned one.
    real_ref = "sha256:" + sha256_jcs(snap)
    assert real_ref == live, f"real backend {real_ref} != pinned {live}"


if __name__ == "__main__":
    test_substrate_parity()
    print("test_substrate_parity: OK")
