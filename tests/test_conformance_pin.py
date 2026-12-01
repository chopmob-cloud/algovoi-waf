"""The published artefacts must match the live policy, or the pin means nothing.

``profile_ref`` is only worth anything if the pinned hash in ``vectors.json``
and the checked-in agent card are re-derived from the running profile.  A
content address that no test compares against the code drifts silently the first
time a profile field changes: the vectors keep passing against the snapshot they
carry, the card keeps advertising the old policy, and a consumer pinning the
hash is pinning history.

    python tests/test_conformance_pin.py
"""

import dataclasses
import json
import os
import pathlib
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from algovoi_waf.discovery import build_agent_card
from algovoi_waf.gate import (
    DEFAULT_PROFILE,
    REJECT_CODES,
    FirewallError,
    FirewallProfile,
    gate_message,
    profile_ref,
)

ROOT = os.path.join(os.path.dirname(__file__), "..")


def _load(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as handle:
        return json.load(handle)


def test_vectors_meta_is_the_live_profile() -> None:
    meta = _load("conformance/algovoi_waf_v1/vectors.json")["meta"]
    assert meta["profile_snapshot"] == DEFAULT_PROFILE.snapshot(), \
        "pinned snapshot drifted from FirewallProfile.snapshot()"
    assert meta["profile_ref"] == profile_ref(), \
        "pinned profile_ref does not re-derive from the live profile"
    assert meta["reject_codes"] == list(REJECT_CODES), \
        "published reject vocabulary drifted from gate.REJECT_CODES"


def test_checked_in_agent_card_is_the_served_card() -> None:
    assert _load(".well-known/agent-card.json") == build_agent_card(), \
        "checked-in agent card drifted from build_agent_card()"


def test_vectors_agree_with_the_package() -> None:
    """Every vector's verdict must be what gate_message actually returns.

    ``verify.py`` proves an independent implementation matches the vectors; this
    proves the shipped package does too.  Without both, a vector file can be
    green against a reimplementation while the library disagrees with it.
    """
    fields = {field.name for field in dataclasses.fields(FirewallProfile)}
    for vector in _load("conformance/algovoi_waf_v1/vectors.json")["vectors"]:
        overrides = {k: vector[k] for k in vector if k in fields}
        profile = FirewallProfile(**overrides)
        now = vector.get("now")
        if vector.get("accepts", True):
            assert gate_message(vector["message"], profile, now=now) is True, vector["id"]
            continue
        try:
            gate_message(vector["message"], profile, now=now)
        except FirewallError as exc:
            assert exc.code == vector["reject_code"], (vector["id"], exc.code)
        else:                                    # pragma: no cover
            raise AssertionError(f"{vector['id']} was accepted")


def test_packaging_is_explicit_not_discovered() -> None:
    """Discovery shipped build/, tests/ and conformance/ in the 0.3.0 wheel.

    A stale ``build/lib`` copy was found as a package, so the wheel carried a
    second copy of every module (188 KB against 41 KB).  The package set is now
    declared, and this test fails if it goes back to discovery.
    """
    text = (pathlib.Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    assert 'packages = ["algovoi_waf"]' in text, "package set must be explicit"
    assert "[tool.setuptools.packages.find]" not in text, "package discovery must not come back"


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"ok {name}")
