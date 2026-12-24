"""Pins docs/WAF-BUBBLE-BOUNDARY.md: which Bubble modules the WAF may import.

The WAF binds to three Bubble verification primitives.  Importing a custody
module would make a gate decision depend on custody state, so it reopens the
recorded decision instead of slipping in.

    python -m pytest tests/test_bubble_boundary.py
"""

import ast
import importlib.util
import pathlib

ALLOWED = {"bubble_pki", "kem_binding", "sign_binding"}
CUSTODY = {
    "bubble_custody", "composite_authority", "destroy_order", "epoch_store",
    "era_action_policy", "era_custody", "era_custody_topology", "era_kdf",
    "era_pending_intent", "era_quorum", "era_share_vault", "era_verify",
    "root_custody", "shred_intent",
}


def _imports() -> dict[str, set[str]]:
    spec = importlib.util.find_spec("algovoi_waf")
    assert spec is not None and spec.origin
    found: dict[str, set[str]] = {}
    for path in pathlib.Path(spec.origin).parent.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                names = [node.module]
            for name in names:
                found.setdefault(name.split(".")[0], set()).add(path.name)
    return found


def test_only_the_three_recorded_bubble_modules_are_imported() -> None:
    found = _imports()
    assert ALLOWED <= set(found), "a recorded binding is gone; update the boundary document"
    assert not CUSTODY & set(found), {m: found[m] for m in CUSTODY & set(found)}
    assert {m for m in found if m.startswith("bubble_")} == {"bubble_pki"}
