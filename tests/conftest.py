"""Shared test fixtures for AlgoVoi-WAF PQC modules.

Adds bubble/src to the import path so that ``kem_binding``, ``sign_binding``,
and ``bubble_pki`` are importable from tests and mutation checks.
"""

import sys
from pathlib import Path

# bubble/src is a sibling of waf/ in the enterprise repo
_BUBBLE_SRC = Path(__file__).resolve().parents[2] / "bubble" / "src"
if str(_BUBBLE_SRC) not in sys.path:
    sys.path.insert(0, str(_BUBBLE_SRC))
