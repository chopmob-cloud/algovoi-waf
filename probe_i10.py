"""I10 positive probe: with PQC primitives genuinely absent, constructing a
PQC-extended firewall profile must fail closed (raise PQCUnavailableError)."""
import sys

try:
    from algovoi_waf.pqc_profile import default_pqc_profile, PQCUnavailableError
except ImportError as e:
    print(f"IMPORT_FAIL: {e}")
    sys.exit(2)

try:
    default_pqc_profile()
except PQCUnavailableError:
    print("PROBE_PASS: fail-closed — PQCUnavailableError raised with PQC absent")
    sys.exit(0)
except Exception as e:
    print(f"WRONG_ERROR: {type(e).__name__}: {e}")
    sys.exit(1)

print("FAIL: gate did not fire — profile constructed without PQC primitives")
sys.exit(1)