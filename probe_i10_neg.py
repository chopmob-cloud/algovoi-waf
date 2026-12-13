"""I10 negative control: on a tampered build where the gate is disabled,
the fail-closed error must NOT be raised — proving the positive probe
distinguishes a working gate from a disabled one."""
import sys

from algovoi_waf.pqc_profile import default_pqc_profile, PQCUnavailableError

try:
    default_pqc_profile()
except PQCUnavailableError:
    print("FAIL: gate still fires on tampered build — control invalid")
    sys.exit(1)
except Exception as e:
    print(f"NEG_CONTROL_OK: gate removed (non-gate error: {type(e).__name__})")
    sys.exit(0)

print("NEG_CONTROL_OK: gate removed — tampered build does not fail closed")
sys.exit(0)