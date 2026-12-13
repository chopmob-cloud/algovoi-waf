# Gate log — algovoi-waf 0.4.1

Release gate executed 2026-12-13 on VM2, container `wafpqc-clean` (Debian,
Python 3.12), tree `/work/waf`. All numbers below come from the live runs
recorded against this exact tree; nothing is carried over from earlier
versions without re-verification.

## Test suite

| Check | Result |
|---|---|
| Full suite, optional backend installed | 271 passed, 20 skipped |
| Command | `python3 -m pytest tests/ -q` |

## PQC fail-closed gate (I10)

Proven in both directions against the built wheel, in a clean venv with
`pip install --no-deps`:

| Direction | Result |
|---|---|
| Positive: PQC primitives absent | `PQCUnavailableError` raised — `PROBE_PASS` |
| Negative control: gate removed from installed package | tampered build does NOT fail closed — probe is discriminating |
| Restore: pristine wheel reinstalled | `PROBE_PASS` again |

Probe scripts: `probe_i10.py`, `probe_i10_neg.py` (in this tree).

## Mutation evidence

Per-module mutmut result artefacts committed in this tree:

| Module | Mutants | Killed | Score |
|---|---|---|---|
| `pqc_profile` | 21 | 21 | 100.0 |
| `pqc_scope` | 14 | 14 | 100.0 |
| `pqc_payment` | 7 | 7 | 100.0 |

Artefacts: `pqc_profile-mutation-result.json`, `pqc_scope-mutation-result.json`,
`pqc_payment-mutation-result.json`.

## Security

| Check | Result |
|---|---|
| `pip-audit` on the resolved dependency set (cryptography>=49 floor) | No known vulnerabilities found |

## Dependency floor

`cryptography>=49` is now a declared dependency (was an undeclared hard
requirement in 0.3.x): ML-DSA-65, ML-KEM-768 and Ed25519 ship with the
wheel, so a plain `pip install algovoi-waf` gets working PQC.

## Build artefacts

| File | SHA256 |
|---|---|
| `algovoi_waf-0.4.1-py3-none-any.whl` | `788d3c70c55c7f2cc6b4243de27343bbb350e4ebcccba013be6f9df4a1bbc8fb` |
| `algovoi_waf-0.4.1.tar.gz` | `81119c16f30ed6104e2eba937d9a283a8d29eeaf201e315fd2b78f026fc019e8` |

Hashes verified identically on VM2 (build host) and on the release workstation
before this commit.

## Verdict

Gate GREEN. 0.4.1 is releasable.