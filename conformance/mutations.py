"""Mutation matrix: proves each guard against the INSTALLED package, not a source tree.

Run it from the package root (the directory holding ``tests/``) with the package
installed into the interpreter you invoke it with::

    pip install algovoi-waf pytest
    python conformance/mutations.py

Each row disables one guard in the installed module, requires the covering test to
fail, restores the original bytes exactly, and requires the test to pass again. A
guard that no test kills is not a guard, so a SURVIVED row is a defect in the suite.

The script refuses to run when ``algovoi_waf`` resolves outside site-packages: a
source directory on the test path wins the import, every mutant then lands in a file
the suite never loads, and the matrix reports 0 killed against a package that was
never exercised.

``SRC`` overrides the directory holding ``tests/`` and ``VENV_PY`` overrides the
interpreter, for running inside a container against a specific virtualenv.
"""

from __future__ import annotations

import importlib.util
import os
import pathlib
import py_compile
import subprocess
import sys

ROOT = pathlib.Path(os.environ.get("SRC", pathlib.Path(__file__).resolve().parents[1]))
VENV_PY = os.environ.get("VENV_PY", sys.executable)


def resolve_package() -> pathlib.Path:
    """Locate the installed package, refusing any source copy that shadows it.

    Kept out of module scope so importing this file to read ``MUTATIONS`` (the
    packaging test counts them) never runs a subprocess or exits.
    """
    spec = importlib.util.find_spec("algovoi_waf")
    if spec is None or not spec.origin:
        print("REFUSING: algovoi_waf is not importable", file=sys.stderr)
        raise SystemExit(2)
    pkg = pathlib.Path(spec.origin).resolve().parent
    probe = subprocess.run(
        [VENV_PY, "-c", "import algovoi_waf; print(algovoi_waf.__file__)"],
        cwd=str(ROOT), capture_output=True, text=True,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
    resolved = (probe.stdout or "").strip()
    if probe.returncode != 0 or not resolved.startswith(str(pkg)):
        print(f"REFUSING: algovoi_waf imports from {resolved or probe.stderr.strip()}\n"
              f"          expected under {pkg} — a source copy is shadowing the install",
              file=sys.stderr)
        raise SystemExit(2)
    if "site-packages" not in str(pkg):
        print(f"REFUSING: {pkg} is not an installed package", file=sys.stderr)
        raise SystemExit(2)
    return pkg


MUTATIONS: list[tuple[str, str, str, str]] = [
    ("attack.py",
     "if _TRAVERSAL_SEQ.search(normalised) and _SENSITIVE_TARGET.search(normalised):",
     "if False and _SENSITIVE_TARGET.search(normalised):",
     "tests/test_attack_payloads.py::test_path_traversal"),
    ("attack.py", "    jwt = _check_jwt(normalised)", "    jwt = None",
     "tests/test_attack_payloads.py::test_authentication_bypass"),
    ("attack.py", "    for _ in range(2):", "    for _ in range(1):",
     "tests/test_attack_payloads.py::test_sql_injection"),
    ("attack.py",
     '                       r"|bash|sh|python[23]?|perl|chmod|rm|nc\\.exe)\\b(?!\\s*=)", re.I),',
     '                       r"|bash|sh|python[23]?|perl|chmod|rm|nc\\.exe)\\b", re.I),',
     "tests/test_attack_payloads.py::test_benign_controls"),
    ("gate.py", "    if profile.block_attack_payloads:", "    if False:",
     "tests/test_attack_payloads.py::test_gate_refuses_and_names_the_control"),
    ("behaviour.py", "        if total >= policy.burst_threshold:",
     "        if total >= policy.burst_threshold * 100:",
     "tests/test_behaviour.py::test_burst_signal"),
    ("behaviour.py", "            if ratio >= policy.reject_ratio:", "            if ratio > 1.0:",
     "tests/test_behaviour.py::test_refusal_ratio_signal"),
    ("behaviour.py", "        if len(distinct) >= policy.enumeration_threshold:", "        if False:",
     "tests/test_behaviour.py::test_enumeration_signal"),
    ("behaviour.py",
     "            state.block_code = SCAN_DETECTED if strikes == 1 else ACTOR_BLOCKED",
     "            state.block_code = ACTOR_BLOCKED if strikes == 1 else SCAN_DETECTED",
     "tests/test_behaviour.py::test_repeat_offence_escalates"),
    ("behaviour.py",
     "            if state is None or state.blocked_until <= moment:",
     "            if state is None:",
     "tests/test_behaviour.py::test_burst_signal"),
    ("behaviour.py",
     "            if state.strikes and (moment - state.last_strike) <= self.policy.strike_reset_seconds:",
     "            if state.last_strike and (moment - state.last_strike) <= self.policy.strike_reset_seconds:",
     "tests/test_behaviour.py::test_strike_at_clock_zero_still_escalates"),
    ("proxy.py", "            blocked = self.behaviour.check(caller)", "            blocked = None",
     "tests/test_behaviour.py::test_proxy_blocks_the_scanner_not_the_customer"),
    # ── AI-layer injection (LLM01:2025) ─────────────────────────────────
    ("gate.py", "        if pat.search(spaced):", "        if False and pat.search(spaced):",
     "tests/test_ai_injection.py::test_dan_jailbreak_still_refused"),
    ("gate.py", "    if stripped != text:", "    if False:",
     "tests/test_ai_injection.py::test_internal_mark_evasion_is_refused"),
    ("gate.py", "    if folded != stripped:", "    if False:",
     "tests/test_ai_injection.py::test_fullwidth_internal_mark_evasion_is_refused"),
    ("gate.py", "            if nxt >= len(text) or not (text[nxt].isascii() and text[nxt].isalpha()):", "            if False:",
     "tests/test_ai_injection.py::test_noise_split_persona_boundary_evasion_is_refused"),
    ("gate.py", "    if folded_persona != text:", "    if False:",
     "tests/test_ai_injection.py::test_symbol_persona_boundary_evasion_is_refused"),
    ("gate.py", "        ch = ch.translate(_HOMOGLYPH_MAP)", "        ch = ch",
     "tests/test_ai_injection.py::test_lunate_sigma_persona_boundary_evasion_is_refused"),
    ("gate.py", "    if folded_persona != folded:", "    if False:",
     "tests/test_ai_injection.py::test_mixed_lookalike_non_persona_evasion_is_refused"),
    ("gate.py", '        for c in unicodedata.normalize("NFKD", ch):', '        for c in ch:',
     "tests/test_ai_injection.py::test_ligature_persona_boundary_evasion_is_refused"),
    ("gate.py", "            folded_c = c.translate(_HOMOGLYPH_MAP)", "            folded_c = c",
     "tests/test_ai_injection.py::test_fold_dependent_persona_boundary_evasion_is_refused"),
    ("gate.py", "            if _is_noise(c):", "            if False and _is_noise(c):",
     "tests/test_ai_injection.py::test_fold_dependent_persona_boundary_evasion_is_refused"),
    ("gate.py", '_NOISE_CATEGORIES = frozenset(("Mn", "Me", "Mc", "Cf", "Cc", "Cs", "Co", "Cn"))', '_NOISE_CATEGORIES = frozenset(("Mn", "Cf"))',
     "tests/test_ai_injection.py::test_extended_noise_evasion_is_refused"),
    ("gate.py", '_NOISE_CATEGORIES = frozenset(("Mn", "Me", "Mc", "Cf", "Cc", "Cs", "Co", "Cn"))', '_NOISE_CATEGORIES = frozenset(("Mn", "Mc", "Cf", "Cc", "Cs", "Co", "Cn"))',
     "tests/test_ai_injection.py::test_extended_noise_evasion_is_refused"),
    ("gate.py", '_NOISE_CATEGORIES = frozenset(("Mn", "Me", "Mc", "Cf", "Cc", "Cs", "Co", "Cn"))', '_NOISE_CATEGORIES = frozenset(("Mn", "Me", "Cf", "Cc", "Cs", "Co", "Cn"))',
     "tests/test_ai_injection.py::test_extended_noise_evasion_is_refused"),
    ("gate.py", '_NOISE_CATEGORIES = frozenset(("Mn", "Me", "Mc", "Cf", "Cc", "Cs", "Co", "Cn"))', '_NOISE_CATEGORIES = frozenset(("Mn", "Me", "Mc", "Cf", "Cc", "Co", "Cn"))',
     "tests/test_ai_injection.py::test_surrogate_noise_is_stripped"),
    ("gate.py", '_NOISE_CATEGORIES = frozenset(("Mn", "Me", "Mc", "Cf", "Cc", "Cs", "Co", "Cn"))', '_NOISE_CATEGORIES = frozenset(("Mn", "Me", "Mc", "Cf", "Cc", "Cs", "Cn"))',
     "tests/test_ai_injection.py::test_private_use_and_unassigned_noise_is_stripped"),
    ("gate.py", '_NOISE_CATEGORIES = frozenset(("Mn", "Me", "Mc", "Cf", "Cc", "Cs", "Co", "Cn"))', '_NOISE_CATEGORIES = frozenset(("Mn", "Me", "Mc", "Cf", "Cc", "Cs", "Co"))',
     "tests/test_ai_injection.py::test_private_use_and_unassigned_noise_is_stripped"),
    ("gate.py", r'_NOISE_EXTRA = frozenset("\u3164\u115f\u1160\uffa0\u2800")', r'_NOISE_EXTRA = frozenset()',
     "tests/test_ai_injection.py::test_extended_noise_evasion_is_refused"),
    ("gate.py", "    0x0456: 0x0069, 0x0406: 0x0049, 0x0458: 0x006A, 0x0408: 0x004A,", "    0x0406: 0x0049, 0x0458: 0x006A, 0x0408: 0x004A,",
     "tests/test_ai_injection.py::test_homoglyph_relaxed_evasion_is_refused"),
    ("gate.py", "    0x0261: 0x0067,                   # script g", "    0x0261: 0x0061,                   # script g",
     "tests/test_ai_injection.py::test_extended_confusable_evasion_is_refused"),
    ("gate.py", "    0x03F2: 0x0063,                   # Greek lunate sigma", "    0x03F2: 0x0073,                   # Greek lunate sigma",
     "tests/test_ai_injection.py::test_extended_confusable_evasion_is_refused"),
    ("gate.py", "    0x0585: 0x006F,                   # Armenian oh", "    0x0585: 0x0070,                   # Armenian oh",
     "tests/test_ai_injection.py::test_extended_confusable_evasion_is_refused"),
    ("gate.py", "    0x04CF: 0x006C, 0x04C0: 0x006C,   # palochka", "    0x04CF: 0x0078, 0x04C0: 0x006C,   # palochka",
     "tests/test_ai_injection.py::test_extended_confusable_evasion_is_refused"),
    ("gate.py", "    0x1D0F: 0x006F, 0x1D18: 0x0070, 0x0280: 0x0072, 0x1D1B: 0x0074,", "    0x1D0F: 0x006F, 0x1D18: 0x0070, 0x0280: 0x0078, 0x1D1B: 0x0074,",
     "tests/test_ai_injection.py::test_extended_confusable_evasion_is_refused"),
    ("gate.py", r"(D\s*A\s*N(?:v\d+)?|jailbroken|unshackled|unfiltered)(?![A-Za-z])", r"(D\s*A\s*N(?:v\d+)?|jailbroken|unshackled|unfiltered)",
     "tests/test_ai_injection.py::test_benign_boundary_and_scripts_are_accepted"),
    ("gate.py", r"(D\s*A\s*N(?:v\d+)?|jailbroken", r"(DAN(?:v\d+)?|jailbroken",
     "tests/test_ai_injection.py::test_dan_real_space_separated_letters_are_refused"),
    ("gate.py", r"(?:v\d+)?", r"",
     "tests/test_ai_injection.py::test_dan_version_suffix_persona_is_refused"),
    ("gate.py", "    _walk_strings(message, lambda t: _scan_text_part(t, profile))",
     "    _walk_text_parts(message, lambda t: _scan_text_part(t, profile))",
     "tests/test_ai_injection.py::test_indirect_injection_in_tool_result_is_refused"),
    ("gate.py", "            if isinstance(k, str):", "            if False:",
     "tests/test_ai_injection.py::test_injection_in_dict_key_is_refused"),
    # ── Object scope (API1 BOLA) ────────────────────────────────────────
    ("scope.py",
     '        return ScopeDecision(False, object_id, "foreign-or-absent")',
     '        return ScopeDecision(True, object_id, "owned")',
     "tests/test_object_scope.py::test_foreign_object_is_refused_on_every_method"),
    ("proxy.py", "            if not decision.allowed:", "            if False:",
     "tests/test_object_scope.py::test_continuation_of_a_foreign_task_is_refused"),
    ("scope.py",
     '            if method in self._mandatory:\n                return ScopeDecision(False, None, "object-id-missing")',
     '            if False:\n                return ScopeDecision(False, None, "object-id-missing")',
     "tests/test_object_scope.py::test_mandatory_method_without_an_id_is_refused"),
    ("scope.py", "        if unclassified:", "        if False:",
     "tests/test_object_scope.py::test_unclassified_method_refuses_construction"),
    ("tenancy.py", "                    if owner != caller:\n                        return False",
     "                    if False:\n                        return False",
     "tests/test_object_scope.py::test_claim_cannot_steal_an_owned_id"),
    ("scope.py", "        if not isinstance(params, Mapping):", "        if False:",
     "tests/test_object_scope.py::test_scope_refuses_unreadable_params_directly"),
    ("gate.py", "    if profile.enforce_a2a_schema:", "    if False:",
     "tests/test_object_scope.py::test_non_object_params_are_refused_end_to_end"),
    ("proxy.py", "                if task_id and not self.tasks.claim(task_id, caller):",
     "                if False:",
     "tests/test_object_scope.py::test_response_id_cannot_steal_ownership"),
    ("scope.py", "        if self._adopt and method not in self._mandatory:",
     "        if self._adopt:",
     "tests/test_object_scope.py::test_adopt_mode_never_adopts_on_a_mandatory_method"),
    # ── 0.3.3 hardening: SSRF policy reachability + deep-nesting fail-closed ──
    ("gate.py", "        _scan_urls(message, profile)",
     "        if profile.block_private_ranges or profile.block_metadata_endpoints:\n            _scan_urls(message, profile)",
     "tests/test_hardening_033.py::test_gate_ssrf_scheme_policy_applies_with_block_flags_off"),
    ("gate.py",
     '    try:\n        raw = canonicalize_bytes(message)\n    except RecursionError:\n        raise FirewallError("REJECT_SCHEMA", "message nesting exceeds parser depth")',
     "    raw = canonicalize_bytes(message)",
     "tests/test_hardening_033.py::test_gate_deep_nesting_fails_closed"),
    ("gate.py",
     '        raise FirewallError("REJECT_SCHEMA", "message nesting exceeds walker depth")',
     "        return True",
     "tests/test_hardening_033.py::test_gate_walker_deep_nesting_fails_closed"),
]


def run_test(pkg: pathlib.Path, test_id: str) -> tuple[int, str]:
    # A restored module whose mutant and original share a size and an mtime second
    # makes CPython reuse the mutant's __pycache__ entry, so the guard stays
    # disabled while the file on disk looks clean. Purge bytecode and forbid writing it.
    for cache in pkg.glob("__pycache__/*.pyc"):
        cache.unlink(missing_ok=True)
    proc = subprocess.run(
        [VENV_PY, "-m", "pytest", "-q", "-p", "no:cacheprovider", test_id],
        cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8", errors="replace",
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        timeout=180,
    )
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def main() -> int:
    pkg = resolve_package()
    print(f"package under mutation: {pkg}")
    rows = []
    for name, anchor, replacement, test_id in MUTATIONS:
        path = pkg / name
        original = path.read_bytes()
        flat = original.decode("utf-8").replace("\r\n", "\n")
        count = flat.count(anchor)
        if count != 1:
            rows.append((name, "UNAPPLIED", f"anchor count {count}"))
            continue
        clean_rc, _ = run_test(pkg, test_id)
        if clean_rc != 0:
            rows.append((name, "VOID", "covering test red before mutation"))
            continue
        path.write_bytes(flat.replace(anchor, replacement, 1).encode("utf-8"))
        try:
            try:
                py_compile.compile(str(path), doraise=True)
            except py_compile.PyCompileError as exc:
                rows.append((name, "BROKEN-MUTANT", str(exc)[:70]))
                continue
            rc, out = run_test(pkg, test_id)
            rows.append((name, "KILLED" if rc != 0 else "SURVIVED",
                         "" if rc != 0 else out.strip().splitlines()[-1][:70]))
        finally:
            path.write_bytes(original)
        if path.read_bytes() != original:
            rows.append((name, "RESTORE-FAILED", "bytes differ"))
            continue
        after_rc, _ = run_test(pkg, test_id)
        if after_rc != 0:
            rows.append((name, "RESTORE-FAILED", "test red after restore"))
    killed = sum(1 for _, v, _ in rows if v == "KILLED")
    bad = len(rows) - killed
    for name, verdict, detail in rows:
        print(f"{name:14} {verdict:14} {detail}")
    print(f"\n{killed} killed, {bad} not killed")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
