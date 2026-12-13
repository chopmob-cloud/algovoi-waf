"""The published metadata is a contract, and a green firewall suite does not check it.

A wheel can declare Apache-2.0 while shipping none of the licence text; a build
backend below the PEP 639 floor silently ignores ``license-files``; a README can
announce a vector count that no artefact produces any more.  None of those
failures is visible to a test that only exercises the gate.

These read the files beside them rather than installed metadata, so they run
from an extracted sdist as well as from a checkout.  The version and the test
total are *derived* from the artefacts, never listed, so the guard cannot rot
into a list of expected strings.

    python tests/test_packaging.py
"""

import hashlib
import importlib
import importlib.metadata
import importlib.util
import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]

# The estate's canonical, unmodified Apache-2.0 text.
APACHE2_SHA256 = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"
# setuptools understood PEP 639 from 77; below it `license-files` is ignored.
PEP639_SETUPTOOLS_FLOOR = (77,)


def _text(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def _declared_version() -> str:
    match = re.search(r'^version = "([^"]+)"', _text("pyproject.toml"), re.M)
    assert match, "pyproject.toml declares no version"
    return match.group(1)


def test_licence_is_spdx_and_the_text_ships() -> None:
    text = _text("pyproject.toml")
    assert 'license = "Apache-2.0"' in text, "licence must be an SPDX expression"
    assert 'license-files = ["LICENSE", "NOTICE"]' in text, "both licence files must be declared"
    assert "license = {text" not in text, "the deprecated table ships no licence text"
    assert "License :: OSI Approved" not in text, "a licence classifier contradicts the expression"
    digest = hashlib.sha256((ROOT / "LICENSE").read_bytes()).hexdigest()
    assert digest == APACHE2_SHA256, f"LICENSE is not the canonical Apache-2.0 text ({digest})"


def test_notice_names_the_package_and_the_copyright() -> None:
    lines = _text("NOTICE").splitlines()
    assert lines[0].strip() == "algovoi-waf", "NOTICE must name the distribution first"
    assert "Copyright 2026 AlgoVoi" in lines[1], "NOTICE must carry the attribution line"


def test_build_backend_understands_pep639() -> None:
    match = re.search(r'requires\s*=\s*\[\s*"setuptools>=([0-9.]+)"\s*\]', _text("pyproject.toml"))
    assert match, "the build backend must be pinned"
    floor = tuple(int(part) for part in match.group(1).split("."))
    assert floor >= PEP639_SETUPTOOLS_FLOOR, f"setuptools>={match.group(1)} ignores license-files"


def test_version_agrees_across_every_site() -> None:
    declared = _declared_version()
    assert importlib.import_module("algovoi_waf").__version__ == declared, \
        "module __version__ drifted from the manifest"
    assert f"**Version {declared}**" in _text("README.md"), "README announces a different version"
    try:
        installed = importlib.metadata.version("algovoi-waf")
    except importlib.metadata.PackageNotFoundError:
        return                      # a checkout with nothing installed: the two sites above still hold
    assert installed == declared, f"installed metadata says {installed}, manifest says {declared}"


def test_sdist_manifest_carries_the_suite_and_the_licence() -> None:
    manifest = _text("MANIFEST.in")
    for needle in ("include LICENSE", "include NOTICE", "include README.md",
                   "recursive-include tests *.py", "recursive-include conformance *.py *.json",
                   "recursive-include .well-known *.json"):
        assert needle in manifest, f"MANIFEST.in is missing: {needle}"
    for rel in ("tests", "conformance/algovoi_waf_v1/vectors.json",
                "conformance/algovoi_waf_v1/verify.py", "conformance/mutations.py",
                ".well-known/agent-card.json", "LICENSE", "NOTICE", "README.md"):
        assert (ROOT / rel).exists(), f"the sdist would ship a manifest entry with no file: {rel}"


def test_readme_vector_counts_are_re_derivable() -> None:
    vectors = json.loads(_text("conformance/algovoi_waf_v1/vectors.json"))["vectors"]
    count = len(vectors)
    readme = _text("README.md")
    assert f"{count} accept/reject vectors" in readme, "README vector count is stale"
    # verify.py reports one check per vector plus the meta check.
    assert f"{count + 1}/{count + 1}" in readme, "README check count is stale"


def test_readme_lists_every_test_file() -> None:
    readme = _text("README.md")
    files = sorted(path.name for path in (ROOT / "tests").glob("test_*.py"))
    assert files, "no test files found"
    for name in files:
        assert name in readme, f"README omits {name}"


def _count_tests(path: pathlib.Path) -> int:
    """Count what pytest would collect in one module.

    pytest collects top-level ``test_*`` callables and the ``test_*`` methods of
    ``Test*`` classes (its default ``python_classes``), multiplying each by its
    parametrize marks.  Counting only the top level under-reports a class-based
    suite to zero, so both forms are walked here and the derived README figures
    keep matching what the runner actually collects.
    """
    spec = importlib.util.spec_from_file_location(f"_count_{path.stem}", path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    def _cases(fn) -> int:
        cases = 1
        # Stacked parametrize marks multiply: pytest collects one case per
        # combination, so the derived README figures must count cases, not
        # callables.
        for mark in getattr(fn, "pytestmark", []):
            if getattr(mark, "name", None) == "parametrize" and len(mark.args) > 1:
                cases *= len(list(mark.args[1]))
        return cases

    total = 0
    for name, value in vars(module).items():
        if name.startswith("test_") and callable(value):
            total += _cases(value)
        elif isinstance(value, type) and name.startswith("Test"):
            for attr_name, attr in vars(value).items():
                if attr_name.startswith("test_") and callable(attr):
                    total += _cases(attr)
    return total


def _count_substrate_tests() -> int:
    """How many tests the portable gate deselects: the substrate-marked set.

    Derived rather than listed, so adding a marked test makes a stale README red
    instead of quietly wrong.  The mark is read from the imported callable when
    pytest is present; in script mode the decorator is the identity function, so
    the source is read instead.
    """
    marked = 0
    for path in sorted((ROOT / "tests").glob("test_*.py")):
        spec = importlib.util.spec_from_file_location(f"_mark_{path.stem}", path)
        assert spec is not None and spec.loader is not None, f"cannot load {path}"
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        for name, value in vars(module).items():
            if name.startswith("test_") and callable(value):
                marks = getattr(value, "pytestmark", [])
                if any(getattr(m, "name", None) == "substrate" for m in marks):
                    marked += 1
    if marked == 0:
        for path in sorted((ROOT / "tests").glob("test_*.py")):
            marked += len(re.findall(r"@_substrate_required\s*\ndef test_",
                                     path.read_text(encoding="utf-8")))
    return marked


def test_readme_test_total_matches_the_suite() -> None:
    readme = _text("README.md")
    total = sum(_count_tests(path) for path in sorted((ROOT / "tests").glob("test_*.py")))
    assert f"{total} tests" in readme, f"README test total is not {total}"
    # Every published count is derived, including the two suite splits: the
    # deselected figure is the marked set and the pair must add back to the total.
    marked = _count_substrate_tests()
    portable = total - marked
    assert f"{portable} passed, {marked} deselected" in readme, \
        f"README portable split is not {portable} passed, {marked} deselected"
    assert f"# {marked} passed" in readme, "README substrate-only count is stale"
    assert f"{total} passed, 0 skipped" in readme, "README full-suite proof row is stale"


def test_readme_per_file_counts_match_the_suite() -> None:
    readme = _text("README.md")
    for path in sorted((ROOT / "tests").glob("test_*.py")):
        row = re.search(r"\|\s*`tests/" + re.escape(path.name) + r"`\s*\|\s*(\d+)\s*\|", readme)
        assert row, f"README has no count row for {path.name}"
        actual = _count_tests(path)
        assert int(row.group(1)) == actual, \
            f"README says {row.group(1)} tests for {path.name}, the suite has {actual}"


def test_readme_mutation_count_matches_the_matrix() -> None:
    """The published mutation figure must be re-derivable, and every row must bite.

    A matrix whose anchor no longer matches, or whose covering test was renamed,
    reports UNAPPLIED/VOID and quietly stops proving anything.  Checking the anchors
    and the test names here makes that rot a red test rather than a silent pass.
    """
    path = ROOT / "conformance" / "mutations.py"
    spec = importlib.util.spec_from_file_location("_waf_mutations", path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    rows = module.MUTATIONS
    assert rows, "the mutation matrix is empty"
    assert f"{len(rows)} planted mutations" in _text("README.md"), \
        f"README mutation count is not {len(rows)}"
    # Check the anchors against the package the suite actually imports.  An extracted
    # sdist hides its own algovoi_waf/ so the wheel is what gets tested; reading the
    # sibling directory there would check a tree nobody installs.
    pkg_spec = importlib.util.find_spec("algovoi_waf")
    assert pkg_spec is not None and pkg_spec.origin, "algovoi_waf is not importable"
    pkg_root = pathlib.Path(pkg_spec.origin).resolve().parent
    for name, anchor, _replacement, test_id in rows:
        module_path = pkg_root / name
        assert module_path.exists(), f"matrix names a missing module: {name}"
        source = module_path.read_text(encoding="utf-8").replace("\r\n", "\n")
        assert source.count(anchor) == 1, \
            f"matrix anchor for {name} matches {source.count(anchor)} times, expected 1"
        file_, _, func = test_id.partition("::")
        assert (ROOT / file_).exists(), f"matrix names a missing test file: {file_}"
        assert func and f"def {func}(" in (ROOT / file_).read_text(encoding="utf-8"), \
            f"matrix names a test that does not exist: {test_id}"


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"ok {name}")
