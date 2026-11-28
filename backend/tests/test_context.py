import json

from app.normalization import normalize
from app.normalization.context import apply_context, extract_npm_context
from tests import fixtures as fx


def test_npm_lock_context(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps(
        {"dependencies": {"lodash": "^4"}, "devDependencies": {"jest": "^29"}}))
    (tmp_path / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "x"},
        "node_modules/lodash": {"version": "4.17.15"},
        "node_modules/jest": {"version": "29.0.0", "dev": True},
        "node_modules/jest/node_modules/minimist": {"version": "1.2.0", "dev": True},
        "node_modules/@scope/dep": {"version": "2.0.0"}}}))
    ctx = extract_npm_context(tmp_path)
    assert ctx[("package-lock.json", "lodash", "4.17.15")] == ("prod", "direct")
    assert ctx[("package-lock.json", "jest", "29.0.0")] == ("dev", "direct")
    assert ctx[("package-lock.json", "minimist", "1.2.0")] == ("dev", "transitive")
    assert ctx[("package-lock.json", "@scope/dep", "2.0.0")] == ("prod", "transitive")


def test_apply_context_only_touches_matching_npm_findings(tmp_path):
    findings = normalize("osv-scanner", fx.OSV, None, fx.ROOT) + normalize("semgrep", fx.SEMGREP, None, fx.ROOT)
    apply_context(findings, {("package-lock.json", "lodash", "4.17.15"): ("prod", "direct")})
    dep = [f for f in findings if f.category == "dependency"]
    assert all((f.dependency_scope, f.directness, f.context_source) == ("prod", "direct", "package-lock.json") for f in dep)
    sast = next(f for f in findings if f.category == "sast")
    assert sast.dependency_scope is None and sast.directness is None  # no invented context


def test_bad_or_missing_lockfiles_are_ignored(tmp_path):
    (tmp_path / "package-lock.json").write_text("{not json")
    assert extract_npm_context(tmp_path) == {}
    assert extract_npm_context(tmp_path / "missing") == {}
