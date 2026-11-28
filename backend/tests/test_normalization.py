import pytest

from app.correlation.dedup import deduplicate
from app.intelligence.cvss import base_score_v3, cvss_version, severity_from_score
from app.normalization import normalize
from app.normalization.common import display_id
from app.normalization.osv import make_purl, pick_fixed
from tests import fixtures as fx


@pytest.mark.parametrize("vector,score", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H", 7.4),
    ("CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
])
def test_cvss_v3_reference_scores(vector, score):
    assert base_score_v3(vector) == score


@pytest.mark.parametrize("bad", [None, "", "junk", "CVSS:3.1/AV:N", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"])
def test_cvss_rejects_unscorable_vectors(bad):
    assert base_score_v3(bad) is None


def test_cvss_helpers():
    assert cvss_version("CVSS:3.1/AV:N") == "3.1" and cvss_version("CVSS:4.0/AV:N") == "4.0" and cvss_version(None) is None
    assert [severity_from_score(s) for s in (9.8, 7.0, 4.0, 0.1, 0)] == ["critical", "high", "medium", "low", "info"]


def test_osv_normalization_and_dedup():
    raw = normalize("osv-scanner", fx.OSV, "osv-scanner 2.0.0", fx.ROOT)
    assert len(raw) == 3
    a = next(f for f in raw if f.osv_id == "GHSA-p6mc-m468-83gw")
    assert (a.category, a.cve_id, a.package_purl, a.installed_version) == ("dependency", "CVE-2020-8203", "pkg:npm/lodash@4.17.15", "4.17.15")
    assert a.cvss_score == 7.4 and a.cvss_version == "3.1" and a.severity == "high" and a.severity_source == "cvss"
    assert a.fixed_version == "4.17.19" and a.manifest_path == "package-lock.json" and a.cwe_ids == ["CWE-1321"]
    assert a.confidence == "unknown" and a.reachability == "unknown"
    merged = deduplicate(raw)
    assert len(merged) == 2
    m = next(f for f in merged if f.cve_id == "CVE-2020-8203")
    assert len(m.evidence) == 2 and m.source_metadata["osv_ids"] == ["GHSA-p6mc-m468-83gw", "OSV-2020-1"]
    assert m.source_metadata["merged_sources"][0]["native_finding_id"] == "OSV-2020-1"


def test_dedup_keeps_distinct_findings_and_is_deterministic():
    a = deduplicate(normalize("osv-scanner", fx.OSV, None, fx.ROOT))
    b = deduplicate(list(reversed(normalize("osv-scanner", fx.OSV, None, fx.ROOT))))
    assert [f.display_id if hasattr(f, "display_id") else display_id(f.dedup_key) for f in a] == \
           [display_id(f.dedup_key) for f in b]
    assert display_id("x") == display_id("x") and display_id("x") != display_id("y")


def test_semgrep_normalization():
    [f] = normalize("semgrep", fx.SEMGREP, "1.100.0", fx.ROOT)
    assert (f.category, f.file_path, f.line_start, f.severity, f.source_severity) == ("sast", "app.py", 3, "medium", "WARNING")
    assert f.cwe_ids == ["CWE-95"] and f.confidence == "high" and f.evidence[0].rule_id.endswith("eval-detected")
    assert "/ws" not in (f.file_path or "") and f.evidence[0].location == "app.py:3"


def test_semgrep_requires_login_snippet_is_dropped():
    data = {"results": [{"check_id": "r", "path": "a.py", "start": {"line": 1}, "end": {"line": 1},
                         "extra": {"message": "m", "severity": "ERROR", "lines": "requires login", "metadata": {}}}]}
    [f] = normalize("semgrep", data, None, "")
    assert f.evidence[0].snippet is None and f.severity == "high" and f.confidence == "unknown"


def test_gitleaks_normalization_drops_personal_data_and_labels_default_severity():
    [f] = normalize("gitleaks", fx.GITLEAKS, "8.21.2", fx.ROOT)
    assert f.category == "secret" and f.severity == "high" and f.severity_source == "category_default"
    assert f.source_severity is None and f.file_path == "deploy.py" and f.native_finding_id == "abc123:deploy.py:github-pat:1"
    assert not {"Email", "Author", "Message", "Secret", "Match"} & set(f.source_metadata)
    assert f.source_metadata["Commit"] == "abc123"


def test_trivy_normalization_ignores_passing_checks():
    found = normalize("trivy", fx.TRIVY, "0.58.0", fx.ROOT)
    assert len(found) == 1
    f = found[0]
    assert (f.category, f.severity, f.file_path, f.line_start, f.native_finding_id) == ("iac", "high", "Dockerfile", 2, "AVD-DS-0002")
    assert f.evidence[0].snippet == "USER root"


def test_normalizers_tolerate_empty_and_unknown_fields():
    assert normalize("osv-scanner", {"results": None}, None, "") == []
    assert normalize("trivy", {}, None, "") == []
    assert normalize("gitleaks", {}, None, "") == []


def test_purl_construction():
    assert make_purl("npm", "@scope/pkg", "1.0.0") == "pkg:npm/%40scope/pkg@1.0.0"
    assert make_purl("PyPI", "Django_Rest", "3.0") == "pkg:pypi/django-rest@3.0"
    assert make_purl("Maven", "org.x:lib", "1") == "pkg:maven/org.x/lib@1"
    assert make_purl("Unknown", "x", "1") is None


def test_pick_fixed_uses_range_containing_installed_version():
    ranges = [("0", "1.2.5"), ("2.0.0", "2.1.1")]
    assert pick_fixed(ranges, "1.0.0") == "1.2.5" and pick_fixed(ranges, "2.0.5") == "2.1.1"
    assert pick_fixed([("0", None)], "1.0") is None
    assert pick_fixed(ranges, "garbage") is None  # ambiguous: no guess
