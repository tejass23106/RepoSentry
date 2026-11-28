import pytest

from app.normalization.model import EvidenceItem, NormalizedFinding
from app.risk_engine.engine import KEV_FLOOR, MODEL_ID, band_for, score_finding


def finding(**kw):
    base = dict(category="dependency", title="t", description=None, severity="unknown", source_severity=None,
                scanner_name="osv-scanner", scanner_version=None, native_finding_id="n", dedup_key="k")
    return NormalizedFinding(**{**base, **kw})


def test_worked_example_with_weight_renormalization():
    f = finding(cvss_score=9.8, cvss_version="3.1", cve_id="CVE-2024-1", epss_probability=0.5, epss_date="2026-11-14",
                dependency_scope="prod", directness="direct", context_source="package-lock.json")
    score_finding(f)
    c = f.score_breakdown["components"]
    assert (c["impact"]["value"], c["threat"]["value"], c["context"]["value"]) == (98.0, 80, 75.0)
    assert not c["evidence"]["available"] and c["evidence"]["value"] is None and c["evidence"]["contribution"] is None
    assert round(sum(x["effective_weight"] for x in c.values()), 3) == 1.0
    assert f.score == 86.2 and f.score_band == "Critical" and f.scoring_model_version == MODEL_ID
    assert f.score_breakdown["flags"]["missing_components"] == ["evidence"]


def test_missing_data_is_not_zero_and_flagged():
    f = finding(cvss_score=7.5, cve_id="CVE-2024-2")
    score_finding(f)
    c = f.score_breakdown["components"]
    assert c["threat"]["value"] is None and c["threat"]["source"] == "EPSS not available"
    assert c["context"]["value"] is None and f.score_breakdown["flags"]["incomplete_context"] is True
    assert f.score == 75.0 and f.score_band == "High"  # only impact available -> renormalised to its own value


def test_kev_floor_is_explicit_and_does_not_replace_epss():
    f = finding(severity="low", severity_source="scanner", source_severity="LOW", cve_id="CVE-2024-3",
                kev_status=True, epss_probability=0.02, epss_date="2026-11-14")
    score_finding(f)
    assert f.score_breakdown["kev_floor_applied"] is True and f.score == KEV_FLOOR and f.score_band == "Critical"
    assert f.score_breakdown["components"]["threat"]["value"] == 25  # EPSS bucket kept as its own factor
    assert f.score_breakdown["raw_score"] < KEV_FLOOR


def test_kev_false_or_unknown_never_lowers_or_raises():
    a, b = finding(cvss_score=5.0, kev_status=False), finding(cvss_score=5.0, kev_status=None)
    score_finding(a), score_finding(b)
    assert a.score == b.score == 50.0 and not a.score_breakdown["kev_floor_applied"]


@pytest.mark.parametrize("p,bucket", [(0.001, 10), (0.01, 25), (0.049, 25), (0.05, 40), (0.2, 60), (0.5, 80), (0.99, 95), (1.0, 95)])
def test_epss_buckets(p, bucket):
    f = finding(cvss_score=5.0, cve_id="CVE-2024-4", epss_probability=p, epss_date="d")
    score_finding(f)
    assert f.score_breakdown["components"]["threat"]["value"] == bucket


def test_non_cve_finding_threat_not_applicable_and_category_default_labelled():
    f = finding(category="secret", severity="high", severity_source="category_default")
    score_finding(f)
    c = f.score_breakdown["components"]
    assert c["threat"]["source"] == "not a CVE finding" and "category default" in c["impact"]["source"]
    assert f.score == 75.0


def test_corroboration_raises_evidence_component():
    f = finding(severity="medium", confidence="high",
                evidence=[EvidenceItem(source="a"), EvidenceItem(source="b")])
    score_finding(f)
    assert f.score_breakdown["components"]["evidence"]["value"] == 100


def test_unscored_when_nothing_is_known():
    f = finding()
    score_finding(f)
    assert f.score is None and f.score_band == "Unscored"


def test_every_score_stores_its_mapping_tables():
    f = finding(cvss_score=4.0)
    score_finding(f)
    m = f.score_breakdown["mapping"]
    assert {"severity_impact", "epss_buckets_p_lt", "bands_min", "kev_floor"} <= set(m)
    assert f.score_breakdown["weights"] == {"impact": 0.35, "threat": 0.30, "context": 0.20, "evidence": 0.15}
    assert [band_for(x) for x in (100, 85, 84.9, 65, 64.9, 40, 39.9, 0)] == \
           ["Critical", "Critical", "High", "High", "Medium", "Medium", "Low", "Low"]
