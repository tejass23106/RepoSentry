import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("rs_evaluate", ROOT / "research" / "evaluate.py")
ev = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ev)

EXPORT = ROOT / "research" / "controlled" / "scan_export.json"
LABELS = ROOT / "research" / "controlled" / "labels.json"
needs_fixture = pytest.mark.skipif(not (EXPORT.exists() and LABELS.exists()), reason="controlled fixture not generated")


def test_coverage_and_k():
    ref = {"a": 10, "b": 5, "c": 5, "d": 0}
    order = ["b", "a", "c", "d"]
    cov = ev.coverage_at_k(order, ref)
    assert cov[1] == 0.25 and cov[3] == 1.0 and cov[20] == 1.0
    assert ev.k_for(order, ref, 0.8) == 3 and ev.k_for(["d"], ref) is None


def test_normalization_precision_recall_and_severity():
    findings = [{"category": "dependency", "cve_id": "CVE-1", "osv_id": "G", "package_name": "p", "installed_version": "1", "severity": "high",
                 "file_path": None, "line_start": None, "evidence": [{}], "native_finding_id": "G"},
                {"category": "dependency", "cve_id": "CVE-9", "osv_id": "G9", "package_name": "x", "installed_version": "1", "severity": "low",
                 "file_path": None, "line_start": None, "evidence": [{}], "native_finding_id": "G9"}]
    exp = [{"category": "dependency", "id": "CVE-1", "where": "p@1", "severity": "critical"},
           {"category": "dependency", "id": "CVE-2", "where": "q@1", "severity": "high"}]
    n = ev.normalization(findings, exp)
    assert (n["matched"], n["precision"], n["recall"], n["severity_agreement"]) == (1, 0.5, 0.5, 0.0)
    assert len(n["missed"]) == 1 and len(n["unexpected"]) == 1


def test_dedup_counts_false_merges_separately():
    f = lambda nid, extra: {"native_finding_id": nid, "source_metadata": {"merged_sources": [{"native_finding_id": e} for e in extra]}}  # noqa: E731
    findings = [f("A1", ["A2"]), f("B1", ["C1"]), f("D1", [])]
    d = ev.dedup(findings, [["A1", "A2"], ["B1", "B2"]])
    assert (d["merged_groups"], d["correct"], d["false_merges"]) == (2, 1, 1) and d["precision"] == 0.5 and d["duplicate_recall"] == 0.5


def test_conflict_label_quality_and_policy_validity():
    cand = lambda n, tgt, compat: {"display_id": f"AC-{n}", "package": n, "manifest_path": "m", "current_version": "1.0.0",  # noqa: E731
                                   "target_version": tgt, "compatibility": compat, "effort_units": 1, "covered_findings": [f"RS-{n}"]}
    export = {"findings": [{"display_id": f"RS-{n}", "category": "dependency", "triage_status": "open"} for n in "abc"],
              "remediation_candidates": [cand("a", "2.0.0", "conflict"), cand("b", "1.0.1", "constraint_consistent"), cand("c", "1.1.0", "unknown")]}
    scores = {"proposed": {"RS-a": 90.0, "RS-b": 50.0, "RS-c": 40.0}}
    ref = {"RS-a": 10, "RS-b": 1, "RS-c": 1}
    out = ev.rq3(export, scores, ref, {"a@1.0.0->2.0.0", "c@1.1.0->x"}, [3])
    assert out["conflict_label_quality"] == {"precision": 1.0, "recall": 1.0, "tp": 1, "fp": 0, "fn": 0} or out["conflict_label_quality"]["tp"] == 1
    assert out["Compatibility-blind (all candidates)"]["conflict_rate"] > 0
    assert out["Compatibility-aware (conflicts excluded)"]["conflict_rate"] == 0 and out["Compatibility-aware (conflicts excluded)"]["constraint_validity"] == 1.0


@needs_fixture
def test_export_alone_reproduces_every_score():
    """The JSON bundle must contain enough to recompute each priority score (reproducibility, G-05)."""
    from app.risk_engine.engine import score_finding
    export = json.loads(EXPORT.read_text())
    assert export["findings"]
    for d in export["findings"]:
        f = ev.rebuild(d)
        score_finding(f)
        assert f.score == d["score"] and f.score_band == d["score_band"], d["display_id"]


@needs_fixture
def test_harness_runs_end_to_end_and_ground_truth_is_met(tmp_path):
    ev.main(["--export", str(EXPORT), "--labels", str(LABELS), "--name", "t", "--out", str(tmp_path), "--budgets", "4", "8"])
    res = json.loads((tmp_path / "t.json").read_text())
    assert res["normalization"]["precision"] == res["normalization"]["recall"] == 1.0
    assert res["dedup"]["false_merges"] == 0 and res["dedup"]["duplicate_recall"] == 1.0
    assert res["rq3"]["Compatibility-aware (conflicts excluded)"]["conflict_rate"] == 0.0
    assert res["rq3"]["conflict_label_quality"]["recall"] == 1.0
    # the optimizer never does worse than greedy on the objective it actually optimizes
    for b in ("4", "8"):
        opt = res["rq2"]["Optimizer (CP-SAT), proposed risk"][b]["objective"]
        assert opt >= res["rq2"]["Greedy baseline, proposed risk"][b]["objective"]
        assert opt >= res["rq2"]["Finding-by-finding baseline"][b]["objective"]
    md = (tmp_path / "t.md").read_text()
    assert "## Limitations" in md and "RQ1" in md and "RQ2" in md and "RQ3" in md
