import pytest

from app.worker.jobs import run_scan
from tests import remfixtures as rf
from tests.helpers import patch_worker

API = "/api/v1"
URL = {"repository_url": "https://github.com/acme/demo"}


def scanned(client, monkeypatch, files=None, raws=None):
    patch_worker(monkeypatch, "e" * 40, rf.PLAN, raws=rf.RAWS if raws is None else raws,
                 files=rf.FILES if files is None else files)
    pid = client.post(f"{API}/projects", json=URL).json()["id"]
    sid = client.post(f"{API}/projects/{pid}/scans").json()["scan_id"]
    run_scan(sid)
    return pid, sid


def plans(client, sid, **body):
    r = client.post(f"{API}/scans/{sid}/remediation-plans", json={"budget": 100, **body})
    assert r.status_code == 201, r.text
    return {p["algorithm"]: p for p in r.json()["plans"]}


def names(plan):
    return sorted(a["package_name"] for a in plan["actions"])


def test_scan_builds_graph_and_candidates(client, monkeypatch):
    _, sid = scanned(client, monkeypatch)
    scan = client.get(f"{API}/scans/{sid}").json()
    assert scan["state"] == "complete" and scan["stage"] == "finalized"
    c = client.get(f"{API}/scans/{sid}/remediation-candidates").json()
    by = {(x["package_name"], x["target_version"]): x for x in c["candidates"]}
    assert len(by) == 8
    assert by[("lodash", "4.17.21")]["covered_findings"].__len__() == 2 and by[("lodash", "4.17.19")]["covered_findings"].__len__() == 1
    assert by[("minimist", "1.2.6")]["covered_findings"].__len__() == 2 and by[("minimist", "1.2.3")]["covered_findings"].__len__() == 1
    assert (by[("axios", "1.6.0")]["compatibility"], by[("axios", "1.6.0")]["effort_units"]) == ("conflict", 8)
    assert "outside '^0.21.0'" in by[("axios", "1.6.0")]["compatibility_evidence"]
    assert (by[("debug", "3.1.0")]["compatibility"], by[("debug", "3.1.0")]["effort_units"]) == ("major_review", 5)
    assert by[("semver", "5.7.2")]["compatibility"] == "constraint_consistent"  # range containing the installed version
    assert by[("minimist", "1.2.6")]["compatibility"] == "constraint_consistent" and by[("minimist", "1.2.6")]["directness"] == "transitive"
    assert all("build" not in x["compatibility_evidence"].lower() or "not a build or test" in x["compatibility_evidence"].lower() for x in c["candidates"])
    assert [f["package"] for f in c["no_fix_findings"]] == ["left-pad@1.3.0"]  # no fix known: no action invented
    assert not any(k[0] == "left-pad" for k in by)


def test_dependency_paths_on_finding_detail(client, monkeypatch):
    _, sid = scanned(client, monkeypatch)
    page = client.get(f"{API}/scans/{sid}/findings?q=minimist").json()["items"]
    paths = client.get(f"{API}/findings/{page[0]['id']}").json()["dependency_paths"]
    assert paths == [["mkdirp@1.0.0", "minimist@1.2.0"]]
    lod = client.get(f"{API}/scans/{sid}/findings?q=lodash").json()["items"][0]["id"]
    assert client.get(f"{API}/findings/{lod}").json()["dependency_paths"] == [["lodash@4.17.15"]]
    sv = client.get(f"{API}/scans/{sid}/findings?q=semver").json()["items"][0]["id"]
    assert client.get(f"{API}/findings/{sv}").json()["dependency_paths"] == [["foo@1.0.0", "semver@5.7.0"]]


def test_dependencies_endpoint_is_a_filtered_subgraph(client, monkeypatch):
    _, sid = scanned(client, monkeypatch)
    g = client.get(f"{API}/scans/{sid}/dependencies").json()
    kinds = [n["kind"] for n in g["nodes"]]
    assert kinds.count("package") == 10 and kinds.count("advisory") == 9
    assert g["total_packages"] == 10 and g["total_vulnerable_packages"] == 7 and g["truncated"] is False
    assert {(e["source"].split(":")[0], e["type"]) for e in g["edges"]} == {("pkg", "depends_on"), ("pkg", "affected_by")}
    q = client.get(f"{API}/scans/{sid}/dependencies?q=semver").json()
    assert sorted(n["name"] for n in q["nodes"] if n["kind"] == "package") == ["foo", "semver"]  # match + its ancestor
    small = client.get(f"{API}/scans/{sid}/dependencies?limit=3").json()
    assert sum(n["kind"] == "package" for n in small["nodes"]) == 3 and small["truncated"] is True
    full = client.get(f"{API}/scans/{sid}/dependencies?vulnerable_only=false&limit=500").json()
    assert sum(n["kind"] == "package" for n in full["nodes"]) == 10


def test_unlimited_budget_covers_every_fixable_finding(client, monkeypatch):
    _, sid = scanned(client, monkeypatch)
    p = plans(client, sid)
    assert set(p) == {"cpsat", "greedy", "finding_first"}
    c = p["cpsat"]
    assert c["solver_status"] == "OPTIMAL" and c["fallback"] is None
    assert (c["findings_covered"], c["findings_total"], c["total_effort"]) == (8, 9, 17)
    assert names(c) == ["axios", "debug", "lodash", "minimist", "node-fetch", "semver"]  # one update per package
    lod = next(a for a in c["actions"] if a["package_name"] == "lodash")
    assert lod["target_version"] == "4.17.21" and len(lod["covered_findings"]) == 2  # a bundle: one update, two findings
    assert c["risk_per_effort"] == round(c["risk_covered"] / 17, 2)
    assert c["scoring_model_version"] == "reposentry-heuristic@1.0.0" and c["limitations"]
    s = c["settings"]
    assert (s["seed"], s["workers"], s["risk_scale"], s["budget"]) == (1, 1, 10, 100) and s["effort_table"]["conflict"] == 8
    assert all(a["selection_reason"].startswith("Part of the optimal combination") for a in c["actions"])


def test_tight_budget_optimizer_is_never_worse_than_baselines(client, monkeypatch):
    _, sid = scanned(client, monkeypatch)
    p = plans(client, sid, budget=4)
    c = p["cpsat"]
    assert names(c) == ["lodash", "minimist", "node-fetch", "semver"] and c["total_effort"] == 4
    for algo in ("greedy", "finding_first"):
        assert p[algo]["risk_covered"] <= c["risk_covered"] and p[algo]["solver_status"] == "HEURISTIC"
        assert p[algo]["total_effort"] <= 4
    reasons = {e["label"].split()[0] + ":" + e["reason"] for e in c["excluded"] if e["kind"] == "action"}
    assert {"axios:over_budget", "debug:over_budget", "lodash:dominated", "minimist:dominated"} <= reasons
    nofix = [e for e in c["excluded"] if e["kind"] == "finding"]
    assert [e["reason"] for e in nofix] == ["no_fixed_version"]


def test_policy_excludes_non_consistent_updates(client, monkeypatch):
    _, sid = scanned(client, monkeypatch)
    c = plans(client, sid, only_constraint_consistent=True, algorithm="cpsat")["cpsat"]
    assert names(c) == ["lodash", "minimist", "node-fetch", "semver"] and c["total_effort"] == 4
    pol = {e["label"].split()[0]: e["detail"] for e in c["excluded"] if e["reason"] == "policy_excluded"}
    assert "'conflict'" in pol["axios"] and "'major_review'" in pol["debug"]
    assert {e["reason"] for e in c["excluded"] if e["kind"] == "finding" and "axios" in e["label"]} == {"no_eligible_candidate"}


def test_triaged_findings_do_not_count_toward_risk(client, monkeypatch):
    _, sid = scanned(client, monkeypatch)
    before = plans(client, sid, algorithm="cpsat")["cpsat"]
    fid = client.get(f"{API}/scans/{sid}/findings?q=CVE-2020-8203").json()["items"][0]["id"]
    client.patch(f"{API}/findings/{fid}/triage", json={"status": "accepted_risk"})
    after = plans(client, sid, algorithm="cpsat")["cpsat"]
    assert after["findings_total"] == before["findings_total"] - 1 and after["settings"]["findings_triaged_out"] == 1
    assert after["risk_covered"] < before["risk_covered"]
    lod = next(a for a in after["actions"] if a["package_name"] == "lodash")
    assert len(lod["covered_findings"]) == 1  # the accepted-risk finding is no longer counted


def test_plans_are_persisted_and_reproducible(client, monkeypatch):
    _, sid = scanned(client, monkeypatch)
    first = plans(client, sid, budget=4)
    got = client.get(f"{API}/remediation-plans/{first['cpsat']['id']}").json()
    assert got == first["cpsat"]
    again = plans(client, sid, budget=4)
    for algo in first:
        assert [a["action_id"] for a in again[algo]["actions"]] == [a["action_id"] for a in first[algo]["actions"]]
        assert again[algo]["risk_covered"] == first[algo]["risk_covered"]
    assert len(client.get(f"{API}/scans/{sid}/remediation-plans").json()["plans"]) == 6


def test_solver_failure_falls_back_to_greedy_and_says_so(client, monkeypatch):
    from app.optimizer.model import Solution
    _, sid = scanned(client, monkeypatch)
    monkeypatch.setattr("app.remediation.planner.solve_cpsat", lambda *a, **k: Solution([], "UNKNOWN", 5))
    c = plans(client, sid, budget=4, algorithm="cpsat")["cpsat"]
    assert c["solver_status"] == "UNKNOWN" and c["fallback"] == "greedy" and c["actions"]
    assert not any("optimal" in a["selection_reason"].lower() for a in c["actions"])


def test_feasible_status_is_not_called_optimal(client, monkeypatch):
    from app.optimizer.cpsat import solve_cpsat as real
    from app.optimizer.model import Solution
    _, sid = scanned(client, monkeypatch)
    def timed_out(p, *a, **k):
        s = real(p, *a, **k)
        return Solution(s.selected, "FEASIBLE", s.runtime_ms)
    monkeypatch.setattr("app.remediation.planner.solve_cpsat", timed_out)
    c = plans(client, sid, budget=4, algorithm="cpsat")["cpsat"]
    assert c["solver_status"] == "FEASIBLE" and all("not proven optimal" in a["selection_reason"] for a in c["actions"])


def test_validation_and_readiness(client, monkeypatch):
    _, sid = scanned(client, monkeypatch)
    for body in ({"budget": -1}, {"budget": 5000}, {"budget": 5, "algorithm": "magic"}, {"budget": 5, "time_limit_seconds": 0}, {}):
        r = client.post(f"{API}/scans/{sid}/remediation-plans", json=body)
        assert r.status_code == 422 and r.json()["error"]["code"] == "VALIDATION_ERROR"
    pid = client.post(f"{API}/projects", json={"repository_url": "https://github.com/acme/other"}).json()["id"]
    queued = client.post(f"{API}/projects/{pid}/scans").json()["scan_id"]
    r = client.post(f"{API}/scans/{queued}/remediation-plans", json={"budget": 5})
    assert r.status_code == 409 and r.json()["error"]["code"] == "SCAN_NOT_READY"
    assert client.get(f"{API}/remediation-plans/00000000-0000-0000-0000-000000000000").status_code == 404
    assert client.post(f"{API}/scans/00000000-0000-0000-0000-000000000000/remediation-plans", json={"budget": 1}).status_code == 404


def test_scan_without_dependency_findings_gives_empty_plans(client, monkeypatch):
    _, sid = scanned(client, monkeypatch, files={}, raws={})
    p = plans(client, sid)
    for plan in p.values():
        assert plan["actions"] == [] and plan["findings_total"] == 0 and plan["risk_per_effort"] is None
    assert p["cpsat"]["solver_status"] == "OPTIMAL"


def test_ecosystem_without_a_lockfile_parser_still_gets_candidates_with_unknown_compatibility(client, monkeypatch):
    go = {"results": [{"source": {"path": "/ws/go.mod", "type": "lockfile"}, "packages": [{
        "package": {"name": "golang.org/x/text", "version": "0.3.0", "ecosystem": "Go"},
        "vulnerabilities": [{"id": "GO-1", "aliases": ["CVE-2021-38561"], "summary": "bad", "severity": [{"type": "CVSS_V3", "score": rf.V74}],
                             "affected": [{"package": {"name": "golang.org/x/text", "ecosystem": "Go"},
                                           "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.3.7"}]}]}]}]}]}]}
    import json
    _, sid = scanned(client, monkeypatch, files={}, raws={"osv-scanner": json.dumps(go).encode()})
    [c] = client.get(f"{API}/scans/{sid}/remediation-candidates").json()["candidates"]
    assert (c["ecosystem"], c["compatibility"], c["update_class"], c["effort_units"]) == ("Go", "unknown", "patch", 2)
    assert plans(client, sid, only_constraint_consistent=True)["cpsat"]["actions"] == []  # unknown is never assumed safe


def test_deleting_a_project_removes_graph_actions_and_plans(client, monkeypatch):
    from sqlalchemy import func, select
    from sqlalchemy.orm import Session
    from app.db.session import engine
    from app.models import DependencyEdge, Package, PlanAction, RemediationAction, RemediationPlan
    pid, sid = scanned(client, monkeypatch)
    plans(client, sid, budget=4)
    assert client.delete(f"{API}/projects/{pid}?confirm=true").status_code == 204
    with Session(engine) as s:
        for model in (Package, DependencyEdge, RemediationAction, RemediationPlan, PlanAction):
            assert s.scalar(select(func.count()).select_from(model)) == 0, model.__name__
