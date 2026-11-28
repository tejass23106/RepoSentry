from app.intelligence.enrich import enrich_findings
from tests import fixtures as fx
from tests.helpers import patch_worker
from tests.test_enrichment import FakeFetcher
from app.worker.jobs import run_scan

URL = {"repository_url": "https://github.com/pallets/flask"}
PLAN = {"semgrep": ("completed", 1), "osv-scanner": ("completed", 3), "gitleaks": ("completed", 1), "trivy": ("completed", 1)}
API = "/api/v1"


def scanned(client, monkeypatch, with_feeds=True, raws=None):
    patch_worker(monkeypatch, "c" * 40, PLAN, raws={**fx.raws(), **(raws or {})})
    if with_feeds:
        fetcher = FakeFetcher(epss=[("CVE-2021-23337", 0.5), ("CVE-2020-8203", 0.9)])
        monkeypatch.setattr("app.worker.jobs.enrich_findings", lambda db, findings: enrich_findings(db, findings, fetcher))
    pid = client.post(f"{API}/projects", json=URL).json()["id"]
    sid = client.post(f"{API}/projects/{pid}/scans").json()["scan_id"]
    run_scan(sid)
    return pid, sid


def titles(page):
    return [i["title"] for i in page["items"]]


def test_scan_persists_deduplicated_scored_findings(client, monkeypatch):
    _, sid = scanned(client, monkeypatch)
    scan = client.get(f"{API}/scans/{sid}").json()
    assert scan["state"] == "complete" and scan["stage"] == "finalized"
    assert scan["feed_info"]["kev"]["status"] == "ok" and scan["feed_info"]["epss"]["status"] == "ok"
    page = client.get(f"{API}/scans/{sid}/findings").json()
    assert page["total"] == 5  # 3 raw OSV rows -> 2 after dedup, plus semgrep, gitleaks, trivy
    assert all(i["score"] is not None and i["display_id"].startswith("RS-") and i["status"] == "open" for i in page["items"])


def test_default_sort_is_score_then_kev_then_severity(client, monkeypatch):
    _, sid = scanned(client, monkeypatch)
    items = client.get(f"{API}/scans/{sid}/findings").json()["items"]
    assert items[0]["cve_id"] == "CVE-2021-23337" and items[0]["kev_status"] is True
    scores = [i["score"] for i in items]
    assert scores == sorted(scores, reverse=True)


def test_filters(client, monkeypatch):
    _, sid = scanned(client, monkeypatch)
    f = lambda qs: client.get(f"{API}/scans/{sid}/findings?{qs}").json()  # noqa: E731
    assert f("category=dependency")["total"] == 2
    assert f("category=dependency&fix=available")["total"] == 2
    assert f("fix=none")["total"] == 3
    assert f("severity=medium")["total"] == 1
    assert f("severity=high&severity=medium")["total"] == 5
    assert f("scanner=gitleaks")["total"] == 1
    assert f("kev=true")["total"] == 1
    assert f("q=lodash")["total"] == 2 and f("q=CVE-2020-8203")["total"] == 1 and f("q=%25")["total"] == 0
    assert f("package=lodash")["total"] == 2
    assert f("band=Critical")["total"] >= 1
    assert f("status=resolved")["total"] == 0


def test_pagination_and_sort_options(client, monkeypatch):
    _, sid = scanned(client, monkeypatch)
    p1 = client.get(f"{API}/scans/{sid}/findings?limit=2&offset=0").json()
    p2 = client.get(f"{API}/scans/{sid}/findings?limit=2&offset=2").json()
    assert (p1["total"], len(p1["items"]), len(p2["items"])) == (5, 2, 2)
    assert not {i["id"] for i in p1["items"]} & {i["id"] for i in p2["items"]}
    by_title = titles(client.get(f"{API}/scans/{sid}/findings?sort=title").json())
    assert by_title == sorted(by_title, key=str.lower)


def test_invalid_query_params_use_error_envelope(client, monkeypatch):
    _, sid = scanned(client, monkeypatch)
    for qs in ("fix=maybe", "limit=0", "limit=1000", "sort=random"):
        r = client.get(f"{API}/scans/{sid}/findings?{qs}")
        assert r.status_code == 422 and r.json()["error"]["code"] == "VALIDATION_ERROR"
    assert client.get(f"{API}/scans/00000000-0000-0000-0000-000000000000/findings").status_code == 404


def test_summary(client, monkeypatch):
    _, sid = scanned(client, monkeypatch)
    s = client.get(f"{API}/scans/{sid}/findings/summary").json()
    assert s["total"] == 5 and s["open"] == 5 and s["kev"] == 1 and s["fix_available"] == 2
    assert s["by_category"] == {"dependency": 2, "sast": 1, "secret": 1, "iac": 1}
    assert s["critical_high"] == 4 and s["by_scanner"]["osv-scanner"] == 2


def test_finding_detail_shows_provenance_and_rationale(client, monkeypatch):
    _, sid = scanned(client, monkeypatch)
    row = next(i for i in client.get(f"{API}/scans/{sid}/findings?q=CVE-2021-23337").json()["items"])
    d = client.get(f"{API}/findings/{row['id']}").json()
    assert d["cvss_vector"].startswith("CVSS:3.1/") and d["cvss_score"] == 7.2 and d["fixed_version"] == "4.17.21"
    assert d["kev_status"] is True and d["kev_catalog_date"] == "2026-11-10" and d["epss_probability"] == 0.5
    assert d["reachability"] == "unknown" and d["confidence"] == "unknown"
    assert d["score_breakdown"]["kev_floor_applied"] is True and set(d["score_breakdown"]["components"]) == {"impact", "threat", "context", "evidence"}
    assert d["evidence"][0]["source"] == "osv-scanner" and d["evidence"][0]["source_url"].startswith("https://github.com/advisories/")
    assert d["scoring_model_version"] == "reposentry-heuristic@1.0.0" and d["feed_info"]["kev"]["status"] == "ok"
    assert client.get(f"{API}/findings/00000000-0000-0000-0000-000000000000").json()["error"]["code"] == "FINDING_NOT_FOUND"


def test_secret_finding_never_exposes_secret_material(client, monkeypatch):
    _, sid = scanned(client, monkeypatch)
    row = client.get(f"{API}/scans/{sid}/findings?category=secret").json()["items"][0]
    body = client.get(f"{API}/findings/{row['id']}").text
    assert "dev@example.com" not in body and "Author" not in body and "[REDACTED]" not in body.replace("redacted", "")


def test_triage_is_local_and_leaves_scanner_data_untouched(client, monkeypatch):
    _, sid = scanned(client, monkeypatch)
    row = client.get(f"{API}/scans/{sid}/findings?category=sast").json()["items"][0]
    before = client.get(f"{API}/findings/{row['id']}").json()
    r = client.patch(f"{API}/findings/{row['id']}/triage", json={"status": "accepted_risk", "note": "internal tool"})
    assert r.status_code == 200 and r.json()["status"] == "accepted_risk" and r.json()["triage_note"] == "internal tool"
    after = client.get(f"{API}/findings/{row['id']}").json()
    assert {k: v for k, v in after.items() if k not in ("status", "triage_note")} == \
           {k: v for k, v in before.items() if k not in ("status", "triage_note")}
    assert client.get(f"{API}/scans/{sid}/findings?status=accepted_risk").json()["total"] == 1
    assert client.get(f"{API}/scans/{sid}/findings?status=open").json()["total"] == 4
    assert client.get(f"{API}/scans/{sid}/findings/summary").json()["by_status"] == {"open": 4, "accepted_risk": 1}
    client.patch(f"{API}/findings/{row['id']}/triage", json={"status": "open"})  # reversible
    assert client.get(f"{API}/scans/{sid}/findings?status=open").json()["total"] == 5


def test_triage_rejects_unknown_status(client, monkeypatch):
    _, sid = scanned(client, monkeypatch)
    fid = client.get(f"{API}/scans/{sid}/findings").json()["items"][0]["id"]
    r = client.patch(f"{API}/findings/{fid}/triage", json={"status": "fixed-lol"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "INVALID_STATUS"


def test_feed_outage_is_visible_and_scores_still_exist(client, monkeypatch):
    _, sid = scanned(client, monkeypatch, with_feeds=False)  # live fetcher is patched to fail in conftest
    scan = client.get(f"{API}/scans/{sid}").json()
    assert scan["feed_info"]["kev"]["status"] == "unavailable" and scan["feed_info"]["epss"]["status"] == "unavailable"
    items = client.get(f"{API}/scans/{sid}/findings?category=dependency").json()["items"]
    assert all(i["kev_status"] is None and i["epss_probability"] is None and i["score"] is not None for i in items)


def test_normalization_failure_marks_the_tool_failed_and_scan_partial(client, monkeypatch):
    patch_worker(monkeypatch, "c" * 40, PLAN, raws={**fx.raws(), "osv-scanner": b'{"results": 5}'})
    pid = client.post(f"{API}/projects", json=URL).json()["id"]
    sid = client.post(f"{API}/projects/{pid}/scans").json()["scan_id"]
    run_scan(sid)
    scan = client.get(f"{API}/scans/{sid}").json()
    tool = next(t for t in scan["tools"] if t["tool_name"] == "osv-scanner")
    assert scan["state"] == "partial" and tool["status"] == "failed" and tool["error_code"] == "NORMALIZATION_ERROR"
    assert client.get(f"{API}/scans/{sid}/findings").json()["total"] == 3  # other scanners' findings survive


def test_deleting_a_project_removes_its_findings(client, monkeypatch):
    pid, sid = scanned(client, monkeypatch)
    fid = client.get(f"{API}/scans/{sid}/findings").json()["items"][0]["id"]
    assert client.delete(f"{API}/projects/{pid}?confirm=true").status_code == 204
    assert client.get(f"{API}/findings/{fid}").status_code == 404
