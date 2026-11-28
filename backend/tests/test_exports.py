import csv
import io
import json

import pytest

from app.services.exports import CSV_COLUMNS, csv_cell, safe_filename
from tests import fixtures as fx
from tests import remfixtures as rf
from tests.test_findings_api import API, scanned
from tests.test_remediation_api import plans
from tests.test_remediation_api import scanned as rem_scanned

TOKEN = "ghp_" + "Zx9Qk2mVb7LpR4tYw8NcZ3dFh6JsA1eUo5Gi"


def get(client, sid, fmt):
    r = client.get(f"{API}/scans/{sid}/export?format={fmt}")
    assert r.status_code == 200, r.text
    return r


def test_json_bundle_is_a_reproducibility_record(client, monkeypatch):
    _, sid = scanned(client, monkeypatch)
    r = get(client, sid, "json")
    assert r.headers["content-type"].startswith("application/json") and "attachment" in r.headers["content-disposition"]
    d = r.json()
    assert d["export"]["generator"].startswith("RepoSentry") and d["export"]["generated_at"]
    assert d["scan"]["commit_sha"] == "c" * 40 and d["scan"]["model_version"] == "reposentry-heuristic@1.0.0"
    assert d["scan"]["feed_info"]["kev"]["status"] == "ok" and d["scan"]["tool_coverage"]["semgrep"] == "completed"
    assert {t["name"] for t in d["tools"]} == {"semgrep", "osv-scanner", "gitleaks", "trivy"} and d["limitations"]
    assert len(d["findings"]) == 5
    f = next(x for x in d["findings"] if x["cve_id"] == "CVE-2021-23337")
    assert f["kev_status"] is True and f["score_breakdown"]["components"] and f["evidence"] and f["reachability"] == "unknown"
    assert d["findings"][0]["score"] >= d["findings"][-1]["score"]


def test_json_bundle_includes_candidates_with_finding_ids(client, monkeypatch):
    _, sid = rem_scanned(client, monkeypatch)
    d = get(client, sid, "json").json()
    assert len(d["remediation_candidates"]) == 8
    lod = next(c for c in d["remediation_candidates"] if c["package"] == "lodash" and c["target_version"] == "4.17.21")
    assert len(lod["covered_findings"]) == 2 and all(i.startswith("RS-") for i in lod["covered_findings"])
    shown = {f["display_id"] for f in d["findings"]}
    assert set(lod["covered_findings"]) <= shown


def test_csv_export(client, monkeypatch):
    _, sid = scanned(client, monkeypatch)
    r = get(client, sid, "csv")
    assert r.headers["content-type"].startswith("text/csv")
    rows = list(csv.DictReader(io.StringIO(r.text)))
    assert len(rows) == 5 and list(rows[0])[: len(CSV_COLUMNS)] == CSV_COLUMNS
    assert {"commit_sha", "scan_id", "exported_at"} <= set(rows[0]) and rows[0]["commit_sha"] == "c" * 40
    kev = {x["cve_id"]: x["kev_status"] for x in rows if x["cve_id"]}
    assert kev == {"CVE-2021-23337": "true", "CVE-2020-8203": "false"}
    assert [x["kev_status"] for x in rows if not x["cve_id"]] == ["", "", ""]  # unknown stays blank, not "false"


def test_csv_neutralises_formula_injection(client, monkeypatch):
    evil = {"results": [{"check_id": "r", "path": "/ws/=cmd.py", "start": {"line": 1}, "end": {"line": 1},
                         "extra": {"message": '=HYPERLINK("http://evil","x")', "severity": "ERROR", "lines": "x", "metadata": {}}}]}
    _, sid = scanned(client, monkeypatch, raws={"semgrep": json.dumps(evil).encode()})
    rows = list(csv.DictReader(io.StringIO(get(client, sid, "csv").text)))
    sast = next(x for x in rows if x["category"] == "sast")
    assert sast["title"].startswith("'=") and sast["file_path"].startswith("'=")
    assert csv_cell("+1") == "'+1" and csv_cell("-2") == "'-2" and csv_cell("@x") == "'@x" and csv_cell("\tx") == "'\tx"
    assert csv_cell("normal") == "normal" and csv_cell(5) == 5 and csv_cell(None) is None


def sarif_ok(d, commit):
    assert d["version"] == "2.1.0" and d["$schema"].endswith("sarif-2.1.0.json") and d["runs"]
    for run in d["runs"]:
        rules = run["tool"]["driver"]["rules"]
        assert run["tool"]["driver"]["name"] and run["versionControlProvenance"][0]["revisionId"] == commit
        for res in run["results"]:
            assert res["level"] in ("none", "note", "warning", "error") and res["message"]["text"]
            assert rules[res["ruleIndex"]]["id"] == res["ruleId"]
            assert res["partialFingerprints"]["reposentry/displayId/v1"].startswith("RS-")
            if "rank" in res:
                assert 0 <= res["rank"] <= 100
            for loc in res.get("locations", []):
                uri = loc["physicalLocation"]["artifactLocation"]["uri"]
                assert not uri.startswith("/") and ".." not in uri.split("/")
                if "region" in loc["physicalLocation"]:
                    assert isinstance(loc["physicalLocation"]["region"]["startLine"], int)


def test_sarif_export_keeps_rules_and_locations(client, monkeypatch):
    _, sid = scanned(client, monkeypatch)
    r = get(client, sid, "sarif")
    assert r.headers["content-type"].startswith("application/sarif+json")
    d = r.json()
    sarif_ok(d, "c" * 40)
    runs = {run["tool"]["driver"]["name"]: run for run in d["runs"]}
    assert set(runs) == {"semgrep", "osv-scanner", "gitleaks", "trivy"}
    sg = runs["semgrep"]["results"][0]
    assert sg["ruleId"].endswith("eval-detected") and sg["level"] == "warning"
    assert sg["locations"][0]["physicalLocation"] == {"artifactLocation": {"uri": "app.py", "uriBaseId": "%SRCROOT%"},
                                                      "region": {"startLine": 3, "endLine": 3}}
    assert runs["trivy"]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 2
    dep = next(x for x in runs["osv-scanner"]["results"] if x["properties"]["cveId"] == "CVE-2021-23337")
    assert dep["level"] == "error" and dep["properties"]["kevListed"] is True and dep["properties"]["fixedVersion"] == "4.17.21"
    assert dep["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "package-lock.json"
    assert "region" not in dep["locations"][0]["physicalLocation"]
    assert dep["properties"]["packagePurl"] == "pkg:npm/lodash@4.17.15"


def test_sarif_marks_triaged_findings_as_suppressed(client, monkeypatch):
    _, sid = scanned(client, monkeypatch)
    fid = client.get(f"{API}/scans/{sid}/findings?category=sast").json()["items"][0]["id"]
    client.patch(f"{API}/findings/{fid}/triage", json={"status": "false_positive", "note": "test only"})
    res = get(client, sid, "sarif").json()
    sg = next(r for run in res["runs"] for r in run["results"] if r["properties"]["category"] == "sast")
    assert sg["suppressions"] == [{"kind": "external", "status": "accepted", "justification": "test only"}]
    others = [r for run in res["runs"] for r in run["results"] if r["properties"]["category"] != "sast"]
    assert all("suppressions" not in r for r in others)


def test_no_export_contains_secret_material(client, monkeypatch):
    leaky_sg = {"results": [{"check_id": "r", "path": "/ws/a.py", "start": {"line": 1}, "end": {"line": 1},
                             "extra": {"message": f'Hardcoded token = "{TOKEN}"', "severity": "ERROR",
                                       "lines": f'token = "{TOKEN}"', "metadata": {}}}]}
    leaky_gl = [{"RuleID": "github-pat", "Description": "GitHub PAT", "File": "/ws/d.py", "StartLine": 1, "EndLine": 1,
                 "Secret": TOKEN, "Match": f"x={TOKEN}", "Line": f"x={TOKEN}", "Fingerprint": "c:d.py:github-pat:1",
                 "Email": "dev@example.com", "Author": "Dev Eloper"}]
    _, sid = scanned(client, monkeypatch, raws={"semgrep": json.dumps(leaky_sg).encode(), "gitleaks": json.dumps(leaky_gl).encode()})
    for fmt in ("json", "csv", "sarif"):
        body = get(client, sid, fmt).text
        assert TOKEN not in body and "dev@example.com" not in body and "Dev Eloper" not in body, fmt
    for row in client.get(f"{API}/scans/{sid}/findings").json()["items"]:
        assert TOKEN not in client.get(f"{API}/findings/{row['id']}").text


def test_plan_exports(client, monkeypatch):
    _, sid = rem_scanned(client, monkeypatch)
    plan = plans(client, sid, budget=4)["cpsat"]
    j = client.get(f"{API}/remediation-plans/{plan['id']}/export?format=json").json()
    assert j["commit_sha"] == "e" * 40 and j["plan"]["id"] == plan["id"] and j["plan"]["settings"]["seed"] == 1
    assert j["plan"]["solver_status"] == "OPTIMAL" and j["plan"]["limitations"]
    c = client.get(f"{API}/remediation-plans/{plan['id']}/export?format=csv")
    rows = list(csv.DictReader(io.StringIO(c.text)))
    assert len(rows) == plan["action_count"] == 4 and {r["plan_algorithm"] for r in rows} == {"cpsat"}
    lod = next(r for r in rows if r["package"] == "lodash")
    assert lod["target_version"] == "4.17.21" and len(lod["covered_findings"].split(";")) == 2
    assert client.get(f"{API}/remediation-plans/{plan['id']}/export?format=sarif").status_code == 422


def test_export_errors_and_filenames(client, monkeypatch):
    _, sid = scanned(client, monkeypatch)
    assert client.get(f"{API}/scans/{sid}/export?format=xml").status_code == 422
    assert client.get(f"{API}/scans/00000000-0000-0000-0000-000000000000/export").status_code == 404
    cd = get(client, sid, "sarif").headers["content-disposition"]
    assert 'filename="pallets-flask-cccccc' in cd and "/" not in cd.split("filename=")[1].strip('"')
    pid = client.post(f"{API}/projects", json={"repository_url": "https://github.com/acme/queued"}).json()["id"]
    queued = client.post(f"{API}/projects/{pid}/scans").json()["scan_id"]
    r = client.get(f"{API}/scans/{queued}/export")
    assert r.status_code == 409 and r.json()["error"]["code"] == "SCAN_NOT_READY"
    assert get(client, sid, "json").json()["scan"]["id"] == sid  # default format is json


def test_safe_filename():
    name = safe_filename("a/b", "../../etc/passwd", ext="json")
    assert name.endswith(".json") and "/" not in name and ".." not in name
    assert safe_filename("", ext="csv") == "export.csv"
    assert '"' not in safe_filename('x"y\r\nz', ext="csv") and len(safe_filename("a" * 500, ext="csv")) <= 104
