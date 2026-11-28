import io
import json
import time

import pytest
from pypdf import PdfReader

from app.services.pdf_report import T
from tests import remfixtures as rf
from tests.helpers import patch_worker
from tests.test_findings_api import API, scanned
from tests.test_remediation_api import plans
from tests.test_remediation_api import scanned as rem_scanned
from app.worker.jobs import run_scan

TOKEN = "ghp_" + "Zx9Qk2mVb7LpR4tYw8NcZ3dFh6JsA1eUo5Gi"


def pdf(client, sid):
    r = client.get(f"{API}/scans/{sid}/export?format=pdf")
    assert r.status_code == 200, r.text
    assert r.headers["content-type"] == "application/pdf" and r.content.startswith(b"%PDF")
    reader = PdfReader(io.BytesIO(r.content))
    text = " ".join(" ".join(p.extract_text().split()) for p in reader.pages)
    return r, reader, text


def test_report_has_the_required_content(client, monkeypatch):
    _, sid = scanned(client, monkeypatch)
    r, reader, text = pdf(client, sid)
    assert 'filename="pallets-flask-cccccc' in r.headers["content-disposition"] and r.headers["content-disposition"].endswith('-report.pdf"')
    for must in ("RepoSentry assessment report", "https://github.com/pallets/flask", "c" * 40, "reposentry-heuristic@1.0.0", "Scanner coverage",
                 "semgrep", "osv-scanner", "gitleaks", "trivy", "Threat intelligence feeds", "CISA KEV: ok", "catalog 2026-11-10",
                 "N/A means the value was not available", "Top findings by priority", "Command Injection in lodash", "CVE-2021-23337",
                 "Finding details", "KEV override applied", "Limitations", "Priority scores are a heuristic", "advisory"):
        assert must in text, must
    assert 1 <= len(reader.pages) <= 8
    assert reader.metadata.title.startswith("RepoSentry report")


def test_report_has_no_secret_material_and_shows_markup_as_text(client, monkeypatch):
    leaky = {"results": [{"check_id": "r", "path": "/ws/a.py", "start": {"line": 1}, "end": {"line": 1},
                          "extra": {"message": f'<b>bold</b> & <i>x</i> token="{TOKEN}"', "severity": "ERROR", "lines": f'k = "{TOKEN}"', "metadata": {}}}]}
    gl = [{"RuleID": "github-pat", "Description": "PAT", "File": "/ws/d.py", "StartLine": 1, "EndLine": 1, "Secret": TOKEN, "Match": TOKEN,
           "Fingerprint": "c:d.py:github-pat:1", "Email": "dev@example.com"}]
    _, sid = scanned(client, monkeypatch, raws={"semgrep": json.dumps(leaky).encode(), "gitleaks": json.dumps(gl).encode()})
    r, _, text = pdf(client, sid)
    assert TOKEN not in text and "dev@example.com" not in text and TOKEN.encode() not in r.content
    assert "<b>bold</b> & <i>x</i>" in text  # literal text: stored data never becomes PDF markup


def test_odd_characters_do_not_break_the_report(client, monkeypatch):
    odd = {"results": [{"check_id": "r", "path": "/ws/\u65e5\u672c.py", "start": {"line": 1}, "end": {"line": 1},
                        "extra": {"message": "caf\u00e9 \u2192 \u65e5\u672c\u8a9e \x00\x07 " + "x" * 3000, "severity": "ERROR", "lines": "\u2603", "metadata": {}}}]}
    _, sid = scanned(client, monkeypatch, raws={"semgrep": json.dumps(odd).encode()})
    _, _, text = pdf(client, sid)
    assert "caf\u00e9" in text and "->" in text


def test_t_helper():
    assert T("<script>&") == "&lt;script&gt;&amp;" and T(None) == "" and T("a" * 50, 10).endswith("...") and T("\u2192\x00") == "-&gt;"


def test_report_for_an_empty_scan_does_not_imply_safety(client, monkeypatch):
    _, sid = rem_scanned(client, monkeypatch, files={}, raws={})
    _, _, text = pdf(client, sid)
    assert "No findings were reported" in text and "not proof the repository is secure" in text


def test_partial_and_cancelled_scans_say_so(client, monkeypatch):
    patch_worker(monkeypatch, "c" * 40, {"semgrep": ("failed", None), "osv-scanner": ("completed", 0), "gitleaks": ("completed", 0), "trivy": ("completed", 0)})
    pid = client.post(f"{API}/projects", json={"repository_url": "https://github.com/acme/p"}).json()["id"]
    sid = client.post(f"{API}/projects/{pid}/scans").json()["scan_id"]
    run_scan(sid)
    _, _, text = pdf(client, sid)
    assert "Partial scan" in text and "semgrep" in text and "NOT covered" in text
    pid2 = client.post(f"{API}/projects", json={"repository_url": "https://github.com/acme/q"}).json()["id"]
    sid2 = client.post(f"{API}/projects/{pid2}/scans").json()["scan_id"]
    client.post(f"{API}/scans/{sid2}/cancel")
    _, _, text2 = pdf(client, sid2)
    assert "This scan cancelled" in text2 and "Cancelled by user" in text2


def test_report_includes_remediation_and_honest_solver_wording(client, monkeypatch):
    _, sid = rem_scanned(client, monkeypatch)
    plans(client, sid, budget=4)
    _, _, text = pdf(client, sid)
    for must in ("Remediation", "Candidate updates", "lodash", "4.17.15 -> 4.17.21", "constraint consistent", "conflict",
                 "Most recent plan per algorithm", "Optimizer (CP-SAT)", "Optimal", "Heuristic (no optimality claim)",
                 "does not prove an update is compatible", "relative heuristics"):
        assert must in text, must
    assert "best" not in text.lower().replace("by risk per effort", "")


def test_large_scans_are_capped_and_fast(client, monkeypatch):
    many = {"results": [{"check_id": f"rule-{i}", "path": f"/ws/f{i}.py", "start": {"line": i + 1}, "end": {"line": i + 1},
                         "extra": {"message": f"Finding number {i}", "severity": "WARNING", "lines": "x", "metadata": {}}} for i in range(300)]}
    _, sid = scanned(client, monkeypatch, raws={"semgrep": json.dumps(many).encode()})
    t = time.monotonic()
    _, reader, text = pdf(client, sid)
    assert "showing 40 of 304" in text and "Finding details (top 15)" in text
    assert len(reader.pages) < 25 and time.monotonic() - t < 15
