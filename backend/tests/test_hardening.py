import json
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.logging import JsonFormatter
from app.db.session import engine
from app.main import app
from app.models import Scan
from app.services.recovery import recover_stale_scans
from app.worker.jobs import run_scan
from tests.helpers import patch_worker
from tests.test_findings_api import API, PLAN, scanned

TOKEN = "ghp_" + "Zx9Qk2mVb7LpR4tYw8NcZ3dFh6JsA1eUo5Gi"


def project(client, name):
    return client.post(f"{API}/projects", json={"repository_url": f"https://github.com/acme/{name}"}).json()["id"]


def test_security_headers_on_success_and_error_responses(client):
    for r in (client.get(f"{API}/health"), client.get(f"{API}/projects/not-a-uuid"), client.get(f"{API}/nope")):
        assert r.headers["x-content-type-options"] == "nosniff" and r.headers["x-frame-options"] == "DENY"
        assert r.headers["referrer-policy"] == "no-referrer" and r.headers["cache-control"] == "no-store"
        assert "default-src 'none'" in r.headers["content-security-policy"] and r.headers["x-request-id"]


def test_unexpected_errors_do_not_leak_internals(monkeypatch):
    @app.get("/api/v1/_boom")
    def boom():
        raise RuntimeError("secret connection string postgresql://u:p@host/db")
    with TestClient(app, raise_server_exceptions=False) as c:
        r = c.get("/api/v1/_boom")
    assert r.status_code == 500 and r.json()["error"]["code"] == "INTERNAL_ERROR"
    assert "postgresql" not in r.text and "Traceback" not in r.text and r.json()["error"]["request_id"]


def test_readiness_reports_components_without_details(client, monkeypatch):
    monkeypatch.setattr("app.api.health._redis_ping", lambda: None)
    r = client.get(f"{API}/health/ready")
    assert r.status_code == 200 and r.json() == {"status": "ready", "components": {"database": "ok", "queue": "ok"}}

    def down():
        raise ConnectionError("redis://:hunter2@10.0.0.5:6379 refused")
    monkeypatch.setattr("app.api.health._redis_ping", down)
    r = client.get(f"{API}/health/ready")
    assert r.status_code == 503 and r.json()["components"] == {"database": "ok", "queue": "unavailable"}
    assert "hunter2" not in r.text and "10.0.0.5" not in r.text


def test_idempotency_key_prevents_duplicate_jobs(client):
    pid = project(client, "idem")
    h = {"Idempotency-Key": "retry-123"}
    a = client.post(f"{API}/projects/{pid}/scans", headers=h)
    b = client.post(f"{API}/projects/{pid}/scans", headers=h)
    assert a.status_code == b.status_code == 202 and a.json()["scan_id"] == b.json()["scan_id"]
    assert b.headers["idempotent-replay"] == "true" and "idempotent-replay" not in a.headers
    with Session(engine) as s:
        assert s.query(Scan).count() == 1
    for bad in ("has space", "x" * 101, "semi;colon"):
        r = client.post(f"{API}/projects/{pid}/scans", headers={"Idempotency-Key": bad})
        assert r.status_code == 422 and r.json()["error"]["code"] == "INVALID_IDEMPOTENCY_KEY"


def test_one_active_scan_per_project_then_free_again(client, monkeypatch):
    pid = project(client, "busy")
    first = client.post(f"{API}/projects/{pid}/scans").json()["scan_id"]
    r = client.post(f"{API}/projects/{pid}/scans")
    assert r.status_code == 409 and r.json()["error"]["code"] == "SCAN_IN_PROGRESS"
    patch_worker(monkeypatch, "d" * 40, PLAN)
    run_scan(first)
    assert client.post(f"{API}/projects/{pid}/scans").status_code == 202


def test_concurrent_scan_limit(client):
    ids = [project(client, f"p{i}") for i in range(4)]
    assert [client.post(f"{API}/projects/{i}/scans").status_code for i in ids] == [202, 202, 202, 429]
    r = client.post(f"{API}/projects/{ids[3]}/scans")
    assert r.json()["error"]["code"] == "SCAN_LIMIT_REACHED"


def test_stale_scans_are_recovered_and_stop_blocking(client):
    pid = project(client, "crashy")
    sid = client.post(f"{API}/projects/{pid}/scans").json()["scan_id"]
    old = datetime.now(timezone.utc) - timedelta(hours=2)
    with Session(engine) as s:
        scan = s.get(Scan, __import__("uuid").UUID(sid))
        scan.state, scan.created_at = "running", old
        s.commit()
    assert client.post(f"{API}/projects/{pid}/scans").status_code == 202  # stale 'running' no longer blocks
    with Session(engine) as s:
        assert recover_stale_scans(s) == 1
        scans = {str(x.id): x for x in s.query(Scan)}
        assert scans[sid].state == "failed" and scans[sid].error_code == "WORKER_INTERRUPTED" and scans[sid].finished_at
        fresh = [x for k, x in scans.items() if k != sid][0]
        assert fresh.state == "queued"  # recent scans are left alone
        fresh.created_at = old
        s.commit()
        assert recover_stale_scans(s) == 1 and s.get(Scan, fresh.id).error_code == "QUEUE_TIMEOUT"
    assert client.get(f"{API}/scans/{sid}").json()["sanitized_error"] == "The worker stopped before this scan finished."


def test_log_formatter_scrubs_secrets():
    rec = logging.LogRecord("reposentry", logging.INFO, __file__, 1, f"found {TOKEN}", None, None)
    rec.fields = {"detail": f'password = "hunter2hunter2" {TOKEN}', "count": 3}
    out = json.loads(JsonFormatter().format(rec))
    assert TOKEN not in json.dumps(out) and "hunter2hunter2" not in json.dumps(out) and out["count"] == 3


def test_scans_emit_structured_logs_without_secrets(client, monkeypatch, caplog):
    caplog.set_level(logging.INFO, logger="reposentry")
    _, sid = scanned(client, monkeypatch)
    events = [(r.getMessage(), r.fields) for r in caplog.records if r.name == "reposentry"]
    stages = [f["stage"] for m, f in events if m == "scan_stage"]
    assert stages == ["scanning", "normalization", "enrichment", "prioritization", "remediation"]  # "finalized" is logged by scan_finished
    assert {f["tool"] for m, f in events if m == "scanner_finished"} == {"semgrep", "osv-scanner", "gitleaks", "trivy"}
    done = next(f for m, f in events if m == "scan_finished")
    assert done["state"] == "complete" and done["scan_id"] == sid and done["elapsed_ms"] >= 0
    assert all(f.get("scan_id") == sid for m, f in events)
    for r in caplog.records:
        assert TOKEN not in JsonFormatter().format(r)


def test_hostile_text_is_returned_as_inert_json_data(client, monkeypatch):
    payload = '<img src=x onerror=alert(1)>'
    evil = {"results": [{"check_id": "r<script>", "path": '/ws/"><script>alert(1)</script>.py', "start": {"line": 1}, "end": {"line": 1},
                         "extra": {"message": payload, "severity": "ERROR", "lines": "<svg onload=alert(1)>", "metadata": {}}}]}
    _, sid = scanned(client, monkeypatch, raws={"semgrep": json.dumps(evil).encode()})
    r = client.get(f"{API}/scans/{sid}/findings?category=sast")
    assert r.headers["content-type"].startswith("application/json") and r.headers["x-content-type-options"] == "nosniff"
    item = r.json()["items"][0]
    assert item["title"] == payload and "<script>" in item["file_path"]  # stored verbatim; encoding happens at render time
    detail = client.get(f"{API}/findings/{item['id']}").json()
    assert detail["evidence"][0]["redacted_snippet"] == "<svg onload=alert(1)>"


def test_frontend_never_renders_raw_html():
    src = Path(__file__).resolve().parents[2] / "frontend" / "src"
    if not src.is_dir():
        pytest.skip("frontend sources not present")
    banned = ("dangerouslySetInnerHTML", "innerHTML", "outerHTML", "document.write", "eval(", "new Function(")
    hits = [f"{p.name}: {b}" for p in src.rglob("*.ts*") if p.suffix in (".ts", ".tsx") for b in banned
            if b in p.read_text() and "test" not in p.name]
    assert hits == []
    # untrusted URLs are only rendered when they are https
    drawer = (src / "components" / "FindingDrawer.tsx").read_text()
    assert "https:" in drawer and 'rel="noreferrer noopener"' in drawer
