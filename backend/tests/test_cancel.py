import os
import stat
import sys
import time
import uuid

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.cancel import ScanCancelled
from app.core.config import settings
from app.core.proc import run_process
from app.db.session import engine
from app.models import Finding, Scan, ScanTool
from app.scanners.base import ScannerExecutionResult
from app.scanners.semgrep import SemgrepAdapter
from app.services.paths import workspace_dir
from app.services.workspace import clone_at_commit
from app.worker.jobs import run_scan
from tests.helpers import FakeAdapter, patch_worker
from tests.test_findings_api import API, PLAN

URL = {"repository_url": "https://github.com/acme/cancel-me"}


def new_scan(client):
    pid = client.post(f"{API}/projects", json=URL).json()["id"]
    return pid, client.post(f"{API}/projects/{pid}/scans").json()["scan_id"]


def script(tmp_path, body):
    p = tmp_path / "tool.sh"
    p.write_text("#!/bin/sh\n" + body)
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    return str(p)


def test_runner_kills_the_process_and_its_children_on_cancel(tmp_path):
    pidfile = tmp_path / "child.pid"
    code = f"import subprocess,time; p=subprocess.Popen(['sleep','60']); open({str(pidfile)!r},'w').write(str(p.pid)); time.sleep(60)"
    t = time.monotonic()
    calls = []
    res = run_process([sys.executable, "-c", code], timeout=30, env={"PATH": os.defpath}, max_output=1000,
                      cancel=lambda: (calls.append(1) or len(calls) >= 2), cancel_poll=0.1)
    assert res.cancelled and res.exit_code is None and not res.timed_out and time.monotonic() - t < 6
    pid = int(pidfile.read_text())
    for _ in range(40):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.05)
    else:
        pytest.fail("child process survived the cancel")


def test_adapter_reports_cancelled_and_stops_quickly(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "semgrep_bin", script(tmp_path, 'if [ "$1" = "--version" ]; then echo v1; else sleep 60; fi\n'))
    t = time.monotonic()
    res = SemgrepAdapter().run(str(tmp_path), cancel=lambda: True)
    assert res.status == "cancelled" and res.error_code == "CANCELLED" and res.raw is None and time.monotonic() - t < 6


def test_clone_stops_on_cancel(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "git_bin", script(tmp_path, "sleep 60\n"))
    t = time.monotonic()
    with pytest.raises(ScanCancelled):
        clone_at_commit("https://github.com/a/b", "a" * 40, tmp_path / "ws", cancel=lambda: True)
    assert time.monotonic() - t < 6


def test_cancelling_a_queued_scan_is_immediate_and_idempotent(client, monkeypatch):
    pid, sid = new_scan(client)
    r = client.post(f"{API}/scans/{sid}/cancel")
    assert r.status_code == 202 and r.json() == {"scan_id": sid, "state": "cancelled", "cancel_requested": True}
    assert client.post(f"{API}/scans/{sid}/cancel").json()["state"] == "cancelled"
    scan = client.get(f"{API}/scans/{sid}").json()
    assert scan["state"] == "cancelled" and scan["error_code"] == "CANCELLED" and scan["finished_at"] and scan["cancel_requested"] is True
    patch_worker(monkeypatch, "d" * 40, PLAN)
    run_scan(sid)  # the worker later picks the job up and must do nothing
    after = client.get(f"{API}/scans/{sid}").json()
    assert after["state"] == "cancelled" and after["tools"] == [] and after["commit_sha"] is None
    assert not workspace_dir(sid).exists()
    assert client.post(f"{API}/projects/{pid}/scans").status_code == 202  # no longer blocks the project


def test_cancel_errors(client, monkeypatch):
    assert client.post(f"{API}/scans/{uuid.uuid4()}/cancel").status_code == 404
    _, sid = new_scan(client)
    patch_worker(monkeypatch, "d" * 40, PLAN)
    run_scan(sid)
    r = client.post(f"{API}/scans/{sid}/cancel")
    assert r.status_code == 409 and r.json()["error"]["code"] == "SCAN_NOT_CANCELLABLE"
    assert client.get(f"{API}/scans/{sid}").json()["state"] == "complete"


class Trigger(FakeAdapter):
    """Completes, but asks the API to cancel the scan while it is running."""
    def __init__(self, client, sid, *a, **k):
        super().__init__(*a, **k)
        self.client, self.sid = client, sid

    def run(self, target, cancel=None):
        assert self.client.post(f"{API}/scans/{self.sid}/cancel").json()["state"] == "running"
        return super().run(target, cancel)


class Slow(FakeAdapter):
    """Behaves like a scanner that notices the cancel while it runs."""
    def __init__(self, client, sid, *a, **k):
        super().__init__(*a, **k)
        self.client, self.sid = client, sid

    def run(self, target, cancel=None):
        self.client.post(f"{API}/scans/{self.sid}/cancel")
        assert cancel() is True
        return ScannerExecutionResult(status="cancelled", error_code="CANCELLED", duration_ms=1)


def counts(sid):
    with Session(engine) as s:
        return (s.scalar(select(func.count()).select_from(Finding).where(Finding.scan_id == uuid.UUID(sid))),
                {t.tool_name: t.status for t in s.scalars(select(ScanTool).where(ScanTool.scan_id == uuid.UUID(sid)))})


def test_cancel_between_scanners_stops_before_the_next_one(client, monkeypatch):
    _, sid = new_scan(client)
    patch_worker(monkeypatch, "d" * 40, PLAN)
    monkeypatch.setattr("app.worker.jobs.build_adapters", lambda: [
        Trigger(client, sid, "semgrep", "completed", 0), FakeAdapter("osv-scanner", "completed", 0), FakeAdapter("gitleaks", "completed", 0)])
    run_scan(sid)
    scan = client.get(f"{API}/scans/{sid}").json()
    assert scan["state"] == "cancelled" and scan["error_code"] == "CANCELLED" and scan["sanitized_error"] == "Cancelled by user."
    n_findings, tools = counts(sid)
    assert tools == {"semgrep": "completed"} and n_findings == 0  # later scanners never started; no half-finished findings
    assert scan["finished_at"] and not workspace_dir(sid).exists()


def test_cancel_while_a_scanner_runs(client, monkeypatch):
    _, sid = new_scan(client)
    patch_worker(monkeypatch, "d" * 40, PLAN)
    monkeypatch.setattr("app.worker.jobs.build_adapters", lambda: [Slow(client, sid, "semgrep", "completed", 0), FakeAdapter("trivy", "completed", 0)])
    run_scan(sid)
    n_findings, tools = counts(sid)
    assert client.get(f"{API}/scans/{sid}").json()["state"] == "cancelled" and tools == {"semgrep": "cancelled"} and n_findings == 0
    assert client.get(f"{API}/scans/{sid}").json()["tool_coverage"]["semgrep"] == "cancelled"


def test_cancel_after_the_last_scanner_stops_at_the_stage_boundary(client, monkeypatch):
    _, sid = new_scan(client)
    patch_worker(monkeypatch, "d" * 40, PLAN, raws=None)
    monkeypatch.setattr("app.worker.jobs.build_adapters", lambda: [Trigger(client, sid, "semgrep", "completed", 0)])
    run_scan(sid)
    scan = client.get(f"{API}/scans/{sid}").json()
    assert scan["state"] == "cancelled" and scan["stage"] == "scanning" and counts(sid)[0] == 0


def test_cancelled_scans_do_not_block_and_cannot_plan(client, monkeypatch):
    pid, sid = new_scan(client)
    client.post(f"{API}/scans/{sid}/cancel")
    r = client.post(f"{API}/scans/{sid}/remediation-plans", json={"budget": 5})
    assert r.status_code == 409 and r.json()["error"]["code"] == "SCAN_NOT_READY"
    assert client.get(f"{API}/scans/{sid}/export?format=json").status_code == 200  # an empty record, not an error
