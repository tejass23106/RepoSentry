import json

import pytest

from app.services.pipeline import final_state
from app.services.paths import artifact_dir, workspace_dir
from app.worker.jobs import run_scan
from tests.helpers import patch_worker

URL = {"repository_url": "https://github.com/pallets/flask"}
SHA = "b" * 40
AWS = "AKIAIOSFODNN7EXAMPLE"


@pytest.mark.parametrize("statuses,expected", [
    (["completed", "completed"], "complete"),
    (["completed", "skipped"], "complete"),
    (["completed", "failed"], "partial"),
    (["timed_out", "completed"], "partial"),
    (["failed", "timed_out"], "failed"),
])
def test_final_state(statuses, expected):
    assert final_state(statuses) == expected


def _scan(client, url=URL):
    pid = client.post("/api/v1/projects", json=url).json()["id"]
    return pid, client.post(f"/api/v1/projects/{pid}/scans").json()["scan_id"]


def test_one_failure_keeps_other_results_and_is_partial(client, monkeypatch):
    patch_worker(monkeypatch, SHA, {"semgrep": ("failed", None), "osv-scanner": ("completed", 2),
                                    "gitleaks": ("completed", 0), "trivy": ("completed", 1)})
    _, sid = _scan(client)
    run_scan(sid)
    scan = client.get(f"/api/v1/scans/{sid}").json()
    tools = {t["tool_name"]: t for t in scan["tools"]}
    assert scan["state"] == "partial"
    assert tools["semgrep"]["status"] == "failed" and tools["semgrep"]["sanitized_error"]
    assert tools["osv-scanner"]["finding_count"] == 2 and tools["trivy"]["finding_count"] == 1
    assert scan["tool_coverage"]["semgrep"] == "failed"


def test_all_tools_failing_is_failed(client, monkeypatch):
    patch_worker(monkeypatch, SHA, {"semgrep": ("failed", None), "trivy": ("timed_out", None)})
    _, sid = _scan(client)
    run_scan(sid)
    assert client.get(f"/api/v1/scans/{sid}").json()["state"] == "failed"


def test_artifacts_are_redacted_before_persistence(client, monkeypatch):
    raw = json.dumps([{"RuleID": "aws-access-token", "Secret": AWS, "Match": AWS, "File": "a.py"}]).encode()
    patch_worker(monkeypatch, SHA, {"gitleaks": ("completed", 1)}, raws={"gitleaks": raw})
    _, sid = _scan(client)
    run_scan(sid)
    stored = (artifact_dir(sid) / "gitleaks.json").read_text()
    assert AWS not in stored and "aws-access-token" in stored


def test_workspace_removed_on_success_and_failure(client, monkeypatch):
    calls = []
    patch_worker(monkeypatch, SHA, {"semgrep": ("completed", 0)}, workspace_calls=calls)
    _, sid = _scan(client)
    run_scan(sid)
    assert calls and not workspace_dir(sid).exists()

    def boom(*a, **k):
        raise RuntimeError("scanner crashed")
    monkeypatch.setattr("app.worker.jobs.run_scanners", boom)
    _, sid2 = _scan(client, {"repository_url": "https://github.com/pallets/click"})
    monkeypatch.setattr("app.worker.jobs.clone_at_commit", lambda u, c, d, cancel=None: d.mkdir(parents=True))
    run_scan(sid2)
    scan = client.get(f"/api/v1/scans/{sid2}").json()
    assert scan["state"] == "failed" and scan["error_code"] == "INTERNAL_ERROR"
    assert not workspace_dir(sid2).exists()


def test_commit_stays_pinned_when_clone_fails(client, monkeypatch):
    from app.core.errors import AppError
    patch_worker(monkeypatch, SHA, {"semgrep": ("completed", 0)})

    def fail(*a, **k):
        raise AppError("CLONE_FAILED", "The repository could not be downloaded.", 502)
    monkeypatch.setattr("app.worker.jobs.clone_at_commit", fail)
    _, sid = _scan(client)
    run_scan(sid)
    scan = client.get(f"/api/v1/scans/{sid}").json()
    assert scan["state"] == "failed" and scan["commit_sha"] == SHA and scan["error_code"] == "CLONE_FAILED"


def test_project_delete_removes_artifacts(client, monkeypatch):
    patch_worker(monkeypatch, SHA, {"semgrep": ("completed", 0)})
    pid, sid = _scan(client)
    run_scan(sid)
    assert artifact_dir(sid).exists()
    assert client.delete(f"/api/v1/projects/{pid}?confirm=true").status_code == 204
    assert not artifact_dir(sid).exists()


def test_failed_and_timed_out_scanners_say_what_they_probably_need(client, monkeypatch):
    patch_worker(monkeypatch, SHA, {"semgrep": ("timed_out", None), "osv-scanner": ("failed", None), "gitleaks": ("failed", None), "trivy": ("completed", 0)})
    _, sid = _scan(client)
    run_scan(sid)
    tools = {t["tool_name"]: t["sanitized_error"] for t in client.get(f"/api/v1/scans/{sid}").json()["tools"]}
    assert "RS_SEMGREP_CONFIG" in tools["semgrep"] and "exceeded its time limit" in tools["semgrep"]
    assert "api.osv.dev" in tools["osv-scanner"] and tools["osv-scanner"].startswith("The scanner exited with an error.")
    assert tools["gitleaks"] == "The scanner exited with an error."  # no invented advice where none is known
    assert tools["trivy"] is None
