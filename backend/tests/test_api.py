import pytest

from app.core.errors import AppError
from app.worker.jobs import assert_public_host, parse_ls_remote, run_scan

URL = {"repository_url": "https://github.com/pallets/flask"}
SHA = "a" * 40


def test_health(client):
    assert client.get("/api/v1/health").json() == {"status": "ok"}


def test_create_list_duplicate(client):
    r = client.post("/api/v1/projects", json=URL)
    assert r.status_code == 201 and r.json()["name"] == "pallets/flask"
    assert client.post("/api/v1/projects", json=URL).json()["error"]["code"] == "PROJECT_EXISTS"
    assert len(client.get("/api/v1/projects").json()) == 1


def test_invalid_url_uses_error_envelope(client):
    r = client.post("/api/v1/projects", json={"repository_url": "http://github.com/a/b"})
    err = r.json()["error"]
    assert r.status_code == 422 and err["code"] == "INVALID_REPOSITORY_URL" and err["request_id"]


def test_missing_field_is_validation_error(client):
    assert client.post("/api/v1/projects", json={}).json()["error"]["code"] == "VALIDATION_ERROR"


def test_scan_returns_202_immediately(client):
    pid = client.post("/api/v1/projects", json=URL).json()["id"]
    r = client.post(f"/api/v1/projects/{pid}/scans")
    assert r.status_code == 202 and r.json()["state"] == "queued"
    scan = client.get(f"/api/v1/scans/{r.json()['scan_id']}").json()
    assert scan["commit_sha"] is None and scan["stage"] == "queued"


def test_queue_failure_marks_scan_failed(client, monkeypatch):
    def boom(_):
        raise RuntimeError("redis down")
    monkeypatch.setattr("app.services.queue.enqueue_scan", boom)
    pid = client.post("/api/v1/projects", json=URL).json()["id"]
    r = client.post(f"/api/v1/projects/{pid}/scans")
    assert r.status_code == 503 and r.json()["error"]["code"] == "QUEUE_UNAVAILABLE"


def test_delete_needs_confirmation_and_cascades(client):
    pid = client.post("/api/v1/projects", json=URL).json()["id"]
    sid = client.post(f"/api/v1/projects/{pid}/scans").json()["scan_id"]
    assert client.delete(f"/api/v1/projects/{pid}").status_code == 400
    assert client.delete(f"/api/v1/projects/{pid}?confirm=true").status_code == 204
    assert client.get(f"/api/v1/projects/{pid}").status_code == 404
    assert client.get(f"/api/v1/scans/{sid}").status_code == 404


def test_worker_runs_scan_to_complete(client, monkeypatch):
    from tests.helpers import patch_worker
    pid = client.post("/api/v1/projects", json=URL).json()["id"]
    sid = client.post(f"/api/v1/projects/{pid}/scans").json()["scan_id"]
    patch_worker(monkeypatch, SHA, {"semgrep": ("completed", 3), "osv-scanner": ("skipped", None),
                                    "gitleaks": ("completed", 1), "trivy": ("completed", 0)})
    run_scan(sid)
    scan = client.get(f"/api/v1/scans/{sid}").json()
    assert scan["state"] == "complete" and scan["commit_sha"] == SHA and scan["branch"] == "main"
    assert {t["tool_name"]: t["status"] for t in scan["tools"]} == {
        "semgrep": "completed", "osv-scanner": "skipped", "gitleaks": "completed", "trivy": "completed"}
    assert client.get(f"/api/v1/projects/{pid}").json()["default_branch"] == "main"


def test_projects_endpoint_includes_scan_statistics(client, monkeypatch):
    from tests.helpers import patch_worker
    pid = client.post("/api/v1/projects", json={"repository_url": "https://github.com/pallets/click"}).json()["id"]
    proj = client.get(f"/api/v1/projects/{pid}").json()
    assert proj["latest_scan"] is None

    sid = client.post(f"/api/v1/projects/{pid}/scans").json()["scan_id"]
    patch_worker(monkeypatch, SHA, {"semgrep": ("completed", 3), "osv-scanner": ("skipped", None),
                                    "gitleaks": ("completed", 1), "trivy": ("completed", 0)})
    run_scan(sid)
    projs = client.get("/api/v1/projects").json()
    target = next(p for p in projs if p["id"] == pid)
    assert target["latest_scan"] is not None
    assert target["latest_scan"]["state"] == "complete"
    assert "severity_counts" in target["latest_scan"]
    assert "total_findings" in target["latest_scan"]
    assert isinstance(target["latest_scan"]["severity_counts"], dict)
    assert isinstance(target["latest_scan"]["total_findings"], int)


def test_worker_failure_is_sanitized(client, monkeypatch):
    pid = client.post("/api/v1/projects", json=URL).json()["id"]
    sid = client.post(f"/api/v1/projects/{pid}/scans").json()["scan_id"]
    monkeypatch.setattr("app.worker.jobs.assert_public_host", lambda h: None)

    def fail(url):
        raise AppError("REPOSITORY_UNAVAILABLE", "The repository is not reachable or is not public.", 502)
    monkeypatch.setattr("app.worker.jobs.resolve_head", fail)
    run_scan(sid)
    scan = client.get(f"/api/v1/scans/{sid}").json()
    assert scan["state"] == "failed" and scan["error_code"] == "REPOSITORY_UNAVAILABLE"


def test_parse_ls_remote():
    out = f"ref: refs/heads/main\tHEAD\n{SHA}\tHEAD\n"
    assert parse_ls_remote(out) == ("main", SHA)
    with pytest.raises(AppError):
        parse_ls_remote("garbage")


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.5", "169.254.169.254", "192.168.1.1"])
def test_blocks_private_addresses(monkeypatch, ip):
    monkeypatch.setattr("socket.getaddrinfo", lambda *a, **k: [(2, 1, 6, "", (ip, 443))])
    with pytest.raises(AppError) as exc:
        assert_public_host("github.com")
    assert exc.value.code == "HOST_BLOCKED"
