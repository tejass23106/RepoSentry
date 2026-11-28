from pathlib import Path

from app.scanners.base import ScannerAdapter, ScannerExecutionResult


EMPTY = {"semgrep": b'{"results": []}', "osv-scanner": b'{"results": []}', "gitleaks": b"[]",
         "trivy": b'{"Results": []}'}


class FakeAdapter(ScannerAdapter):
    def __init__(self, name, status, count, raw=None, error=None):
        raw = raw if raw is not None else EMPTY.get(name, b"[]")
        self.name, self.executable = name, f"/fake/{name}"
        self._status, self._count, self._raw, self._error = status, count, raw, error

    def build_argv(self, target, report_path):
        return []

    def count_findings(self, data):
        return 0

    def run(self, target, cancel=None):
        raw = self._raw.replace(b"/ws/", target.encode() + b"/")  # fixtures use /ws as the scan root
        return ScannerExecutionResult(
            status=self._status, version="fake 1.0", duration_ms=5, finding_count=self._count, error_code=self._error,
            raw=raw if self._status == "completed" else None)


def patch_worker(monkeypatch, sha, plan, raws=None, workspace_calls=None, files=None):
    """Replace network/clone/scanners in the worker with fakes. plan: name -> (status, count)."""
    raws = raws or {}
    monkeypatch.setattr("app.worker.jobs.assert_public_host", lambda h: None)
    monkeypatch.setattr("app.worker.jobs.resolve_head", lambda url: ("main", sha))

    def fake_clone(url, commit, dest: Path, cancel=None):
        dest.mkdir(parents=True)
        (dest / "README.md").write_text("hello")
        for rel, content in (files or {}).items():
            (dest / rel).parent.mkdir(parents=True, exist_ok=True)
            (dest / rel).write_text(content)
        if workspace_calls is not None:
            workspace_calls.append(dest)
    monkeypatch.setattr("app.worker.jobs.clone_at_commit", fake_clone)
    errors = {"failed": "TOOL_EXIT_NONZERO", "timed_out": "TOOL_TIMEOUT", "skipped": "NO_SUPPORTED_LOCKFILES"}
    monkeypatch.setattr("app.worker.jobs.build_adapters", lambda: [
        FakeAdapter(n, st, c, raws.get(n), errors.get(st)) for n, (st, c) in plan.items()])
