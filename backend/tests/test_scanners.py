import json
import os

import pytest

from app.scanners.base import ProcResult, ScannerAdapter
from app.scanners.gitleaks import GitleaksAdapter
from app.scanners.osv import OsvAdapter
from app.scanners.semgrep import SemgrepAdapter
from app.scanners.trivy import TrivyAdapter


@pytest.fixture(autouse=True)
def installed(monkeypatch):
    monkeypatch.setattr(ScannerAdapter, "_installed", lambda self: True)


def fake_run(monkeypatch, stdout=b"", code=0, timed_out=False, truncated=False, report=None):
    def _run(argv, **kw):
        if "--version" in argv:
            return ProcResult(0, b"tool 9.9.9\n", False, False, 1)
        if report is not None and "--report-path" in argv:
            open(argv[argv.index("--report-path") + 1], "wb").write(report)
        return ProcResult(None if (timed_out or truncated) else code, stdout, timed_out, truncated, 7)
    monkeypatch.setattr("app.scanners.base.run_bounded", _run)


def test_semgrep_counts_results(monkeypatch):
    fake_run(monkeypatch, json.dumps({"results": [{}, {}], "errors": []}).encode())
    res = SemgrepAdapter().run("/src")
    assert res.status == "completed" and res.finding_count == 2 and res.version == "tool 9.9.9"


def test_osv_exit_1_means_vulns_found(monkeypatch):
    data = {"results": [{"packages": [{"vulnerabilities": [{}, {}, {}]}, {"vulnerabilities": [{}]}]}]}
    fake_run(monkeypatch, json.dumps(data).encode(), code=1)
    res = OsvAdapter().run("/src")
    assert res.status == "completed" and res.finding_count == 4


def test_osv_exit_128_is_skipped_not_failed(monkeypatch):
    fake_run(monkeypatch, b"", code=128)
    res = OsvAdapter().run("/src")
    assert res.status == "skipped" and res.error_code == "NO_SUPPORTED_LOCKFILES" and res.raw is None


def test_gitleaks_reads_report_file(monkeypatch):
    fake_run(monkeypatch, report=json.dumps([{"RuleID": "x"}]).encode())
    res = GitleaksAdapter().run("/src")
    assert res.status == "completed" and res.finding_count == 1


def test_gitleaks_missing_report_means_no_findings(monkeypatch):
    fake_run(monkeypatch)
    assert GitleaksAdapter().run("/src").finding_count == 0


def test_trivy_counts_misconfigurations(monkeypatch):
    data = {"Results": [{"Misconfigurations": [{}, {}]}, {"Target": "x"}]}
    fake_run(monkeypatch, json.dumps(data).encode())
    assert TrivyAdapter().run("/src").finding_count == 2


@pytest.mark.parametrize("kw,status,code", [
    ({"timed_out": True}, "timed_out", "TOOL_TIMEOUT"),
    ({"truncated": True}, "failed", "OUTPUT_LIMIT"),
    ({"code": 2, "stdout": b"{}"}, "failed", "TOOL_EXIT_NONZERO"),
    ({"stdout": b"not json"}, "failed", "PARSE_ERROR"),
])
def test_failure_modes(monkeypatch, kw, status, code):
    fake_run(monkeypatch, **kw)
    res = SemgrepAdapter().run("/src")
    assert res.status == status and res.error_code == code


def test_missing_executable_fails_cleanly(monkeypatch):
    monkeypatch.setattr(ScannerAdapter, "_installed", lambda self: False)
    res = TrivyAdapter().run("/src")
    assert res.status == "failed" and res.error_code == "TOOL_NOT_INSTALLED"


def test_argv_never_uses_shell_strings():
    for adapter in (SemgrepAdapter(), OsvAdapter(), GitleaksAdapter(), TrivyAdapter()):
        argv = adapter.build_argv("/src dir;rm", "/tmp/r.json")
        assert isinstance(argv, list) and "/src dir;rm" in argv and os.path.isabs(argv[0])
