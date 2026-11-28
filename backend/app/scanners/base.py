"""Scanner adapter contract (PRD 10.2): argument arrays, fixed executables, timeouts, bounded output,
process-group termination. User-controlled strings never reach a shell."""
from __future__ import annotations

import json
import os
import signal
import subprocess
import tempfile
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from app.core.config import settings
from app.core.proc import ProcResult, run_process  # noqa: F401  (ProcResult re-exported)
from app.services.redaction import scrub_text

ERROR_MESSAGES = {
    "TOOL_NOT_INSTALLED": "The scanner is not installed in the worker image.",
    "TOOL_START_FAILED": "The scanner could not be started.",
    "TOOL_TIMEOUT": "The scanner exceeded its time limit.",
    "OUTPUT_LIMIT": "The scanner output exceeded the size limit.",
    "TOOL_EXIT_NONZERO": "The scanner exited with an error.",
    "PARSE_ERROR": "The scanner output could not be read.",
    "NO_SUPPORTED_LOCKFILES": "No supported lockfiles or manifests were found.",
    "NORMALIZATION_ERROR": "The scanner output did not match the expected format and was not normalized.",
    "CANCELLED": "The scan was cancelled while this scanner was running.",
    "INTERNAL_ERROR": "The scanner step failed unexpectedly.",
}


# Added to timeout/exit errors. Measured: real Semgrep with a registry ruleset hangs until the time limit when offline.
HINTS = {
    "semgrep": "Semgrep downloads its rules from the Semgrep registry, so it needs internet access. Offline, set RS_SEMGREP_CONFIG to a local rules file.",
    "osv-scanner": "OSV-Scanner looks vulnerabilities up at api.osv.dev, so it needs internet access.",
    "trivy": "Trivy may need internet access to download its checks the first time it runs.",
}


@dataclass
class ScannerExecutionResult:
    status: str  # completed | failed | timed_out | skipped | cancelled
    exit_code: int | None = None
    version: str | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    duration_ms: int | None = None
    raw: bytes | None = None  # unredacted; the pipeline scrubs before anything is persisted
    finding_count: int | None = None
    error_code: str | None = None


def _now() -> datetime:
    return datetime.now(timezone.utc)


def run_bounded(argv: list[str], *, timeout: float, cwd: str | None = None, max_output: int | None = None,
                cancel=None) -> ProcResult:
    home = Path(settings.scanner_home)
    home.mkdir(parents=True, exist_ok=True)
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(home), "XDG_CACHE_HOME": str(home),
           "TRIVY_CACHE_DIR": str(home / "trivy"),
           # no update checks or telemetry: without these Semgrep's version call hangs when offline (measured)
           "SEMGREP_ENABLE_VERSION_CHECK": "0", "SEMGREP_SEND_METRICS": "off", "TRIVY_SKIP_VERSION_CHECK": "true",
           "TRIVY_NO_PROGRESS": "true"}
    return run_process(argv, timeout=timeout, env=env, cwd=cwd, max_output=max_output or settings.max_output_bytes,
                       cancel=cancel)


def get_version(executable: str) -> str | None:
    try:
        res = run_bounded([executable, "--version"], timeout=20, max_output=4096)
        lines = res.stdout.decode("utf-8", "replace").strip().splitlines()
        return scrub_text(lines[0])[:80] if lines else None
    except Exception:
        return None


class ScannerAdapter(ABC):
    name: str
    executable: str
    ok_codes: tuple[int, ...] = (0,)
    skip_codes: tuple[int, ...] = ()
    skip_error: str = "NO_SUPPORTED_LOCKFILES"

    @abstractmethod
    def build_argv(self, target: str, report_path: str) -> list[str]: ...

    @abstractmethod
    def count_findings(self, data) -> int: ...

    def read_report(self, proc: ProcResult, report_path: str) -> bytes:
        return proc.stdout

    def _installed(self) -> bool:
        return os.path.isfile(self.executable)

    def run(self, target: str, cancel=None) -> ScannerExecutionResult:
        started = _now()

        def done(status, **kw) -> ScannerExecutionResult:
            finished = _now()
            return ScannerExecutionResult(status=status, started_at=started, finished_at=finished,
                                          duration_ms=int((finished - started).total_seconds() * 1000), **kw)

        if not self._installed():
            return done("failed", error_code="TOOL_NOT_INSTALLED")
        version = get_version(self.executable)
        with tempfile.TemporaryDirectory() as td:
            report = os.path.join(td, "report.json")
            try:
                proc = run_bounded(self.build_argv(target, report), timeout=settings.scanner_timeout_seconds, cancel=cancel)
            except OSError:
                return done("failed", version=version, error_code="TOOL_START_FAILED")
            if proc.cancelled:
                return done("cancelled", version=version, error_code="CANCELLED")
            if proc.timed_out:
                return done("timed_out", version=version, error_code="TOOL_TIMEOUT")
            if proc.truncated:
                return done("failed", version=version, error_code="OUTPUT_LIMIT")
            if proc.exit_code in self.skip_codes:
                return done("skipped", version=version, exit_code=proc.exit_code, error_code=self.skip_error)
            if proc.exit_code not in self.ok_codes:
                return done("failed", version=version, exit_code=proc.exit_code, error_code="TOOL_EXIT_NONZERO")
            raw = self.read_report(proc, report)
            try:
                count = self.count_findings(json.loads(raw))
            except (ValueError, TypeError, AttributeError, KeyError):
                return done("failed", version=version, exit_code=proc.exit_code, error_code="PARSE_ERROR")
            return done("completed", version=version, exit_code=proc.exit_code, raw=raw, finding_count=count)
