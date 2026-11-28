"""Run scanners independently (FR-004). One failure never erases the others' results (FR-005)."""
import json
import os
from pathlib import Path

from sqlalchemy.orm import Session

from app.core.cancel import ScanCancelled
from app.core.config import settings
from app.core.logging import log_event
from app.models import Scan, ScanTool
from app.normalization import normalize
from app.scanners.base import ERROR_MESSAGES, HINTS, ScannerAdapter, ScannerExecutionResult
from app.scanners.gitleaks import GitleaksAdapter
from app.scanners.osv import OsvAdapter
from app.scanners.semgrep import SemgrepAdapter
from app.scanners.trivy import TrivyAdapter
from app.services.redaction import scrub_artifact
from app.services.storage import get_storage


def build_adapters() -> list[ScannerAdapter]:
    return [SemgrepAdapter(), OsvAdapter(), GitleaksAdapter(), TrivyAdapter()]


def final_state(statuses: list[str]) -> str:
    bad = [s for s in statuses if s in ("failed", "timed_out")]
    if statuses and len(bad) == len(statuses):
        return "failed"
    return "partial" if bad else "complete"


def run_scanners(db: Session, scan: Scan, source_dir: str, out_dir: Path,
                 adapters: list[ScannerAdapter]) -> tuple[list[str], list]:
    coverage: dict[str, str] = {a.name: "queued" for a in adapters}
    scan.tool_coverage = dict(coverage)
    db.commit()
    findings: list = []

    def cancelled() -> bool:
        db.refresh(scan, ["cancel_requested"])
        return bool(scan.cancel_requested)

    for adapter in adapters:
        if cancelled():  # FR-023: stop between scanners without starting the next one
            raise ScanCancelled()
        row = ScanTool(scan_id=scan.id, tool_name=adapter.name, status="running")
        db.add(row)
        coverage[adapter.name] = "running"
        scan.tool_coverage = dict(coverage)
        db.commit()
        try:
            res = adapter.run(source_dir, cancel=cancelled)
        except Exception:
            res = ScannerExecutionResult(status="failed", error_code="INTERNAL_ERROR")
        if res.raw is not None:  # FR-006: store the original output, redacted, with the parser version
            scrubbed = scrub_artifact(adapter.name, res.raw)
            artifact_key = f"{scan.id}/{adapter.name}.json"
            if settings.storage_backend.strip().lower() == "local":
                out_dir.mkdir(parents=True, exist_ok=True)
                path = out_dir / f"{adapter.name}.json"
                path.write_bytes(scrubbed)
                os.chmod(path, 0o600)
            else:
                get_storage().write(artifact_key, scrubbed)
            row.artifact_ref = artifact_key
        if res.status == "completed" and res.raw is not None:  # FR-007: map to the canonical schema
            try:
                findings.extend(normalize(adapter.name, json.loads(res.raw), res.version, source_dir))
            except Exception:
                res.status, res.error_code = "failed", "NORMALIZATION_ERROR"
        row.status, row.exit_code, row.tool_version = res.status, res.exit_code, res.version
        row.started_at, row.finished_at, row.duration_ms = res.started_at, res.finished_at, res.duration_ms
        row.finding_count, row.error_code = res.finding_count, res.error_code
        row.sanitized_error = ERROR_MESSAGES.get(res.error_code) if res.error_code else None
        if res.error_code in ("TOOL_EXIT_NONZERO", "TOOL_TIMEOUT") and adapter.name in HINTS:
            row.sanitized_error += " " + HINTS[adapter.name]
        coverage[adapter.name] = res.status
        log_event("scanner_finished", scan_id=str(scan.id), tool=adapter.name, status=res.status,
                  duration_ms=res.duration_ms, findings=res.finding_count, error_code=res.error_code)
        scan.tool_coverage = dict(coverage)
        db.commit()
        if res.status == "cancelled":
            raise ScanCancelled()
    return list(coverage.values()), findings
