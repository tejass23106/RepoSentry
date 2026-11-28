"""Scan job: pin commit (FR-002) -> disposable clone -> independent scanners -> final state."""
import os
import re
import subprocess
import time
import uuid
from datetime import datetime, timezone

from app.core.config import settings
from app.core.cancel import ScanCancelled
from app.core.errors import AppError
from app.core.logging import log_event
from app.core.netguard import assert_public_host  # noqa: F401  (re-exported for patching)
from app.core.url_validation import parse_github_url
from app.db.session import SessionLocal
from app.models import Scan
from app.services import cleanup
from app.services.policies import default_snapshot
from app.services.recovery import recover_stale_scans
from app.services.paths import artifact_dir, workspace_dir
from app.correlation.dedup import deduplicate
from app.correlation.related import mark_possibly_related
from app.dependency_graph.extract import DepGraph, extract_graph
from app.remediation.candidates import build_candidates
from app.services.graph_store import persist_graph
from app.intelligence.enrich import enrich_findings
from app.normalization.context import apply_context, extract_npm_context
from app.risk_engine.engine import score_finding
from app.services.findings_store import persist_findings
from app.services.pipeline import build_adapters, final_state, run_scanners
from app.services.workspace import check_limits, clone_at_commit, make_read_only

_SHA = re.compile(r"^[0-9a-f]{40}$")
_REF = re.compile(r"^refs/heads/[A-Za-z0-9._/-]{1,200}$")


def parse_ls_remote(output: str) -> tuple[str, str]:
    """Return (branch, sha) from `git ls-remote --symref <url> HEAD` output."""
    branch = sha = None
    for line in output.splitlines():
        if line.startswith("ref: "):
            ref = line[5:].split("\t")[0]
            if _REF.match(ref):
                branch = ref.removeprefix("refs/heads/")
        else:
            candidate, _, name = line.partition("\t")
            if name == "HEAD" and _SHA.match(candidate):
                sha = candidate
    if not sha:
        raise AppError("COMMIT_NOT_RESOLVED", "Could not resolve the repository's default commit.", 502)
    return branch or "HEAD", sha


def resolve_head(url: str) -> tuple[str, str]:
    cmd = [settings.git_bin, "-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
           "-c", "http.followRedirects=false", "ls-remote", "--symref", url, "HEAD"]  # argument array, no shell
    env = {"PATH": os.defpath, "HOME": "/tmp", "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1"}
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=settings.git_timeout_seconds,
                              env=env, shell=False)
    except subprocess.TimeoutExpired:
        raise AppError("CLONE_TIMEOUT", "Timed out while contacting GitHub.", 504)
    if proc.returncode != 0:
        raise AppError("REPOSITORY_UNAVAILABLE", "The repository is not reachable or is not public.", 502)
    return parse_ls_remote(proc.stdout[:10_000])


def _check_cancel(db, scan) -> None:
    db.refresh(scan, ["cancel_requested"])
    if scan.cancel_requested:
        raise ScanCancelled()


def _cancel_flag(db, scan) -> bool:
    db.refresh(scan, ["cancel_requested"])
    return bool(scan.cancel_requested)


def _stage(db, scan, name: str, t0: float) -> None:
    _check_cancel(db, scan)  # FR-023: stages are the safe points to stop
    scan.stage = name
    db.commit()
    log_event("scan_stage", scan_id=str(scan.id), stage=name, elapsed_ms=int((time.monotonic() - t0) * 1000))


def run_scan(scan_id: str) -> None:
    t0 = time.monotonic()
    cleanup.purge_stale()
    with SessionLocal() as db:
        recover_stale_scans(db)
        scan = db.get(Scan, uuid.UUID(scan_id))
        if scan is None or scan.state != "queued":  # cancelled or failed dispatch while waiting in the queue
            return
        now = lambda: datetime.now(timezone.utc)  # noqa: E731
        dest = workspace_dir(scan.id)
        try:
            _check_cancel(db, scan)
            scan.state, scan.stage, scan.started_at = "running", "acquiring", now()
            db.commit()
            ref = parse_github_url(scan.project.repository_url)
            assert_public_host("github.com")
            branch, sha = resolve_head(ref.url)
            scan.commit_sha, scan.branch = sha, branch  # pinned before any download (FR-002)
            scan.project.default_branch = branch
            db.commit()
            _check_cancel(db, scan)
            clone_at_commit(ref.url, sha, dest, cancel=lambda: _cancel_flag(db, scan))
            check_limits(dest)
            make_read_only(dest)
            _stage(db, scan, "scanning", t0)
            statuses, findings = run_scanners(db, scan, str(dest), artifact_dir(scan.id), build_adapters())
            try:  # context comes from manifests, so it must be read before the workspace is deleted
                apply_context(findings, extract_npm_context(dest))
            except Exception:
                pass
            try:
                graph = extract_graph(dest)
            except Exception:
                graph = DepGraph()
            _stage(db, scan, "normalization", t0)
            findings = deduplicate(findings)
            mark_possibly_related(findings)
            _stage(db, scan, "enrichment", t0)
            try:
                scan.feed_info = enrich_findings(db, findings)
            except Exception:
                db.rollback()
                scan.feed_info = {"kev": {"status": "unavailable"}, "epss": {"status": "unavailable"}}
            _stage(db, scan, "prioritization", t0)
            policy = scan.policy_snapshot or default_snapshot()
            for f in findings:
                score_finding(f, policy["weights"])
            _stage(db, scan, "remediation", t0)
            package_ids = persist_graph(db, scan, graph, findings)
            persist_findings(db, scan, findings, package_ids)
            build_candidates(db, scan, policy["effort_table"])
            scan.state, scan.stage = final_state(statuses), "finalized"
        except ScanCancelled:
            scan.state, scan.error_code, scan.sanitized_error = "cancelled", "CANCELLED", "Cancelled by user."
        except AppError as exc:
            scan.state, scan.error_code, scan.sanitized_error = "failed", exc.code, exc.message
        except Exception:
            scan.state, scan.error_code = "failed", "INTERNAL_ERROR"
            scan.sanitized_error = "The scan failed unexpectedly."
        finally:
            cleanup.force_rmtree(dest)  # SEC-07: always, on success and failure
            scan.finished_at = now()
            db.commit()
            log_event("scan_finished", scan_id=str(scan.id), state=scan.state, error_code=scan.error_code,
                      elapsed_ms=int((time.monotonic() - t0) * 1000))
