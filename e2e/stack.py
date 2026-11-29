#!/usr/bin/env python3
"""A local RepoSentry API for browser tests: the real app, database and pipeline, with only the network and the
scanner binaries replaced by fakes. Scans run in a background thread instead of an RQ worker."""
import json
import os
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
tmp_value = os.environ.get("RS_E2E_TMP")
tmp = Path(tmp_value) if tmp_value else Path(tempfile.mkdtemp(prefix="rs-e2e-"))
os.environ.update(
    RS_DATABASE_URL=f"sqlite+pysqlite:///{tmp.as_posix()}/e2e.db",
    RS_DATA_ROOT=str(tmp / "data"),
    RS_SCANNER_HOME=str(tmp / "home"),
    RS_REDIS_URL=os.environ.get("RS_E2E_REDIS_URL", "redis://localhost:6379/0"),
    RS_MAX_ACTIVE_SCANS="50",
)

import uvicorn  # noqa: E402

import app.services.queue as queue  # noqa: E402
import app.worker.jobs as jobs  # noqa: E402
from app.intelligence.enrich import enrich_findings  # noqa: E402
from app.main import app  # noqa: E402
from app.scanners.base import ScannerExecutionResult  # noqa: E402
from tests import fixtures as fx  # noqa: E402
from tests import remfixtures as rf  # noqa: E402

SLOW = "slow.flag"


class Fake:
    def __init__(self, name, data, delay=0.4):
        self.name, self.data, self.delay = name, data, delay

    def run(self, target, cancel=None):
        if (Path(target) / SLOW).exists() and self.name == "semgrep":  # a scan the test can cancel while it "runs"
            for _ in range(300):
                time.sleep(0.1)
                if cancel and cancel():
                    return ScannerExecutionResult(status="cancelled", error_code="CANCELLED", duration_ms=1)
        time.sleep(self.delay)
        t_posix = Path(target).as_posix()
        raw = json.dumps(self.data).replace("/ws/", t_posix + "/").encode()
        return ScannerExecutionResult(status="completed", version="fake-1.0", duration_ms=int(self.delay * 1000), raw=raw)


class Feeds:
    def kev(self):
        return json.dumps({"catalogVersion": "2026.11.10", "dateReleased": "2026-11-10T00:00:00Z",
                           "vulnerabilities": [{"cveID": "CVE-2021-23337", "dateAdded": "2024-01-02"}]}).encode()

    def epss(self, cves):
        return json.dumps({"data": [{"cve": c, "epss": "0.4321", "percentile": "0.93", "date": "2026-11-14"} for c in cves]}).encode()


def clone(url, sha, dest, cancel=None):
    dest.mkdir(parents=True)
    (dest / "package-lock.json").write_text(json.dumps(rf.LOCK))
    if "slow" in url:
        (dest / SLOW).write_text("1")


import app.normalization.common as common
import app.normalization.gitleaks as gitleaks
import app.normalization.osv as osv
import app.normalization.semgrep as semgrep
import app.normalization.trivy as trivy


def _win_rel_path(path: str | None, root: str) -> str | None:
    if not path:
        return None
    p = path.replace("\\", "/")
    r = root.replace("\\", "/").rstrip("/")
    if r and p.startswith(r + "/"):
        p = p[len(r) + 1:]
    return p.lstrip("/") or None


common.rel_path = _win_rel_path
gitleaks.rel_path = _win_rel_path
osv.rel_path = _win_rel_path
semgrep.rel_path = _win_rel_path
trivy.rel_path = _win_rel_path
queue.enqueue_scan = lambda sid: threading.Thread(target=jobs.run_scan, args=(sid,), daemon=True).start()
jobs.assert_public_host = lambda h: None
jobs.resolve_head = lambda u: ("main", "e" * 40)
jobs.clone_at_commit = clone
jobs.enrich_findings = lambda db, f: enrich_findings(db, f, Feeds())
jobs.build_adapters = lambda: [Fake("semgrep", fx.SEMGREP), Fake("osv-scanner", rf.OSV), Fake("gitleaks", fx.GITLEAKS), Fake("trivy", fx.TRIVY)]

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=int(os.environ.get("RS_E2E_API_PORT", "8000")), log_level="warning")
