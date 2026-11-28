import httpx
from redis import Redis
from rq import Queue

from app.core.config import settings
from app.core.logging import log_event


def trigger_northflank_job(scan_id: str) -> None:
    """Trigger a Northflank manual job run so a burst worker drains the Redis queue."""
    token = settings.northflank_api_token
    project_id = settings.northflank_project_id
    job_id = settings.northflank_job_id
    if not token or not project_id or not job_id:
        log_event("northflank_dispatch_failed", scan_id=scan_id, reason="missing_configuration")
        raise RuntimeError("Northflank job dispatch is enabled but credentials/IDs are missing.")

    base = settings.northflank_api_base.rstrip("/")
    url = f"{base}/projects/{project_id}/jobs/{job_id}/runs"
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }
    try:
        resp = httpx.post(url, headers=headers, json={}, timeout=settings.northflank_timeout_seconds)
    except httpx.HTTPError as exc:
        log_event("northflank_dispatch_failed", scan_id=scan_id, reason=type(exc).__name__)
        raise RuntimeError("Failed to reach Northflank job dispatch API.") from exc

    if resp.status_code not in (200, 201, 202):
        log_event("northflank_dispatch_failed", scan_id=scan_id, status_code=resp.status_code)
        raise RuntimeError(f"Northflank job dispatch returned HTTP {resp.status_code}.")

    log_event("northflank_job_triggered", scan_id=scan_id, status_code=resp.status_code)


def enqueue_scan(scan_id: str) -> None:
    queue = Queue("scans", connection=Redis.from_url(settings.redis_url))
    queue.enqueue("app.worker.jobs.run_scan", scan_id, job_timeout=1800)
    if settings.worker_dispatch_mode.strip().lower() == "northflank_job":
        trigger_northflank_job(scan_id)
