import re
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Header, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.projects import get_project_or_404
from app.core.config import settings
from app.core.errors import AppError
from app.db.session import get_db
from app.models import Scan
from app.risk_engine.engine import MODEL_ID
from app.schemas import CancelOut, ScanAccepted, ScanOut
from app.services import queue
from app.services.policies import get_or_create_default, snapshot

router = APIRouter()
_KEY = re.compile(r"^[A-Za-z0-9._:-]{1,100}$")


@router.post("/projects/{project_id}/scans", response_model=ScanAccepted, status_code=202)
def create_scan(project_id: uuid.UUID, response: Response, db: Session = Depends(get_db),
                idempotency_key: str | None = Header(None, alias="Idempotency-Key")):
    project = get_project_or_404(db, project_id)
    if idempotency_key is not None:
        if not _KEY.match(idempotency_key):
            raise AppError("INVALID_IDEMPOTENCY_KEY", "Idempotency-Key must be 1-100 letters, digits or . _ : -", 422)
        existing = db.scalar(select(Scan).where(Scan.project_id == project.id, Scan.idempotency_key == idempotency_key))
        if existing:  # a retried request must not start a second job
            response.headers["Idempotent-Replay"] = "true"
            return ScanAccepted(scan_id=existing.id, state=existing.state)
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=settings.scan_stale_minutes)
    active = Scan.state.in_(("queued", "running")) & (Scan.created_at > cutoff)
    if db.scalar(select(func.count()).select_from(Scan).where(Scan.project_id == project.id, active)):
        raise AppError("SCAN_IN_PROGRESS", "This project already has a scan in progress.", 409)
    if db.scalar(select(func.count()).select_from(Scan).where(active)) >= settings.max_active_scans:  # SEC-10
        raise AppError("SCAN_LIMIT_REACHED", "Too many scans are running. Try again when one finishes.", 429)
    scan = Scan(project_id=project.id, model_version=MODEL_ID, idempotency_key=idempotency_key,
                policy_snapshot=snapshot(get_or_create_default(db)))
    db.add(scan)
    db.commit()
    try:
        queue.enqueue_scan(str(scan.id))  # FR-003: return immediately, work happens in the worker
    except Exception:
        scan.state, scan.error_code = "failed", "QUEUE_UNAVAILABLE"
        scan.sanitized_error = "The job queue is not reachable."
        db.commit()
        raise AppError("QUEUE_UNAVAILABLE", "The job queue is not reachable. Try again shortly.", 503)
    return ScanAccepted(scan_id=scan.id, state=scan.state)


@router.get("/scans/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: uuid.UUID, db: Session = Depends(get_db)):
    scan = db.get(Scan, scan_id)
    if not scan:
        raise AppError("SCAN_NOT_FOUND", "Scan not found.", 404)
    return ScanOut.model_validate(scan)


@router.post("/scans/{scan_id}/cancel", response_model=CancelOut, status_code=202)
def cancel_scan(scan_id: uuid.UUID, db: Session = Depends(get_db)):
    """FR-023. A queued scan stops at once; a running one stops at the next safe point and its processes are killed."""
    scan = db.get(Scan, scan_id)
    if not scan:
        raise AppError("SCAN_NOT_FOUND", "Scan not found.", 404)
    if scan.state in ("complete", "partial", "failed"):
        raise AppError("SCAN_NOT_CANCELLABLE", "This scan has already finished.", 409)
    if scan.state != "cancelled":
        scan.cancel_requested = True
        if scan.state == "queued":
            scan.state, scan.error_code = "cancelled", "CANCELLED"
            scan.sanitized_error, scan.finished_at = "Cancelled by user.", datetime.now(timezone.utc)
        db.commit()
    return CancelOut(scan_id=scan.id, state=scan.state, cancel_requested=True)
