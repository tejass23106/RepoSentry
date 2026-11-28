"""NFR-05: a worker crash must not leave scans 'running' forever or block their project."""
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models import Scan


def recover_stale_scans(db: Session) -> int:
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(minutes=settings.scan_stale_minutes)
    stale = db.scalars(select(Scan).where(Scan.state.in_(("queued", "running")), Scan.created_at < cutoff)).all()
    for scan in stale:
        running = scan.state == "running"
        scan.state = "failed"
        scan.error_code = "WORKER_INTERRUPTED" if running else "QUEUE_TIMEOUT"
        scan.sanitized_error = ("The worker stopped before this scan finished." if running
                                else "The scan waited too long in the queue.")
        scan.finished_at = now
    db.commit()
    return len(stale)
