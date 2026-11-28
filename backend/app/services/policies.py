"""FR-024 saved policies. Weights apply to scans created afterwards (each scan keeps a snapshot);
effort classes, excluded packages and the consistent-only switch apply when a plan is generated."""
from datetime import datetime, timezone

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.models import Policy
from app.remediation.compat import EFFORT
from app.risk_engine.engine import WEIGHTS

DEFAULT_NAME = "Default"
MAX_POLICIES = 50


def get_or_create_default(db: Session) -> Policy:
    p = db.scalar(select(Policy).where(Policy.is_default.is_(True)))
    if p is None:
        p = db.scalar(select(Policy).order_by(Policy.created_at))
        if p is None:
            p = Policy(name=DEFAULT_NAME, weights=dict(WEIGHTS), effort_table=dict(EFFORT), excluded_packages=[],
                       only_constraint_consistent=False)
            db.add(p)
        p.is_default = True
        db.commit()
    return p


def snapshot(p: Policy) -> dict:
    return {"id": str(p.id), "name": p.name, "weights": dict(p.weights), "effort_table": dict(p.effort_table),
            "excluded_packages": list(p.excluded_packages or []), "only_constraint_consistent": bool(p.only_constraint_consistent)}


def default_snapshot() -> dict:
    return {"id": None, "name": "Built-in defaults", "weights": dict(WEIGHTS), "effort_table": dict(EFFORT),
            "excluded_packages": [], "only_constraint_consistent": False}


def make_default(db: Session, p: Policy) -> None:
    db.execute(update(Policy).values(is_default=False))
    p.is_default = True
    p.updated_at = datetime.now(timezone.utc)
    db.commit()
