import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Response
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.errors import AppError
from app.db.session import get_db
from app.models import Policy
from app.schemas import PolicyIn, PolicyOut
from app.services.policies import MAX_POLICIES, get_or_create_default, make_default

router = APIRouter()


def _get(db: Session, policy_id: uuid.UUID) -> Policy:
    p = db.get(Policy, policy_id)
    if not p:
        raise AppError("POLICY_NOT_FOUND", "Policy not found.", 404)
    return p


def _save(db: Session) -> None:
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise AppError("POLICY_EXISTS", "A policy with this name already exists.", 409)


@router.get("/policies", response_model=list[PolicyOut])
def list_policies(db: Session = Depends(get_db)):
    get_or_create_default(db)
    return db.scalars(select(Policy).order_by(Policy.is_default.desc(), Policy.name)).all()


@router.post("/policies", response_model=PolicyOut, status_code=201)
def create_policy(body: PolicyIn, db: Session = Depends(get_db)):
    if (db.scalar(select(func.count()).select_from(Policy)) or 0) >= MAX_POLICIES:
        raise AppError("POLICY_LIMIT", f"At most {MAX_POLICIES} policies can be saved.", 409)
    get_or_create_default(db)
    p = Policy(**body.model_dump())
    db.add(p)
    _save(db)
    return p


@router.get("/policies/{policy_id}", response_model=PolicyOut)
def get_policy(policy_id: uuid.UUID, db: Session = Depends(get_db)):
    return _get(db, policy_id)


@router.put("/policies/{policy_id}", response_model=PolicyOut)
def update_policy(policy_id: uuid.UUID, body: PolicyIn, db: Session = Depends(get_db)):
    p = _get(db, policy_id)
    for k, v in body.model_dump().items():
        setattr(p, k, v)
    p.updated_at = datetime.now(timezone.utc)
    _save(db)
    return p


@router.post("/policies/{policy_id}/default", response_model=PolicyOut)
def set_default(policy_id: uuid.UUID, db: Session = Depends(get_db)):
    p = _get(db, policy_id)
    make_default(db, p)
    return p


@router.delete("/policies/{policy_id}", status_code=204)
def delete_policy(policy_id: uuid.UUID, db: Session = Depends(get_db)):
    p = _get(db, policy_id)
    if p.is_default:
        raise AppError("POLICY_IS_DEFAULT", "The default policy cannot be deleted. Make another policy the default first.", 409)
    db.delete(p)  # scans keep their own snapshot, so nothing else refers to it
    db.commit()
    return Response(status_code=204)
