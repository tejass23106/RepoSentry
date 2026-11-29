import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import AppError
from app.models import Finding, Project, RemediationPlan, Scan, User


def _not_found(code: str, message: str):
    return AppError(code, message, 404)


def project_for_user(db: Session, project_id: uuid.UUID, user: User) -> Project:
    project = db.scalar(select(Project).where(Project.id == project_id, Project.user_id == user.id))
    if project is None:
        raise _not_found("PROJECT_NOT_FOUND", "Project not found.")
    return project


def scan_for_user(db: Session, scan_id: uuid.UUID, user: User) -> Scan:
    scan = db.scalar(
        select(Scan).join(Project).where(Scan.id == scan_id, Project.user_id == user.id)
    )
    if scan is None:
        raise _not_found("SCAN_NOT_FOUND", "Scan not found.")
    return scan


def finding_for_user(db: Session, finding_id: uuid.UUID, user: User) -> Finding:
    finding = db.scalar(
        select(Finding)
        .join(Scan)
        .join(Project)
        .where(Finding.id == finding_id, Project.user_id == user.id)
    )
    if finding is None:
        raise _not_found("FINDING_NOT_FOUND", "Finding not found.")
    return finding


def plan_for_user(db: Session, plan_id: uuid.UUID, user: User) -> RemediationPlan:
    plan = db.scalar(
        select(RemediationPlan)
        .join(Scan)
        .join(Project)
        .where(RemediationPlan.id == plan_id, Project.user_id == user.id)
    )
    if plan is None:
        raise _not_found("PLAN_NOT_FOUND", "Remediation plan not found.")
    return plan
