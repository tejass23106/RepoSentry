import uuid

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.auth import get_current_user
from app.core.errors import AppError
from app.core.ownership import project_for_user
from app.core.url_validation import parse_github_url
from app.db.session import get_db
from app.models import Finding, Project, User
from app.services import cleanup
from app.schemas import ProjectCreate, ProjectOut, ScanOut

router = APIRouter(dependencies=[Depends(get_current_user)])


def _out(p: Project, db: Session | None = None) -> ProjectOut:
    out = ProjectOut.model_validate(p)
    if p.scans:
        latest = p.scans[0]
        s_out = ScanOut.model_validate(latest)
        if db and latest.state in ("complete", "partial"):
            rows = db.execute(
                select(Finding.severity, func.count(Finding.id))
                .where(Finding.scan_id == latest.id)
                .group_by(Finding.severity)
            ).all()
            counts = {sev: cnt for sev, cnt in rows}
            s_out.severity_counts = counts
            s_out.total_findings = sum(counts.values())
        out.latest_scan = s_out
    else:
        out.latest_scan = None
    return out


def get_project_or_404(db: Session, project_id: uuid.UUID, user: User) -> Project:
    return project_for_user(db, project_id, user)


@router.post("/projects", response_model=ProjectOut, status_code=201)
def create_project(body: ProjectCreate, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    ref = parse_github_url(body.repository_url)
    if db.scalar(select(Project).where(Project.user_id == user.id, Project.repository_url == ref.url)):
        raise AppError("PROJECT_EXISTS", "This repository has already been added.", 409)
    project = Project(user_id=user.id, name=f"{ref.owner}/{ref.name}", repository_url=ref.url)
    db.add(project)
    db.commit()
    return _out(project, db)


@router.get("/projects", response_model=list[ProjectOut])
def list_projects(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    projects = db.scalars(select(Project).where(Project.user_id == user.id).order_by(Project.created_at.desc())).all()
    return [_out(p, db) for p in projects]


@router.get("/projects/{project_id}", response_model=ProjectOut)
def get_project(project_id: uuid.UUID, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    return _out(get_project_or_404(db, project_id, user), db)


@router.delete("/projects/{project_id}", status_code=204)
def delete_project(project_id: uuid.UUID, confirm: bool = Query(False), db: Session = Depends(get_db),
                   user: User = Depends(get_current_user)):
    project = get_project_or_404(db, project_id, user)
    if not confirm:
        raise AppError("CONFIRMATION_REQUIRED", "Deleting a project needs explicit confirmation.", 400)
    for scan in project.scans:
        cleanup.remove_scan_data(scan.id)
    db.delete(project)  # cascades to scans and tool records
    db.commit()
    return Response(status_code=204)
