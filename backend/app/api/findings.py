import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.core.auth import get_current_user
from app.core.errors import AppError
from app.core.ownership import finding_for_user, scan_for_user
from app.core.text import strip_nul
from app.db.session import get_db
from app.models import Finding, FindingTriage, Scan, User
from app.services.graph_paths import dependency_paths
from app.schemas import TRIAGE_STATUSES, EvidenceOut, FindingDetail, FindingPage, FindingRow, TriageIn

router = APIRouter(dependencies=[Depends(get_current_user)])
SEV_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}


def _status():
    return func.coalesce(FindingTriage.status, "open")


def _row(f: Finding, status: str) -> dict:
    return {k: getattr(f, k) for k in FindingRow.model_fields if k != "status"} | {"status": status}


def _require_scan(db: Session, scan_id: uuid.UUID, user: User) -> Scan:
    return scan_for_user(db, scan_id, user)


def _filters(scan_id, q, severity, category, scanner, band, status, fix, kev, package):
    conds = [Finding.scan_id == scan_id]
    q, package = strip_nul(q), strip_nul(package)
    if q:
        needle = q.lower()
        conds.append(func.lower(func.coalesce(Finding.title, "")).contains(needle, autoescape=True)
                     | func.lower(func.coalesce(Finding.cve_id, "")).contains(needle, autoescape=True)
                     | func.lower(func.coalesce(Finding.osv_id, "")).contains(needle, autoescape=True)
                     | func.lower(func.coalesce(Finding.package_name, "")).contains(needle, autoescape=True)
                     | func.lower(func.coalesce(Finding.file_path, "")).contains(needle, autoescape=True)
                     | func.lower(Finding.display_id).contains(needle, autoescape=True))
    if severity:
        conds.append(Finding.severity.in_(severity))
    if category:
        conds.append(Finding.category.in_(category))
    if scanner:
        conds.append(Finding.scanner_name.in_(scanner))
    if band:
        conds.append(Finding.score_band.in_(band))
    if status:
        conds.append(_status().in_(status))
    if fix == "available":
        conds.append(Finding.fixed_version.is_not(None))
    elif fix == "none":
        conds.append(Finding.fixed_version.is_(None))
    if kev is True:
        conds.append(Finding.kev_status.is_(True))
    if package:
        conds.append(func.lower(func.coalesce(Finding.package_name, "")).contains(package.lower(), autoescape=True))
    return conds


@router.get("/scans/{scan_id}/findings", response_model=FindingPage)
def list_findings(
    scan_id: uuid.UUID, db: Session = Depends(get_db), user: User = Depends(get_current_user),
    q: str | None = Query(None, max_length=100), severity: list[str] = Query([]), category: list[str] = Query([]),
    scanner: list[str] = Query([]), band: list[str] = Query([]), status: list[str] = Query([]),
    fix: str | None = Query(None, pattern="^(available|none)$"), kev: bool | None = None,
    package: str | None = Query(None, max_length=100), sort: str = Query("priority", pattern="^(priority|severity|title)$"),
    limit: int = Query(25, ge=1, le=200), offset: int = Query(0, ge=0),
):
    _require_scan(db, scan_id, user)
    conds = _filters(scan_id, q, severity, category, scanner, band, status, fix, kev, package)
    base = select(Finding, _status()).outerjoin(FindingTriage, FindingTriage.finding_id == Finding.id).where(*conds)
    total = db.scalar(select(func.count()).select_from(
        select(Finding.id).outerjoin(FindingTriage, FindingTriage.finding_id == Finding.id).where(*conds).subquery()))
    sev_rank = case(*[(Finding.severity == k, v) for k, v in SEV_RANK.items()], else_=0)
    kev_rank = case((Finding.kev_status.is_(True), 1), else_=0)
    if sort == "severity":
        order = [sev_rank.desc(), Finding.score.desc().nulls_last(), Finding.display_id]
    elif sort == "title":
        order = [func.lower(Finding.title), Finding.display_id]
    else:  # PRD 8.4-C: score, then KEV, then severity, then stable identifier
        order = [Finding.score.desc().nulls_last(), kev_rank.desc(), sev_rank.desc(), Finding.display_id]
    rows = db.execute(base.order_by(*order).limit(limit).offset(offset)).all()
    return FindingPage(items=[FindingRow(**_row(f, st)) for f, st in rows], total=total or 0, limit=limit, offset=offset)


@router.get("/scans/{scan_id}/findings/summary")
def findings_summary(scan_id: uuid.UUID, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    _require_scan(db, scan_id, user)

    def counts(col):
        return {k: n for k, n in db.execute(
            select(col, func.count()).select_from(Finding).outerjoin(FindingTriage, FindingTriage.finding_id == Finding.id)
            .where(Finding.scan_id == scan_id).group_by(col)).all() if k is not None}

    def one(cond):
        return db.scalar(select(func.count()).select_from(Finding).outerjoin(
            FindingTriage, FindingTriage.finding_id == Finding.id).where(Finding.scan_id == scan_id, cond)) or 0

    status_counts = counts(_status())
    return {"total": sum(status_counts.values()), "by_severity": counts(Finding.severity),
            "by_category": counts(Finding.category), "by_band": counts(Finding.score_band),
            "by_scanner": counts(Finding.scanner_name), "by_status": status_counts,
            "open": status_counts.get("open", 0),
            "critical_high": one(Finding.severity.in_(["critical", "high"])),
            "fix_available": one(Finding.fixed_version.is_not(None)), "kev": one(Finding.kev_status.is_(True))}


def _load(db: Session, finding_id: uuid.UUID, user: User) -> Finding:
    return finding_for_user(db, finding_id, user)


def _related(db: Session, f: Finding) -> list[dict]:
    rel = (f.source_metadata or {}).get("possibly_related") or []
    if not rel:
        return []
    found = {x.display_id: x for x in db.scalars(select(Finding).where(Finding.scan_id == f.scan_id,
                                                                    Finding.display_id.in_([r["display_id"] for r in rel])))}
    return [{"id": str(found[r["display_id"]].id), "display_id": r["display_id"], "title": found[r["display_id"]].title,
             "severity": found[r["display_id"]].severity, "reason": r["reason"]} for r in rel if r["display_id"] in found]


def _detail(db: Session, f: Finding) -> FindingDetail:
    status = f.triage.status if f.triage else "open"
    scan = db.get(Scan, f.scan_id)
    data = {k: getattr(f, k) for k in FindingDetail.model_fields
            if k not in ("status", "evidence", "triage_note", "feed_info", "dependency_paths", "related")}
    return FindingDetail(**data, status=status, triage_note=f.triage.note if f.triage else None,
                         evidence=[EvidenceOut.model_validate(e) for e in f.evidence], feed_info=scan.feed_info or {},
                         dependency_paths=dependency_paths(db, f.scan_id, f.package_id) if f.package_id else [],
                         related=_related(db, f))


@router.get("/findings/{finding_id}", response_model=FindingDetail)
def get_finding(finding_id: uuid.UUID, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    return _detail(db, _load(db, finding_id, user))


@router.patch("/findings/{finding_id}/triage", response_model=FindingDetail)
def set_triage(finding_id: uuid.UUID, body: TriageIn, db: Session = Depends(get_db),
               user: User = Depends(get_current_user)):
    if body.status not in TRIAGE_STATUSES:
        raise AppError("INVALID_STATUS", f"Status must be one of: {', '.join(TRIAGE_STATUSES)}.", 422)
    f = _load(db, finding_id, user)
    note = strip_nul(body.note or "").strip()[:1000] or None
    if f.triage is None:
        f.triage = FindingTriage(status=body.status, note=note)
    else:
        f.triage.status, f.triage.note, f.triage.updated_at = body.status, note, datetime.now(timezone.utc)
    db.commit()
    return _detail(db, f)
