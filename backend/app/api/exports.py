import json
import uuid

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.api.remediation import plan_out
from app.core.auth import get_current_user
from app.core.errors import AppError
from app.core.ownership import plan_for_user, scan_for_user
from app.db.session import get_db
from app.models import User
from app.services import exports
from app.services.pdf_report import build_pdf
from app.services.sbom import scan_sbom

router = APIRouter(dependencies=[Depends(get_current_user)])


def _download(body: str, media: str, filename: str) -> Response:
    return Response(content=body, media_type=media,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@router.get("/scans/{scan_id}/export")
def export_scan(scan_id: uuid.UUID, format: str = Query("json", pattern="^(json|csv|sarif|pdf|sbom)$"),
                db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    scan = scan_for_user(db, scan_id, user)
    if scan.state in ("queued", "running"):
        raise AppError("SCAN_NOT_READY", "Export is available once the scan has finished.", 409)
    stem = (scan.project.name, (scan.commit_sha or "")[:7], "findings")
    if format == "csv":
        return _download(exports.scan_csv(db, scan), "text/csv; charset=utf-8", exports.safe_filename(*stem, ext="csv"))
    if format == "sbom":
        return _download(json.dumps(scan_sbom(db, scan), indent=1), "application/vnd.cyclonedx+json",
                         exports.safe_filename(*stem[:2], "sbom", ext="cdx.json"))
    if format == "pdf":
        return Response(content=build_pdf(db, scan), media_type="application/pdf", headers={
            "Content-Disposition": f'attachment; filename="{exports.safe_filename(scan.project.name, (scan.commit_sha or "")[:7], "report", ext="pdf")}"'})
    if format == "sarif":
        return _download(json.dumps(exports.scan_sarif(db, scan), indent=1), "application/sarif+json",
                         exports.safe_filename(*stem, ext="sarif"))
    return _download(json.dumps(exports.scan_json(db, scan), indent=1), "application/json",
                     exports.safe_filename(*stem, ext="json"))


@router.get("/remediation-plans/{plan_id}/export")
def export_plan(plan_id: uuid.UUID, format: str = Query("json", pattern="^(json|csv)$"), db: Session = Depends(get_db),
                user: User = Depends(get_current_user)):
    plan = plan_for_user(db, plan_id, user)
    out = plan_out(db, plan)
    stem = (plan.scan.project.name, (plan.scan.commit_sha or "")[:7], f"plan-{plan.algorithm}-budget{plan.budget}")
    if format == "csv":
        return _download(exports.plan_csv(out), "text/csv; charset=utf-8", exports.safe_filename(*stem, ext="csv"))
    body = {"export": {"format_version": "1", "generated_at": exports.now_iso(), "generator": exports.GENERATOR},
            "commit_sha": plan.scan.commit_sha, "plan": json.loads(out.model_dump_json())}
    return _download(json.dumps(body, indent=1), "application/json", exports.safe_filename(*stem, ext="json"))
