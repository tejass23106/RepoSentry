import uuid

from datetime import timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.auth import get_current_user
from app.core.errors import AppError
from app.db.session import get_db
from app.core.ownership import plan_for_user, scan_for_user
from app.models import DependencyEdge, Finding, Package, Policy, RemediationAction, RemediationPlan, Scan, User
from app.services.policies import default_snapshot, snapshot
from app.remediation.planner import ALGORITHMS, LIMITATIONS, run_plan
from app.schemas.remediation import (CandidateOut, CoveredFinding, PlanActionOut, PlanOut, PlanRequest, PlanSet)

router = APIRouter(dependencies=[Depends(get_current_user)])


def _scan(db: Session, scan_id: uuid.UUID, user: User) -> Scan:
    return scan_for_user(db, scan_id, user)


def _covered(db: Session, ids, scan_id: uuid.UUID) -> dict[str, CoveredFinding]:
    uids = [uuid.UUID(i) for i in ids]
    if not uids:
        return {}
    return {str(f.id): CoveredFinding(id=str(f.id), display_id=f.display_id, title=f.title, score=f.score,
                                      severity=f.severity)
            for f in db.scalars(select(Finding).where(Finding.id.in_(uids), Finding.scan_id == scan_id))}


def plan_out(db: Session, plan: RemediationPlan) -> PlanOut:
    finds = _covered(db, {i for pa in plan.plan_actions for i in pa.covered_ids}, plan.scan_id)
    actions = []
    for pa in plan.plan_actions:
        a, pkg = pa.action, pa.action.package
        actions.append(PlanActionOut(
            order=pa.order_index + 1, action_id=a.id, display_id=a.display_id, package_name=pkg.name,
            ecosystem=pkg.ecosystem, manifest_path=pkg.manifest_path, current_version=pkg.version,
            target_version=a.target_version, update_class=a.update_class, compatibility=a.compatibility,
            compatibility_evidence=a.compatibility_evidence, effort_units=pa.effort_units if pa.effort_units is not None else a.effort_units,
            selection_reason=pa.selection_reason, marginal_risk=pa.marginal_risk, unique_risk=pa.unique_risk,
            covered_findings=[finds[i] for i in pa.covered_ids if i in finds]))
    return PlanOut(
        id=plan.id, scan_id=plan.scan_id, algorithm=plan.algorithm, budget=plan.budget, solver_status=plan.solver_status,
        fallback=plan.fallback, total_effort=plan.total_effort, risk_covered=plan.risk_covered, risk_total=plan.risk_total,
        risk_per_effort=round(plan.risk_covered / plan.total_effort, 2) if plan.total_effort else None,
        findings_covered=plan.findings_covered, findings_total=plan.findings_total, action_count=len(actions),
        runtime_ms=plan.runtime_ms, scoring_model_version=plan.scoring_model_version, settings=plan.settings,
        excluded=plan.excluded, limitations=LIMITATIONS, actions=actions,
        created_at=plan.created_at if plan.created_at.tzinfo else plan.created_at.replace(tzinfo=timezone.utc))


@router.post("/scans/{scan_id}/remediation-plans", response_model=PlanSet, status_code=201)
def create_plans(scan_id: uuid.UUID, body: PlanRequest, db: Session = Depends(get_db),
                 user: User = Depends(get_current_user)):
    scan = _scan(db, scan_id, user)
    if scan.state not in ("complete", "partial"):
        raise AppError("SCAN_NOT_READY", "Plans can be generated once the scan has finished.", 409)
    if body.policy_id:
        p = db.scalar(select(Policy).where(Policy.id == body.policy_id, Policy.user_id == user.id))
        if not p:
            raise AppError("POLICY_NOT_FOUND", "Policy not found.", 404)
        policy = {**snapshot(p), "source": "request"}
    else:  # reproducible by default: the policy the scan itself was made with
        policy = {**(scan.policy_snapshot or default_snapshot()), "source": "scan"}
    only = body.only_constraint_consistent or policy["only_constraint_consistent"]
    algs = ALGORITHMS if body.algorithm == "all" else (body.algorithm,)
    plans = [run_plan(db, scan, a, body.budget, only, body.time_limit_seconds, policy) for a in algs]
    return PlanSet(plans=[plan_out(db, p) for p in plans])


@router.get("/scans/{scan_id}/remediation-plans", response_model=PlanSet)
def list_plans(scan_id: uuid.UUID, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    scan = _scan(db, scan_id, user)
    return PlanSet(plans=[plan_out(db, p) for p in reversed(scan.plans)])


@router.get("/remediation-plans/{plan_id}", response_model=PlanOut)
def get_plan(plan_id: uuid.UUID, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    plan = plan_for_user(db, plan_id, user)
    return plan_out(db, plan)


@router.get("/scans/{scan_id}/remediation-candidates")
def candidates(scan_id: uuid.UUID, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    _scan(db, scan_id, user)
    actions = db.scalars(select(RemediationAction).where(RemediationAction.scan_id == scan_id)).all()
    finds = _covered(db, {i for a in actions for i in a.covered_findings}, scan_id)
    out = []
    for a in actions:
        pkg = a.package
        cov = [finds[i] for i in a.covered_findings if i in finds]
        out.append(CandidateOut(
            action_id=a.id, display_id=a.display_id, package_name=pkg.name, ecosystem=pkg.ecosystem,
            manifest_path=pkg.manifest_path, directness=pkg.directness, current_version=pkg.version,
            target_version=a.target_version, update_class=a.update_class, compatibility=a.compatibility,
            compatibility_evidence=a.compatibility_evidence, effort_units=a.effort_units, covered_findings=cov,
            covered_risk=round(sum(c.score or 0 for c in cov), 1)))
    out.sort(key=lambda c: (-c.covered_risk / c.effort_units, c.display_id))
    nofix = db.scalars(select(Finding).where(Finding.scan_id == scan_id, Finding.category == "dependency",
                                             Finding.fixed_version.is_(None)).order_by(Finding.display_id)).all()
    return {"candidates": out,
            "no_fix_findings": [{"id": str(f.id), "display_id": f.display_id, "title": f.title, "score": f.score,
                                 "package": f"{f.package_name}@{f.installed_version}"} for f in nofix]}


@router.get("/scans/{scan_id}/dependencies")
def dependencies(scan_id: uuid.UUID, db: Session = Depends(get_db), vulnerable_only: bool = True,
                 q: str | None = Query(None, max_length=100), limit: int = Query(150, ge=1, le=500),
                 user: User = Depends(get_current_user)):
    """A filtered subgraph (never the whole graph): vulnerable packages plus the paths that lead to them."""
    _scan(db, scan_id, user)
    pk = {p.id: p for p in db.scalars(select(Package).where(Package.scan_id == scan_id))}
    edges = db.scalars(select(DependencyEdge).where(DependencyEdge.scan_id == scan_id)).all()
    findings = db.scalars(select(Finding).where(Finding.scan_id == scan_id, Finding.package_id.is_not(None))).all()
    by_pkg: dict = {}
    for f in findings:
        by_pkg.setdefault(f.package_id, []).append(f)
    maxscore = {i: max((f.score or 0) for f in fs) for i, fs in by_pkg.items()}
    needle = (q or "").lower()
    matches = [i for i, p in pk.items() if (not needle or needle in p.name.lower()) and (i in by_pkg or not vulnerable_only)]
    matches.sort(key=lambda i: (i not in by_pkg, -maxscore.get(i, 0), pk[i].directness != "direct", pk[i].name, pk[i].version))
    parents: dict = {}
    for e in edges:
        parents.setdefault(e.target_package_id, []).append(e.source_package_id)
    keep: list = []
    seen: set = set()
    truncated = False
    for start in matches:  # each match pulls in its ancestors (nearest first), capped by `limit`
        frontier, depth = [start], 0
        while frontier and depth <= 6:
            nxt = []
            for n in frontier:
                if n in seen:
                    continue
                if len(keep) >= limit:
                    truncated = True
                    continue
                seen.add(n), keep.append(n)
                nxt += sorted(parents.get(n, []), key=lambda i: pk[i].name)
            frontier, depth = nxt, depth + 1
    kept = set(keep)
    nodes = [{"id": f"pkg:{i}", "kind": "package", "name": pk[i].name, "version": pk[i].version,
              "ecosystem": pk[i].ecosystem, "directness": pk[i].directness, "scope": pk[i].scope,
              "manifest_path": pk[i].manifest_path, "finding_count": len(by_pkg.get(i, [])),
              "max_score": maxscore.get(i)} for i in keep]
    out_edges = [{"source": f"pkg:{e.source_package_id}", "target": f"pkg:{e.target_package_id}", "type": "depends_on",
                  "range": e.requested_range} for e in edges if e.source_package_id in kept and e.target_package_id in kept]
    for i in keep:
        for f in by_pkg.get(i, []):
            nodes.append({"id": f"adv:{f.id}", "kind": "advisory", "label": f.cve_id or f.osv_id or f.display_id,
                          "finding_id": str(f.id), "display_id": f.display_id, "severity": f.severity, "score": f.score})
            out_edges.append({"source": f"pkg:{i}", "target": f"adv:{f.id}", "type": "affected_by", "range": None})
    return {"nodes": nodes, "edges": out_edges, "total_packages": len(pk), "total_vulnerable_packages": len(by_pkg),
            "truncated": truncated}
