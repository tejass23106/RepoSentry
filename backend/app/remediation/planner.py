"""Build the optimization problem from stored scan data, run the algorithms, explain and persist the result."""
import time
from datetime import datetime, timezone

import ortools
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import (Finding, FindingTriage, Package, PlanAction, RemediationAction, RemediationPlan, Scan)
from app.optimizer.cpsat import solve_cpsat
from app.optimizer.greedy import solve_finding_first, solve_greedy
from app.optimizer.model import RISK_SCALE, Candidate, Problem, Solution
from app.remediation.compat import effort_for
from app.risk_engine.engine import MODEL_ID

ALGORITHMS = ("cpsat", "greedy", "finding_first")
ELIGIBLE_STATUSES = ("open", "acknowledged")
MAX_EXCLUSIONS = 500
SEED = 1
LIMITATIONS = [
    "Effort units are relative heuristics, not engineering hours.",
    "A listed fixed version does not prove the update is compatible; no build or test was run.",
    "Nothing is applied automatically. These are suggestions for maintainer review.",
    "Only dependency findings with an advisory-stated fixed version can be covered by an update.",
    "'FEASIBLE' means a valid plan within the time limit that is not proven optimal; 'HEURISTIC' plans carry no optimality claim.",
]


class Context:
    def __init__(self):
        self.findings: dict = {}      # eligible finding id -> Finding
        self.actions: dict = {}       # action id -> RemediationAction
        self.packages: dict = {}
        self.excluded: list = []
        self.stats: dict = {}
        self.effort: dict = {}


def build_problem(db: Session, scan: Scan, budget: int, only_consistent: bool, policy: dict) -> tuple[Problem, Context]:
    ctx = Context()
    table = policy["effort_table"]
    excluded_names = {n.lower() for n in policy.get("excluded_packages", [])}
    rows = db.execute(select(Finding, FindingTriage.status).outerjoin(FindingTriage, FindingTriage.finding_id == Finding.id)
                      .where(Finding.scan_id == scan.id, Finding.category == "dependency")).all()
    triaged_out = unscored = 0
    for f, st in rows:
        if (st or "open") not in ELIGIBLE_STATUSES:
            triaged_out += 1
        elif not f.score:
            unscored += 1
        else:
            ctx.findings[str(f.id)] = f
    ctx.stats = {"findings_triaged_out": triaged_out, "findings_unscored_or_zero": unscored}
    ctx.packages = {p.id: p for p in db.scalars(select(Package).where(Package.scan_id == scan.id))}
    candidates, covered_any = [], set()
    for a in db.scalars(select(RemediationAction).where(RemediationAction.scan_id == scan.id)
                        .order_by(RemediationAction.display_id)):
        ctx.actions[str(a.id)] = a
        pkg = ctx.packages[a.package_id]
        label = f"{pkg.name} {pkg.version} -> {a.target_version}"
        covers = frozenset(f for f in a.covered_findings if f in ctx.findings)
        ctx.effort[str(a.id)] = effort_for(a.update_class, a.compatibility, table)  # effort under THIS plan's policy
        if not covers:
            ctx.excluded.append({"kind": "action", "action_id": str(a.id), "display_id": a.display_id, "label": label,
                                 "reason": "no_eligible_findings", "detail": "Resolves no open, scored dependency findings."})
        elif pkg.name.lower() in excluded_names:
            ctx.excluded.append({"kind": "action", "action_id": str(a.id), "display_id": a.display_id, "label": label,
                                 "reason": "policy_excluded", "detail": f"Package '{pkg.name}' is excluded by policy '{policy['name']}'."})
        elif only_consistent and a.compatibility != "constraint_consistent":
            ctx.excluded.append({"kind": "action", "action_id": str(a.id), "display_id": a.display_id, "label": label,
                                 "reason": "policy_excluded",
                                 "detail": f"Policy allows only constraint-consistent updates; this one is '{a.compatibility}'."})
        else:
            candidates.append(Candidate(str(a.id), a.display_id, str(a.package_id), ctx.effort[str(a.id)], covers))
            covered_any |= covers
    for fid, f in ctx.findings.items():
        if fid not in covered_any:
            ctx.excluded.append({"kind": "finding", "finding_id": fid, "display_id": f.display_id, "label": f.title,
                                 "reason": "no_fixed_version" if not f.fixed_version else "no_eligible_candidate",
                                 "detail": "No advisory states a fixed version, so no update is proposed." if not f.fixed_version
                                 else "Every update that resolves it was excluded."})
    risks = {fid: round(f.score * RISK_SCALE) for fid, f in ctx.findings.items()}
    order = sorted(risks, key=lambda i: (-risks[i], ctx.findings[i].display_id, i))
    pairs = _incompatible_pairs(candidates, ctx)
    return Problem(risks, candidates, budget, pairs, order), ctx


def _incompatible_pairs(candidates, ctx) -> list:
    """Single-version ecosystems (PyPI): one environment cannot hold two versions of one package."""
    groups: dict = {}
    for c in candidates:
        pkg = ctx.packages[ctx.actions[c.id].package_id]
        if pkg.ecosystem == "PyPI":
            groups.setdefault((pkg.manifest_path, pkg.name.lower()), []).append(c)
    return [(a.id, b.id) for g in groups.values() for i, a in enumerate(g) for b in g[i + 1:] if a.instance != b.instance]


def _explain(p: Problem, ctx: Context, algorithm: str, status: str, sol: Solution):
    by_id = {c.id: c for c in p.candidates}
    ordered = sol.selected if algorithm != "cpsat" else sorted(
        sol.selected, key=lambda i: (-sum(p.risks[f] for f in by_id[i].covers), by_id[i].sort_key))
    seen: set = set()
    rows = []
    for aid in ordered:
        c = by_id[aid]
        marginal = sum(p.risks[f] for f in c.covers if f not in seen)
        others = set().union(*(by_id[o].covers for o in ordered if o != aid)) if len(ordered) > 1 else set()
        unique = sum(p.risks[f] for f in c.covers if f not in others)
        seen |= c.covers
        n, risk = len(c.covers), sum(p.risks[f] for f in c.covers) / RISK_SCALE
        if algorithm == "cpsat" and sol.fallback is None:
            head = "Part of the optimal combination" if status == "OPTIMAL" else \
                "Part of the best combination found within the time limit (not proven optimal)"
            why = f"{head}: resolves {n} finding(s) worth {risk:.1f} risk points for {c.effort} effort unit(s). Dropping it would leave {unique / RISK_SCALE:.1f} points uncovered."
        elif algorithm == "finding_first":
            why = f"Cheapest way to fix a high-priority finding it resolves; it also resolves {n} finding(s) in total ({risk:.1f} risk points) for {c.effort} unit(s)."
        else:
            why = f"Highest risk per effort at this step: {marginal / RISK_SCALE:.1f} new risk points for {c.effort} unit(s) ({marginal / RISK_SCALE / c.effort:.1f} per unit)."
        rows.append((aid, why, marginal / RISK_SCALE, unique / RISK_SCALE))
    return rows


def _exclusions(p: Problem, ctx: Context, algorithm: str, selected: list) -> list:
    by_id = {c.id: c for c in p.candidates}
    chosen = set(selected)
    used = {by_id[i].instance for i in chosen}
    adj: dict = {}
    for a, b in p.incompatible:
        adj.setdefault(a, set()).add(b), adj.setdefault(b, set()).add(a)
    out = list(ctx.excluded)
    for c in p.candidates:
        if c.id in chosen:
            continue
        a = ctx.actions[c.id]
        pkg = ctx.packages[a.package_id]
        entry = {"kind": "action", "action_id": c.id, "display_id": c.sort_key, "label": f"{pkg.name} {pkg.version} -> {a.target_version}"}
        dom = next((d for d in p.candidates if d.id != c.id and d.instance == c.instance and d.covers >= c.covers
                    and d.effort <= c.effort and (d.covers != c.covers or d.effort < c.effort or d.sort_key < c.sort_key)), None)
        if c.effort > p.budget:
            out.append({**entry, "reason": "over_budget", "detail": f"Needs {c.effort} effort units; the budget is {p.budget}."})
        elif dom:
            out.append({**entry, "reason": "dominated", "detail": f"{ctx.actions[dom.id].target_version} resolves at least the same findings for no more effort."})
        elif c.instance in used:
            out.append({**entry, "reason": "same_package_alternative", "detail": "Another target version of this package instance was selected."})
        elif adj.get(c.id, set()) & chosen:
            out.append({**entry, "reason": "incompatible", "detail": "Cannot be combined with a selected update."})
        else:
            out.append({**entry, "reason": "not_selected",
                        "detail": "Not part of the best combination found for this budget." if algorithm == "cpsat"
                        else "Remaining budget or new risk did not justify it at any step."})
    return out


def run_plan(db: Session, scan: Scan, algorithm: str, budget: int, only_consistent: bool, time_limit: float,
             policy: dict) -> RemediationPlan:
    problem, ctx = build_problem(db, scan, budget, only_consistent, policy)
    t = time.monotonic()
    fallback = None
    if algorithm == "cpsat":
        warm = solve_greedy(problem)  # warm start: the optimizer never begins below the greedy baseline
        sol = solve_cpsat(problem, time_limit, SEED, 1, hint=warm.selected)
        if sol.status in ("UNKNOWN", "ERROR", "INFEASIBLE"):  # no usable solution: fall back, and say so
            fallback = "greedy"
            sol = Solution(solve_greedy(problem).selected, sol.status, sol.runtime_ms, fallback)
    elif algorithm == "greedy":
        sol = solve_greedy(problem)
    else:
        sol = solve_finding_first(problem)
    runtime = int((time.monotonic() - t) * 1000)
    by_id = {c.id: c for c in problem.candidates}
    explained = _explain(problem, ctx, algorithm, sol.status, sol)
    union = set().union(*(by_id[a].covers for a in sol.selected)) if sol.selected else set()
    plan = RemediationPlan(
        scan_id=scan.id, algorithm=algorithm, budget=budget, solver_status=sol.status, fallback=fallback,
        total_effort=sum(by_id[a].effort for a in sol.selected), risk_covered=sum(problem.risks[f] for f in union) / RISK_SCALE,
        risk_total=sum(problem.risks.values()) / RISK_SCALE, findings_covered=len(union), findings_total=len(problem.risks),
        runtime_ms=runtime, scoring_model_version=MODEL_ID, created_at=datetime.now(timezone.utc),
        settings={"budget": budget, "only_constraint_consistent": only_consistent, "time_limit_seconds": time_limit,
                  "seed": SEED, "workers": 1, "risk_scale": RISK_SCALE, "effort_table": policy["effort_table"], "policy": policy,
                  "objective": "maximize covered risk, then minimize effort", "eligible_statuses": list(ELIGIBLE_STATUSES),
                  "ortools_version": ortools.__version__, "candidate_count": len(problem.candidates),
                  "incompatible_pairs": len(problem.incompatible), **ctx.stats})
    excl = _exclusions(problem, ctx, algorithm, sol.selected)
    plan.settings["excluded_truncated"] = max(0, len(excl) - MAX_EXCLUSIONS)
    plan.excluded = excl[:MAX_EXCLUSIONS]
    for i, (aid, why, marginal, unique) in enumerate(explained):
        plan.plan_actions.append(PlanAction(action_id=ctx.actions[aid].id, order_index=i, selection_reason=why,
                                            marginal_risk=marginal, unique_risk=unique, effort_units=by_id[aid].effort,
                                            covered_ids=sorted(by_id[aid].covers)))
    db.add(plan)
    db.commit()
    return plan
