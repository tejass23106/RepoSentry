#!/usr/bin/env python3
"""RepoSentry evaluation harness (PRD section 18).

Input : one scan JSON export (GET /api/v1/scans/{id}/export?format=json) and a labels file.
Output: metrics for RQ1 (ranking), RQ2 (bundling), RQ3 (compatibility), normalization and deduplication quality,
        with the baselines and ablations the PRD requires, as JSON and Markdown.

labels.json
{
  "reference_weights": {"RS-XXXXXXXX": 10, ...},          # your ground-truth risk weight per finding (display id)
  "invalid_actions":   ["lodash@4.17.15->5.0.0", ...],      # updates you know are incompatible: name@current->target
  "expected_findings": [{"category": "dependency", "id": "CVE-2020-8203", "where": "lodash@4.17.15", "severity": "high"}],
  "duplicate_groups":  [["GHSA-aaa", "OSV-bbb"], ...]       # native ids that are the same issue
}
Everything is reported as measured; a missing label file section just skips that metric.
"""
import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from app.normalization.model import EvidenceItem, NormalizedFinding  # noqa: E402
from app.optimizer.cpsat import solve_cpsat  # noqa: E402
from app.optimizer.greedy import solve_finding_first, solve_greedy  # noqa: E402
from app.optimizer.model import RISK_SCALE, Candidate, Problem  # noqa: E402
from app.risk_engine.engine import score_finding  # noqa: E402

SEV_TO_CVSS = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 2.5, "info": 1.0, "unknown": 0.0}
KS = (1, 3, 5, 10, 20)


# ---------- rebuilding findings from an export ----------
def rebuild(d: dict) -> NormalizedFinding:
    keys = NormalizedFinding.__dataclass_fields__
    base = {k: d[k] for k in keys if k in d and k not in ("evidence", "dedup_key", "score_computed_at")}
    base.setdefault("dedup_key", d["display_id"])
    f = NormalizedFinding(**{k: base[k] for k in base if k in keys})
    f.evidence = [EvidenceItem(source=e["source"]) for e in d.get("evidence", [])]
    return f


def variant_scores(findings: list[dict], weights: dict | None = None) -> dict[str, dict[str, float]]:
    """Per-finding priority under the proposed model and each ablation."""
    out: dict[str, dict[str, float]] = {"proposed": {}, "no_context": {}, "no_threat": {}, "cvss_only": {}, "cvss_epss_kev": {}}
    for d in findings:
        key = d["display_id"]
        out["proposed"][key] = d["score"] or 0.0
        f = rebuild(d); f.dependency_scope = f.directness = None; score_finding(f, weights)
        out["no_context"][key] = f.score or 0.0
        f = rebuild(d); f.epss_probability = f.epss_percentile = f.kev_status = None; score_finding(f, weights)
        out["no_threat"][key] = f.score or 0.0
        cv = d["cvss_score"] if d["cvss_score"] is not None else SEV_TO_CVSS.get(d["severity"], 0.0)
        out["cvss_only"][key] = cv * 10
        out["cvss_epss_kev"][key] = (1000 if d["kev_status"] else 0) + (d["epss_probability"] or 0) * 100 + cv  # B: KEV, then EPSS, then CVSS
    return out


# ---------- RQ1: ranking ----------
def coverage_at_k(order: list[str], ref: dict[str, float]) -> dict[int, float]:
    total = sum(ref.values()) or 1.0
    return {k: round(sum(ref.get(i, 0) for i in order[:k]) / total, 3) for k in KS}


def k_for(order: list[str], ref: dict[str, float], target: float = 0.8) -> int | None:
    total, run = sum(ref.values()) or 1.0, 0.0
    for i, fid in enumerate(order, 1):
        run += ref.get(fid, 0)
        if run / total >= target:
            return i
    return None


def rq1(findings, scores, ref):
    rows = {}
    labels = {"cvss_only": "A: CVSS only", "cvss_epss_kev": "B: CVSS + EPSS + KEV", "proposed": "Proposed (RepoSentry v1)",
              "no_context": "Ablation: no context", "no_threat": "Ablation: no EPSS/KEV"}
    ids = [d["display_id"] for d in findings]
    for name, label in labels.items():
        order = sorted(ids, key=lambda i: (-scores[name][i], i))
        rows[label] = {"coverage_at_k": coverage_at_k(order, ref), "k_for_80pct": k_for(order, ref)}
    return rows


# ---------- RQ2 / RQ3: remediation ----------
def build_problem(export, scores, ref_ids, budget, allow=lambda c: True):
    eligible = {d["display_id"]: scores[d["display_id"]] for d in export["findings"]
                if d["category"] == "dependency" and d["triage_status"] in ("open", "acknowledged") and scores[d["display_id"]] > 0}
    risks = {i: round(s * RISK_SCALE) for i, s in eligible.items()}
    cands = []
    for c in export["remediation_candidates"]:
        covers = frozenset(i for i in c["covered_findings"] if i in risks)
        if covers and allow(c):
            cands.append(Candidate(c["display_id"], c["display_id"], f'{c["package"]}|{c["manifest_path"]}|{c["current_version"]}',
                                   c["effort_units"], covers))
    order = sorted(risks, key=lambda i: (-risks[i], i))
    return Problem(risks, cands, budget, [], order), eligible


def run_algo(p: Problem, algo: str, time_limit=5):
    if algo == "cpsat":
        g = solve_greedy(p)
        return solve_cpsat(p, time_limit, 1, 1, hint=g.selected)
    return solve_greedy(p) if algo == "greedy" else solve_finding_first(p)


def evaluate_plan(p, sol, ref, export):
    by = {c.id: c for c in p.candidates}
    chosen = [by[i] for i in sol.selected]
    covered = set().union(*(c.covers for c in chosen)) if chosen else set()
    effort = sum(c.effort for c in chosen)
    cmeta = {c["display_id"]: c for c in export["remediation_candidates"]}
    return {"actions": len(chosen), "effort": effort, "findings": len(covered), "ref_weight": sum(ref.get(i, 0) for i in covered),
            "objective": round(sum(p.risks[i] for i in covered) / RISK_SCALE, 1),  # what this run's risk scores say was covered
            "ref_per_effort": round(sum(ref.get(i, 0) for i in covered) / effort, 3) if effort else None,
            "status": sol.status, "runtime_ms": sol.runtime_ms,
            "keys": [f'{cmeta[c.id]["package"]}@{cmeta[c.id]["current_version"]}->{cmeta[c.id]["target_version"]}' for c in chosen]}


def rq2(export, scores, ref, budgets):
    rows = {}
    runs = [("Optimizer (CP-SAT), proposed risk", "cpsat", "proposed"), ("Greedy baseline, proposed risk", "greedy", "proposed"),
            ("Finding-by-finding baseline", "finding_first", "proposed"),
            ("Ablation: no bundling (= finding-by-finding)", "finding_first", "proposed"),
            ("Ablation: optimizer, CVSS-only risk", "cpsat", "cvss_only"), ("Ablation: optimizer, no context", "cpsat", "no_context"),
            ("Ablation: optimizer, no EPSS/KEV", "cpsat", "no_threat")]
    for label, algo, var in runs:
        rows[label] = {}
        for b in budgets:
            p, _ = build_problem(export, scores[var], ref, b)
            rows[label][b] = evaluate_plan(p, run_algo(p, algo), ref, export)
    # actions needed to reach 80% of the coverable reference weight
    p0, _ = build_problem(export, scores["proposed"], ref, 0)
    coverable = set().union(*(c.covers for c in p0.candidates)) if p0.candidates else set()
    target = 0.8 * sum(ref.get(i, 0) for i in coverable)
    max_b = sum(c.effort for c in p0.candidates)
    need = {}
    for label, algo in (("Optimizer (CP-SAT)", "cpsat"), ("Greedy baseline", "greedy"), ("Finding-by-finding baseline", "finding_first")):
        need[label] = None
        for b in range(0, max_b + 1):
            p, _ = build_problem(export, scores["proposed"], ref, b)
            r = evaluate_plan(p, run_algo(p, algo), ref, export)
            if r["ref_weight"] >= target > 0:
                need[label] = {"budget": b, "actions": r["actions"], "effort": r["effort"]}
                break
    return rows, need, {"coverable_findings": len(coverable), "coverable_ref_weight": sum(ref.get(i, 0) for i in coverable)}


def rq3(export, scores, ref, invalid, budgets):
    meta = {c["display_id"]: c for c in export["remediation_candidates"]}
    key = lambda c: f'{c["package"]}@{c["current_version"]}->{c["target_version"]}'  # noqa: E731
    policies = {"Compatibility-blind (all candidates)": lambda c: True,
                "Compatibility-aware (conflicts excluded)": lambda c: c["compatibility"] != "conflict",
                "Strict (constraint-consistent only)": lambda c: c["compatibility"] == "constraint_consistent"}
    out = {}
    max_b = sum(c["effort_units"] for c in meta.values())
    for name, allow in policies.items():
        sel = bad_sel = plans = bad_plans = 0
        for b in range(1, max_b + 1):
            p, _ = build_problem(export, scores["proposed"], ref, b, allow)
            r = evaluate_plan(p, run_algo(p, "cpsat", 2), ref, export)
            if not r["actions"]:
                continue
            plans += 1
            bad = [k for k in r["keys"] if k in invalid]
            sel += r["actions"]; bad_sel += len(bad); bad_plans += bool(bad)
        out[name] = {"plans": plans, "selected_actions": sel, "constraint_validity": round(1 - bad_sel / sel, 3) if sel else None,
                     "conflict_rate": round(bad_plans / plans, 3) if plans else None}
    tp = sum(1 for c in meta.values() if c["compatibility"] == "conflict" and key(c) in invalid)
    fp = sum(1 for c in meta.values() if c["compatibility"] == "conflict" and key(c) not in invalid)
    fn = sum(1 for c in meta.values() if c["compatibility"] != "conflict" and key(c) in invalid)
    out["conflict_label_quality"] = {"precision": round(tp / (tp + fp), 3) if tp + fp else None,
                                     "recall": round(tp / (tp + fn), 3) if tp + fn else None, "tp": tp, "fp": fp, "fn": fn}
    return out


# ---------- normalization and deduplication ----------
def finding_key(d):
    ev = (d.get("evidence") or [{}])[0].get("rule_id")
    if d["category"] == "dependency":
        return (d["category"], d["cve_id"] or d["osv_id"], f'{d["package_name"]}@{d["installed_version"]}')
    where = f'{d["file_path"]}:{d["line_start"]}' if d["line_start"] else d["file_path"]
    return (d["category"], ev or d["native_finding_id"], where)


def normalization(findings, expected):
    got = {finding_key(d): d for d in findings}
    exp = {(e["category"], e["id"], e["where"]): e for e in expected}
    hit = set(got) & set(exp)
    sev = [got[k]["severity"] == exp[k]["severity"] for k in hit if "severity" in exp[k]]
    return {"expected": len(exp), "found": len(got), "matched": len(hit),
            "precision": round(len(hit) / len(got), 3) if got else None, "recall": round(len(hit) / len(exp), 3) if exp else None,
            "severity_agreement": round(sum(sev) / len(sev), 3) if sev else None,
            "missed": sorted(map(str, set(exp) - set(got)))[:10], "unexpected": sorted(map(str, set(got) - set(exp)))[:10]}


def dedup(findings, groups):
    expected = [set(g) for g in groups]
    merged = []
    for d in findings:
        extra = {m["native_finding_id"] for m in d["source_metadata"].get("merged_sources", [])}
        if extra:
            merged.append({d["native_finding_id"], *extra})
    correct = [g for g in merged if any(g <= e for e in expected)]
    return {"merged_groups": len(merged), "correct": len(correct), "false_merges": len(merged) - len(correct),
            "precision": round(len(correct) / len(merged), 3) if merged else None,
            "duplicate_recall": round(sum(any(e <= g for g in merged) for e in expected) / len(expected), 3) if expected else None}


# ---------- reporting ----------
def pct(x):
    return "N/A" if x is None else f"{x:.3f}"


def markdown(r) -> str:
    L = [f"# RepoSentry evaluation: {r['dataset']['name']}", "", "## Run record", ""]
    for k, v in r["run"].items():
        L.append(f"- **{k}:** {v}")
    L += ["", "## Limitations", ""] + [f"- {x}" for x in r["limitations"]]
    if "rq1" in r:
        L += ["", "## RQ1: ranking quality (Risk Coverage@K, higher is better)", "", "| Ordering | " + " | ".join(f"@{k}" for k in KS) + " | K for 80% |", "|---|" + "---|" * (len(KS) + 1)]
        for name, v in r["rq1"].items():
            L.append(f"| {name} | " + " | ".join(pct(v["coverage_at_k"].get(k)) for k in KS) + f" | {v['k_for_80pct'] or 'N/A'} |")
    if "rq2" in r:
        bs = r["budgets"]
        L += ["", "## RQ2: remediation under an effort budget", "",
              "`ref` = ground-truth reference weight covered (the evaluation metric). `obj` = risk points covered under the risk scores that run optimized. "
              "An optimizer can only be expected to win on `obj`; it beats a baseline on `ref` only to the extent its risk scores agree with the labels.", "",
              "| Method | " + " | ".join(f"B={b}" for b in bs) + " |", "|---|" + "---|" * len(bs)]
        for name, byb in r["rq2"].items():
            L.append(f"| {name} | " + " | ".join(f"ref {byb[b]['ref_weight']} / obj {byb[b]['objective']} ({byb[b]['actions']} act, eff {byb[b]['effort']})" for b in bs) + " |")
        L += ["", f"Coverable by some update: {r['coverable']['coverable_findings']} findings, reference weight {r['coverable']['coverable_ref_weight']}.", "",
              "| Reach 80% of coverable weight | Budget | Updates | Effort |", "|---|---|---|---|"]
        for name, v in r["actions_for_80pct"].items():
            L.append(f"| {name} | " + (" | ".join(str(v[k]) for k in ("budget", "actions", "effort")) if v else "not reached | | ") + " |")
        stat = {s for byb in r["rq2"].values() for b in bs for s in [byb[b]["status"]]}
        L += ["", f"Solver statuses seen: {', '.join(sorted(stat))}."]
    if "rq3" in r:
        L += ["", "## RQ3: compatibility-aware selection (optimizer, every budget)", "", "| Policy | Plans | Selected updates | Constraint validity | Conflict rate |", "|---|---|---|---|---|"]
        for name, v in r["rq3"].items():
            if name != "conflict_label_quality":
                L.append(f"| {name} | {v['plans']} | {v['selected_actions']} | {pct(v['constraint_validity'])} | {pct(v['conflict_rate'])} |")
        q = r["rq3"]["conflict_label_quality"]
        L += ["", f"Conflict label vs ground truth: precision {pct(q['precision'])}, recall {pct(q['recall'])} (tp {q['tp']}, fp {q['fp']}, fn {q['fn']})."]
    if "normalization" in r:
        n, d = r["normalization"], r.get("dedup", {})
        L += ["", "## Normalization and deduplication", "", f"- Normalization: precision {pct(n['precision'])}, recall {pct(n['recall'])} ({n['matched']}/{n['expected']} expected, {n['found']} found), severity agreement {pct(n['severity_agreement'])}"]
        if d:
            L.append(f"- Deduplication: precision {pct(d['precision'])} ({d['correct']}/{d['merged_groups']} merged groups correct, {d['false_merges']} false merges), duplicate recall {pct(d['duplicate_recall'])}")
    return "\n".join(L) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--export", required=True, type=Path)
    ap.add_argument("--labels", required=True, type=Path)
    ap.add_argument("--budgets", type=int, nargs="+", default=[4, 8, 12, 20])
    ap.add_argument("--name", default=None)
    ap.add_argument("--out", type=Path, default=Path("research/results"))
    ap.add_argument("--note", action="append", default=[], help="extra limitation text to print in the report")
    a = ap.parse_args(argv)
    export, labels = json.loads(a.export.read_text()), json.loads(a.labels.read_text())
    ref = labels.get("reference_weights", {})
    findings = export["findings"]
    scores = variant_scores(findings, (export["scan"].get("policy") or {}).get("weights"))
    res = {"dataset": {"name": a.name or export["repository"]["name"]},
           "run": {"repository": export["repository"]["url"], "commit": export["scan"]["commit_sha"], "scan_state": export["scan"]["state"],
                   "scoring model": export["scoring"]["model"], "tools": ", ".join(f"{t['name']} {t['version']} ({t['status']})" for t in export["tools"]),
                   "feeds": json.dumps(export["scan"]["feed_info"]), "findings": len(findings),
                   "candidates": len(export["remediation_candidates"]), "evaluated": datetime.now(timezone.utc).isoformat(),
                   "scan started/finished": f"{export['scan']['started_at']} / {export['scan']['finished_at']}"},
           "limitations": ["Effort units are relative heuristics, not engineering hours.",
                           "Weights and cutoffs of the v1 score are hypotheses; this report does not claim universal superiority.",
                           "A listed fixed version does not prove runtime compatibility; the compatibility ground truth comes from the label file.",
                           "Public repositories may not represent production exposure.", *a.note], "budgets": a.budgets}
    if ref:
        res["rq1"] = rq1(findings, scores, ref)
        if export["remediation_candidates"]:
            res["rq2"], res["actions_for_80pct"], res["coverable"] = rq2(export, scores, ref, a.budgets)
            if "invalid_actions" in labels:
                res["rq3"] = rq3(export, scores, ref, set(labels["invalid_actions"]), a.budgets)
    if "expected_findings" in labels:
        res["normalization"] = normalization(findings, labels["expected_findings"])
    if "duplicate_groups" in labels:
        res["dedup"] = dedup(findings, labels["duplicate_groups"])
    a.out.mkdir(parents=True, exist_ok=True)
    stem = (a.name or export["repository"]["name"]).replace("/", "-").replace(" ", "-")
    (a.out / f"{stem}.json").write_text(json.dumps(res, indent=1, default=str))
    (a.out / f"{stem}.md").write_text(markdown(res))
    print(markdown(res))


if __name__ == "__main__":
    main()
