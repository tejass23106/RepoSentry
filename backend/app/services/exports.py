"""FR-021: JSON (reproducibility bundle), CSV (spreadsheet) and SARIF 2.1.0 exports.
Everything exported was redacted before it was stored; exports add no new data about the repository."""
import csv
import io
import re
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import FINDING_FIELDS, Finding, FindingTriage, RemediationAction, RemediationPlan, Scan
from app.risk_engine.engine import MODEL_ID, WEIGHTS

GENERATOR = "RepoSentry 0.5"
LIMITATIONS = [
    "A scan covers only the scanners that ran; see tools[].status and scan.tool_coverage.",
    "Priority scores are a heuristic for sorting findings, not a probability of compromise.",
    "Unknown reachability and exposure are not treated as safe.",
    "Compatibility labels do not prove that a build or test passes.",
]
_SEVERITY_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note",
                   "unknown": "warning"}
_FORMULA = ("=", "+", "-", "@", "\t", "\r")


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def safe_filename(*parts: str, ext: str) -> str:
    stem = re.sub(r"[^A-Za-z0-9._-]+", "-", "-".join(p for p in parts if p))
    stem = re.sub(r"\.{2,}", ".", stem).strip("-.")[:100] or "export"
    return f"{stem}.{ext}"


def csv_cell(value):
    """Neutralise spreadsheet formula injection: text that starts like a formula gets a leading apostrophe."""
    if isinstance(value, str) and value.startswith(_FORMULA):
        return "'" + value
    return value


def _iso(dt):
    if dt is None:
        return None
    return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).isoformat()


def load_findings(db: Session, scan: Scan) -> list[tuple[Finding, str, str | None]]:
    rows = db.execute(select(Finding, FindingTriage.status, FindingTriage.note)
                      .outerjoin(FindingTriage, FindingTriage.finding_id == Finding.id)
                      .where(Finding.scan_id == scan.id)
                      .order_by(Finding.score.desc().nulls_last(), Finding.display_id)).all()
    return [(f, st or "open", note) for f, st, note in rows]


def finding_dict(f: Finding, status: str, note: str | None) -> dict:
    d = {"id": str(f.id), "display_id": f.display_id, "native_finding_id": f.native_finding_id,
         **{k: getattr(f, k) for k in FINDING_FIELDS if k not in ("dedup_key", "score_computed_at")},
         "score_computed_at": _iso(f.score_computed_at), "triage_status": status, "triage_note": note,
         "evidence": [{"source": e.source, "source_url": e.source_url, "rule_id": e.rule_id, "location": e.location,
                       "redacted_snippet": e.redacted_snippet, "raw_ref": e.raw_ref} for e in f.evidence]}
    return d


def scan_json(db: Session, scan: Scan) -> dict:
    project = scan.project
    findings = load_findings(db, scan)
    display = {str(f.id): f.display_id for f, _, _ in findings}
    actions = db.scalars(select(RemediationAction).where(RemediationAction.scan_id == scan.id)
                         .order_by(RemediationAction.display_id)).all()
    return {
        "export": {"format_version": "1", "generated_at": now_iso(), "generator": GENERATOR},
        "repository": {"provider": project.provider, "url": project.repository_url, "name": project.name},
        "scan": {"id": str(scan.id), "state": scan.state, "commit_sha": scan.commit_sha, "branch": scan.branch,
                 "started_at": _iso(scan.started_at), "finished_at": _iso(scan.finished_at),
                 "model_version": scan.model_version or MODEL_ID, "tool_coverage": scan.tool_coverage,
                 "feed_info": scan.feed_info, "error_code": scan.error_code},
        "tools": [{"name": t.tool_name, "version": t.tool_version, "status": t.status, "exit_code": t.exit_code,
                   "duration_ms": t.duration_ms, "finding_count": t.finding_count, "error_code": t.error_code}
                  for t in scan.tools],
        "scoring": {"model": MODEL_ID, "weights": (scan.policy_snapshot or {}).get("weights", WEIGHTS)},
        "policy": scan.policy_snapshot,
        "findings": [finding_dict(f, st, note) for f, st, note in findings],
        "remediation_candidates": [{
            "display_id": a.display_id, "package": a.package.name, "ecosystem": a.package.ecosystem,
            "manifest_path": a.package.manifest_path, "current_version": a.package.version,
            "target_version": a.target_version, "update_class": a.update_class, "compatibility": a.compatibility,
            "compatibility_evidence": a.compatibility_evidence, "effort_units": a.effort_units,
            "covered_findings": [display[i] for i in a.covered_findings if i in display]} for a in actions],
        "limitations": LIMITATIONS,
    }


CSV_COLUMNS = ["display_id", "category", "title", "severity", "score", "score_band", "triage_status", "scanner_name",
               "scanner_version", "cve_id", "osv_id", "cwe_ids", "package_name", "installed_version", "ecosystem",
               "manifest_path", "file_path", "line_start", "line_end", "cvss_score", "cvss_vector", "epss_probability",
               "epss_date", "kev_status", "kev_catalog_date", "fixed_version", "confidence", "reachability",
               "scoring_model_version"]


def scan_csv(db: Session, scan: Scan) -> str:
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow([*CSV_COLUMNS, "commit_sha", "scan_id", "exported_at"])
    stamp = now_iso()
    for f, st, note in load_findings(db, scan):
        d = finding_dict(f, st, note)
        row = []
        for col in CSV_COLUMNS:
            v = d[col]
            row.append(";".join(v) if col == "cwe_ids" else ("" if v is None else str(v).lower() if isinstance(v, bool) else v))
        w.writerow([csv_cell(v) for v in row] + [scan.commit_sha or "", str(scan.id), stamp])
    return out.getvalue()


def _rule_id(f: Finding) -> str:
    for e in f.evidence:
        if e.rule_id:
            return e.rule_id
    return f.cve_id or f.osv_id or f.native_finding_id or f.display_id


def scan_sarif(db: Session, scan: Scan) -> dict:
    """SARIF 2.1.0: one run per scanner. Rule and location mappings are kept where the finding has them."""
    by_tool: dict = {}
    for f, st, note in load_findings(db, scan):
        by_tool.setdefault(f.scanner_name, []).append((f, st, note))
    tools = {t.tool_name: t for t in scan.tools}
    runs = []
    for name, items in sorted(by_tool.items()):
        rules, index, results = [], {}, []
        for f, st, note in items:
            rid = _rule_id(f)
            if rid not in index:
                index[rid] = len(rules)
                rule = {"id": rid, "shortDescription": {"text": f.title[:200]},
                        "properties": {"tags": [f.category, *f.cwe_ids]}}
                url = next((e.source_url for e in f.evidence if e.source_url and e.source_url.startswith("https://")), None)
                if url:
                    rule["helpUri"] = url
                rules.append(rule)
            res = {"ruleId": rid, "ruleIndex": index[rid], "level": _SEVERITY_LEVEL.get(f.severity, "warning"),
                   "message": {"text": f.title}, "partialFingerprints": {"reposentry/displayId/v1": f.display_id},
                   "properties": {"severity": f.severity, "priorityScore": f.score, "priorityBand": f.score_band,
                                  "category": f.category, "cveId": f.cve_id, "osvId": f.osv_id, "fixedVersion": f.fixed_version,
                                  "packagePurl": f.package_purl, "kevListed": f.kev_status,
                                  "epssProbability": f.epss_probability, "triageStatus": st,
                                  "scoringModel": f.scoring_model_version}}
            if f.score is not None:
                res["rank"] = f.score
            path = f.file_path or f.manifest_path
            if path:
                loc = {"artifactLocation": {"uri": path, "uriBaseId": "%SRCROOT%"}}
                if f.line_start:
                    loc["region"] = {"startLine": f.line_start, **({"endLine": f.line_end} if f.line_end else {})}
                res["locations"] = [{"physicalLocation": loc}]
            if st in ("accepted_risk", "false_positive"):
                res["suppressions"] = [{"kind": "external", "status": "accepted",
                                        "justification": note or st.replace("_", " ")}]
            results.append(res)
        tool = tools.get(name)
        runs.append({
            "tool": {"driver": {"name": name, "version": (tool.tool_version if tool else None) or items[0][0].scanner_version,
                                "rules": rules}},
            "results": results,
            "invocations": [{"executionSuccessful": (tool.status == "completed") if tool else True,
                             "endTimeUtc": _iso(scan.finished_at)}],
            "versionControlProvenance": [{"repositoryUri": scan.project.repository_url, "revisionId": scan.commit_sha}],
            "originalUriBaseIds": {"%SRCROOT%": {"uri": "file:///repository/"}},
            "properties": {"scanId": str(scan.id), "scoringModel": scan.model_version or MODEL_ID,
                           "generator": GENERATOR, "generatedAt": now_iso()}})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": runs}


PLAN_CSV_COLUMNS = ["plan_algorithm", "solver_status", "budget", "order", "action_id", "package", "ecosystem",
                    "manifest_path", "current_version", "target_version", "update_class", "compatibility",
                    "effort_units", "covered_findings", "marginal_risk", "unique_risk", "reason"]


def plan_csv(plan_out) -> str:
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(PLAN_CSV_COLUMNS)
    for a in plan_out.actions:
        row = [plan_out.algorithm, plan_out.solver_status, plan_out.budget, a.order, a.display_id, a.package_name,
               a.ecosystem, a.manifest_path, a.current_version, a.target_version, a.update_class, a.compatibility,
               a.effort_units, ";".join(c.display_id for c in a.covered_findings), a.marginal_risk, a.unique_risk,
               a.selection_reason]
        w.writerow([csv_cell(v) for v in row])
    return out.getvalue()
