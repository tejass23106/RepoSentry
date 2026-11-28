"""Human-readable PDF report (PRD 8.4-G). Built only from redacted stored data.
ReportLab core fonts cover Latin-1, so other characters print as '?'; the JSON/CSV/SARIF exports keep the full text."""
import io
import re
from datetime import timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.models import RemediationAction, Scan
from app.services.exports import LIMITATIONS, load_findings, now_iso

TOP_FINDINGS, DETAILED, TOP_UPDATES = 40, 15, 15
INK, MUTED, LINE, HEAD = colors.HexColor("#17212B"), colors.HexColor("#5E6B75"), colors.HexColor("#DCE3E8"), colors.HexColor("#F1F4F6")
_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
STATUS_WORDS = {"OPTIMAL": "Optimal", "FEASIBLE": "Feasible, not proven optimal", "HEURISTIC": "Heuristic (no optimality claim)",
                "INFEASIBLE": "Infeasible", "UNKNOWN": "Unknown", "ERROR": "Solver error"}
ALGO = {"cpsat": "Optimizer (CP-SAT)", "greedy": "Greedy baseline", "finding_first": "Finding-by-finding baseline"}


def T(value, limit: int | None = None) -> str:
    """Make any stored text safe for a ReportLab paragraph: no markup injection, Latin-1 only, no control chars."""
    text = "" if value is None else str(value)
    text = _CTRL.sub("", text).replace("\u2192", "->")
    if limit and len(text) > limit:
        text = text[: limit - 1] + "..."
    return escape(text.encode("latin-1", "replace").decode("latin-1"))


def _styles():
    base = getSampleStyleSheet()
    s = {"body": ParagraphStyle("body", parent=base["BodyText"], fontName="Helvetica", fontSize=9, leading=12, textColor=INK, alignment=TA_LEFT),
         "small": ParagraphStyle("small", fontName="Helvetica", fontSize=7.5, leading=9.5, textColor=INK),
         "muted": ParagraphStyle("muted", fontName="Helvetica", fontSize=8, leading=10.5, textColor=MUTED),
         "h1": ParagraphStyle("h1", fontName="Helvetica-Bold", fontSize=20, leading=24, textColor=INK, spaceAfter=4),
         "h2": ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=12.5, leading=16, textColor=INK, spaceBefore=12, spaceAfter=5),
         "h3": ParagraphStyle("h3", fontName="Helvetica-Bold", fontSize=9.5, leading=12, textColor=INK, spaceBefore=8, spaceAfter=2),
         "mono": ParagraphStyle("mono", fontName="Courier", fontSize=7.5, leading=9.5, textColor=INK)}
    return s


def _table(rows, widths, st, header=True):
    cells = [[Paragraph(c if isinstance(c, str) else T(c), st["small"]) for c in r] for r in rows]
    t = Table(cells, colWidths=widths, repeatRows=1 if header else 0)
    style = [("GRID", (0, 0), (-1, -1), 0.4, LINE), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 4),
             ("RIGHTPADDING", (0, 0), (-1, -1), 4), ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
    if header:
        style.append(("BACKGROUND", (0, 0), (-1, 0), HEAD))
    t.setStyle(TableStyle(style))
    return t


def _bold(s: str) -> str:
    return f"<b>{T(s)}</b>"


def _when(dt) -> str:
    if dt is None:
        return "N/A"
    return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).strftime("%Y-%m-%d %H:%M UTC")


def build_pdf(db, scan: Scan) -> bytes:
    st = _styles()
    items = load_findings(db, scan)
    width = A4[0] - 30 * mm
    buf = io.BytesIO()
    sha7 = (scan.commit_sha or "")[:7] or "unknown"

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(15 * mm, 9 * mm, f"RepoSentry | {scan.project.name} @ {sha7} | advisory report")
        canvas.drawRightString(A4[0] - 15 * mm, 9 * mm, f"Page {doc.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=14 * mm, bottomMargin=16 * mm,
                            title=f"RepoSentry report: {scan.project.name}", author="RepoSentry")
    story = [Paragraph("RepoSentry assessment report", st["h1"]), Paragraph(T(scan.project.name), st["h3"])]
    meta = [[_bold("Repository"), T(scan.project.repository_url)], [_bold("Commit"), T(scan.commit_sha or "N/A")],
            [_bold("Branch"), T(scan.branch or "N/A")], [_bold("Scan state"), T(scan.state)],
            [_bold("Scan started / finished"), f"{_when(scan.started_at)} / {_when(scan.finished_at)}"],
            [_bold("Scoring model"), T(scan.model_version)], [_bold("Policy"), T((scan.policy_snapshot or {}).get("name", "built-in defaults"))], [_bold("Report generated"), T(now_iso()[:19].replace("T", " ") + " UTC")]]
    story += [Spacer(1, 4), _table(meta, [42 * mm, width - 42 * mm], st, header=False), Spacer(1, 6)]

    notes = ["This report is advisory and needs maintainer review. Priority scores sort findings for review; they are not a probability "
             "of compromise or a compliance result. Nothing was executed from the repository and no change was applied."]
    if scan.state == "partial":
        missing = [t.tool_name for t in scan.tools if t.status in ("failed", "timed_out", "skipped")]
        notes.append(f"<b>Partial scan.</b> {T(', '.join(missing) or 'Some scanners')} did not complete, so those categories are NOT covered.")
    if scan.state in ("failed", "cancelled"):
        notes.append(f"<b>This scan {T(scan.state)}.</b> {T(scan.sanitized_error or '')} Results below may be empty or incomplete.")
    story += [Paragraph(n, st["body"]) for n in notes]

    story += [Paragraph("Scanner coverage", st["h2"])]
    cov = [["Scanner", "Version", "State", "Raw results", "Note"]]
    for t in scan.tools:
        cov.append([T(t.tool_name), T(t.tool_version or "N/A"), T(t.status), T("N/A" if t.finding_count is None else t.finding_count), T(t.sanitized_error or "")])
    if len(cov) == 1:
        cov.append(["No scanner ran", "", "", "", ""])
    story += [_table(cov, [28 * mm, 40 * mm, 22 * mm, 22 * mm, width - 112 * mm], st),
              Paragraph("Cloning a repository is not a full scan: only the scanners listed as completed contributed results.", st["muted"])]

    fi = scan.feed_info or {}
    kev, epss = fi.get("kev") or {}, fi.get("epss") or {}
    story += [Paragraph("Threat intelligence feeds", st["h2"]),
              Paragraph(f"CISA KEV: {T(kev.get('status', 'not used'))}" + (f" (catalog {T(kev.get('catalog_date'))})" if kev.get("catalog_date") else "") +
                        f". EPSS: {T(epss.get('status', 'not used'))}. N/A means the value was not available; it never means zero or safe.", st["body"])]

    sev = {}
    cat = {}
    for f, _, _ in items:
        sev[f.severity] = sev.get(f.severity, 0) + 1
        cat[f.category] = cat.get(f.category, 0) + 1
    order = ["critical", "high", "medium", "low", "info", "unknown"]
    story += [Paragraph("Summary", st["h2"]),
              _table([["Severity"] + [o.capitalize() for o in order if o in sev] + ["Total"],
                      ["Findings"] + [str(sev[o]) for o in order if o in sev] + [str(len(items))]], None, st) if items else
              Paragraph("No findings were reported by the scanners that ran. That is not proof the repository is secure.", st["body"])]
    if cat:
        story += [Spacer(1, 4), Paragraph("By category: " + ", ".join(f"{T(k)} {v}" for k, v in sorted(cat.items())) +
                                          f". Known exploited (KEV): {sum(1 for f, _, _ in items if f.kev_status)}. With a known fix: {sum(1 for f, _, _ in items if f.fixed_version)}.", st["body"])]

    if items:
        story += [Paragraph(f"Top findings by priority (showing {min(TOP_FINDINGS, len(items))} of {len(items)})", st["h2"])]
        rows = [["ID", "Finding", "Priority", "Source", "Location / package", "Threat", "Fix", "Status"]]
        for f, status, _ in items[:TOP_FINDINGS]:
            where = f"{f.package_name}@{f.installed_version}" if f.package_name else (f"{f.file_path}:{f.line_start}" if f.line_start else f.file_path)
            threat = ("KEV " if f.kev_status else "") + (f"EPSS {f.epss_probability * 100:.1f}%" if f.epss_probability is not None else "EPSS N/A") if f.cve_id else "N/A"
            rows.append([T(f.display_id), f"{T(f.title, 90)}<br/>{T(f.severity)} {T(f.category)}", f"{T(f.score_band)} {T(f.score if f.score is not None else 'N/A')}",
                         T(f.scanner_name), T(where or "N/A", 60), T(threat), T(f.fixed_version or "No fix known"), T(status.replace("_", " "))])
        story += [_table(rows, [17 * mm, 52 * mm, 17 * mm, 19 * mm, 31 * mm, 18 * mm, 14 * mm, width - 168 * mm], st)]

        story += [Paragraph(f"Finding details (top {min(DETAILED, len(items))})", st["h2"])]
        for f, status, note in items[:DETAILED]:
            comps = (f.score_breakdown or {}).get("components", {})
            block = [Paragraph(f"{T(f.display_id)}  {T(f.title, 120)}", st["h3"]),
                     Paragraph(f"{T(f.severity)} severity, priority {T(f.score_band)} {T(f.score if f.score is not None else 'N/A')}, status {T(status.replace('_', ' '))}, "
                               f"{T(f.scanner_name)} {T(f.scanner_version or '')}" + (f", {T(f.cve_id)}" if f.cve_id else "") +
                               (f", {T(', '.join(f.cwe_ids))}" if f.cwe_ids else "") + f". Reachability: {T(f.reachability)}.", st["small"])]
            if f.description:
                block.append(Paragraph(T(f.description, 500), st["small"]))
            if comps:
                rr = [["Factor", "Value", "Weight", "Adds", "Basis"]]
                for k, c in comps.items():
                    rr.append([T(k.capitalize()), T(c["value"] if c["available"] else "Not available"), T(f"{c['effective_weight'] * 100:.0f}%" if c["available"] else "N/A"),
                               T(c["contribution"] if c["contribution"] is not None else "N/A"), T(c["source"], 80)])
                block.append(_table(rr, [22 * mm, 22 * mm, 16 * mm, 14 * mm, width - 74 * mm], st))
                if (f.score_breakdown or {}).get("kev_floor_applied"):
                    block.append(Paragraph("KEV override applied: the score was raised to the documented floor of 85.", st["small"]))
            for e in f.evidence[:2]:
                loc = f" ({T(e.location)})" if e.location else ""
                block.append(Paragraph(f"Evidence from {T(e.source)}{loc}: " + (f"<font face='Courier'>{T(e.redacted_snippet, 300)}</font>" if e.redacted_snippet else "no snippet"), st["small"]))
            block.append(Paragraph(f"Fix: {T(f.fixed_version or 'No fix known')}." + (f" Triage note: {T(note, 200)}" if note else ""), st["small"]))
            story.append(KeepTogether(block))

    actions = db.query(RemediationAction).filter(RemediationAction.scan_id == scan.id).all()
    if actions or scan.plans:
        story += [Paragraph("Remediation", st["h2"]),
                  Paragraph("Suggested package updates only. A listed fixed version does not prove an update is compatible and no build or test was run. "
                            "Effort units are relative heuristics, not engineering hours.", st["body"])]
    if actions:
        finds = {str(f.id): f.score or 0 for f, _, _ in items}
        ranked = sorted(actions, key=lambda a: (-sum(finds.get(i, 0) for i in a.covered_findings) / a.effort_units, a.display_id))[:TOP_UPDATES]
        rows = [["Package", "Update", "Class", "Compatibility", "Findings", "Effort"]]
        for a in ranked:
            rows.append([T(a.package.name), T(f"{a.package.version} -> {a.target_version}"), T(a.update_class),
                         f"{T(a.compatibility.replace('_', ' '))}<br/>{T(a.compatibility_evidence, 110)}", T(len(a.covered_findings)), T(a.effort_units)])
        story += [Paragraph(f"Candidate updates (top {len(ranked)} of {len(actions)} by risk per effort)", st["h3"]),
                  _table(rows, [28 * mm, 34 * mm, 14 * mm, width - 100 * mm, 14 * mm, 10 * mm], st)]
    latest = {}
    for p in scan.plans:
        latest[p.algorithm] = p
    if latest:
        rows = [["Algorithm", "Status", "Budget", "Effort used", "Findings covered", "Risk covered"]]
        for a, p in sorted(latest.items()):
            status = f"Solver gave no usable result; greedy plan shown" if p.fallback else STATUS_WORDS.get(p.solver_status, p.solver_status)
            rows.append([T(ALGO.get(a, a)), T(status), T(p.budget), T(p.total_effort), T(f"{p.findings_covered}/{p.findings_total}"), T(f"{p.risk_covered}/{p.risk_total}")])
        story += [Paragraph("Most recent plan per algorithm", st["h3"]), _table(rows, [40 * mm, 48 * mm, 16 * mm, 20 * mm, 26 * mm, width - 150 * mm], st)]

    story += [Paragraph("Limitations", st["h2"])] + [Paragraph("- " + T(x), st["body"]) for x in LIMITATIONS]
    story += [Spacer(1, 6), Paragraph("The complete data is available as JSON (reproducibility bundle), CSV and SARIF exports from the same scan.", st["muted"])]
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()
