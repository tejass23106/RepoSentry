from sqlalchemy.orm import Session

from app.models import FINDING_FIELDS, Finding, FindingEvidence, Scan
from app.core.text import strip_nul
from app.normalization.common import display_id
from app.normalization.model import NormalizedFinding
from app.services.graph_store import finding_key


def persist_findings(db: Session, scan: Scan, findings: list[NormalizedFinding], package_ids: dict | None = None) -> None:
    for nf in findings:
        row = Finding(scan_id=scan.id, display_id=display_id(nf.dedup_key), native_finding_id=strip_nul(nf.native_finding_id),
                      package_id=(package_ids or {}).get(finding_key(nf)) if nf.category == "dependency" else None,
                      **{k: strip_nul(getattr(nf, k)) for k in FINDING_FIELDS})
        row.evidence = [FindingEvidence(source=strip_nul(e.source), source_url=strip_nul(e.source_url), rule_id=strip_nul(e.rule_id),
                                        location=strip_nul(e.location), redacted_snippet=strip_nul(e.snippet), raw_ref=strip_nul(e.raw_ref))
                        for e in nf.evidence]
        db.add(row)
    db.commit()
