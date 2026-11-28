"""FR-015: candidate updates, only where an advisory states a fixed version. Never invents a 'latest safe' version."""
import hashlib

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.models import DependencyEdge, Finding, Package, RemediationAction, Scan
from app.remediation.compat import classify, effort_for
from app.remediation.versions import parse, resolves, update_class


def action_display_id(pkg: Package, target: str) -> str:
    key = f"{pkg.ecosystem}|{pkg.purl or pkg.name}|{pkg.manifest_path}|{target}"
    return "AC-" + hashlib.sha256(key.encode()).hexdigest()[:8].upper()


def build_candidates(db: Session, scan: Scan, effort_table: dict | None = None) -> list[RemediationAction]:
    db.execute(delete(RemediationAction).where(RemediationAction.scan_id == scan.id))
    findings = db.scalars(select(Finding).where(Finding.scan_id == scan.id, Finding.category == "dependency",
                                                Finding.package_id.is_not(None))).all()
    packages = {p.id: p for p in db.scalars(select(Package).where(Package.scan_id == scan.id))}
    edges = db.scalars(select(DependencyEdge).where(DependencyEdge.scan_id == scan.id)).all()
    parents: dict = {}
    for e in edges:
        src = packages[e.source_package_id]
        parents.setdefault(e.target_package_id, []).append((f"{src.name}@{src.version}", e.requested_range))
    by_pkg: dict = {}
    for f in findings:
        by_pkg.setdefault(f.package_id, []).append(f)
    out = []
    for pid, fs in by_pkg.items():
        pkg = packages[pid]
        cur = parse(pkg.version)
        targets = sorted({f.fixed_version for f in fs if f.fixed_version and parse(f.fixed_version)
                          and cur is not None and parse(f.fixed_version) > cur}, key=parse)
        for t in targets:
            covered = [f for f in fs if resolves((f.source_metadata or {}).get("affected_ranges"), f.fixed_version, t)]
            if not covered:
                continue
            uclass = update_class(pkg.version, t)
            label, evidence = classify(pkg.ecosystem, pkg.directness, pkg.declared_range, parents.get(pid, []), t, uclass)
            row = RemediationAction(
                scan_id=scan.id, package_id=pid, display_id=action_display_id(pkg, t), target_version=t,
                update_class=uclass, compatibility=label, compatibility_evidence=evidence,
                effort_units=effort_for(uclass, label, effort_table), covered_findings=sorted(str(f.id) for f in covered))
            db.add(row)
            out.append(row)
    db.commit()
    return out
