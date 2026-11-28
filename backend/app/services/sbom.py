"""CycloneDX 1.5 JSON. Components come only from what RepoSentry parsed (npm lockfiles, pinned requirements files, and
packages named in scanner findings); the document says so, because an SBOM that implies completeness would mislead."""
import uuid
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import DependencyEdge, Finding, Package, Scan
from app.services.exports import GENERATOR

COVERAGE_NOTE = ("Components come from npm package-lock.json files, pinned requirements*.txt files and packages named in scanner findings. "
                 "Other ecosystems and unpinned requirements may be missing.")
_METHOD = {"3.1": "CVSSv31", "3.0": "CVSSv3"}


def build_bom(*, subject: dict, components: list[dict], depends: dict[str, set], vulns: list[dict], properties: list[dict], seed: str) -> dict:
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "serialNumber": "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, seed)),
        "metadata": {"timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                     "tools": {"components": [{"type": "application", "name": "RepoSentry", "version": GENERATOR.split()[-1]}]},
                     "component": subject, "properties": properties},
        "components": components,
        "dependencies": [{"ref": c["bom-ref"], "dependsOn": sorted(depends.get(c["bom-ref"], ()))} for c in components],
        "vulnerabilities": vulns,
    }


def _ref(ecosystem: str, name: str, version: str, purl: str | None) -> str:
    return purl or f"{ecosystem}:{name}@{version}"


def scan_sbom(db: Session, scan: Scan) -> dict:
    pk = list(db.scalars(select(Package).where(Package.scan_id == scan.id).order_by(Package.ecosystem, Package.name, Package.version)))
    by_ref: dict[str, dict] = {}
    ref_of: dict = {}
    for p in pk:
        ref = ref_of[p.id] = _ref(p.ecosystem, p.name, p.version, p.purl)
        c = by_ref.setdefault(ref, {"type": "library", "bom-ref": ref, "name": p.name, "version": p.version,
                                    **({"purl": p.purl} if p.purl else {}), "properties": []})
        c["properties"].append({"name": "reposentry:manifest", "value": p.manifest_path or "unknown"})
        if p.directness:
            c["properties"].append({"name": "reposentry:directness", "value": p.directness})
        if p.scope == "prod" or (p.scope == "dev" and "scope" not in c):
            c["scope"] = "required" if p.scope == "prod" else "optional"
    depends: dict[str, set] = {}
    for e in db.scalars(select(DependencyEdge).where(DependencyEdge.scan_id == scan.id)):
        if e.source_package_id in ref_of and e.target_package_id in ref_of:
            depends.setdefault(ref_of[e.source_package_id], set()).add(ref_of[e.target_package_id])
    vulns = []
    for f in db.scalars(select(Finding).where(Finding.scan_id == scan.id, Finding.package_id.is_not(None)).order_by(Finding.display_id)):
        if f.package_id not in ref_of:
            continue
        v = {"bom-ref": f"vuln-{f.display_id}", "id": f.cve_id or f.osv_id or f.display_id, "source": {"name": "OSV"},
             "description": f.title, "affects": [{"ref": ref_of[f.package_id]}],
             "properties": [{"name": "reposentry:displayId", "value": f.display_id}, {"name": "reposentry:priorityScore", "value": str(f.score)},
                            {"name": "reposentry:kevListed", "value": "unknown" if f.kev_status is None else str(f.kev_status).lower()}]}
        if f.cvss_score is not None and f.cvss_vector and f.cvss_version in _METHOD:
            v["ratings"] = [{"source": {"name": "OSV"}, "score": f.cvss_score, "severity": f.severity, "method": _METHOD[f.cvss_version], "vector": f.cvss_vector}]
        if f.fixed_version:
            v["recommendation"] = f"Update {f.package_name} to {f.fixed_version} or later after checking compatibility."
        vulns.append(v)
    subject = {"type": "application", "bom-ref": "repository", "name": scan.project.name, "version": scan.commit_sha or "unknown"}
    props = [{"name": "reposentry:scanId", "value": str(scan.id)}, {"name": "reposentry:scanState", "value": scan.state},
             {"name": "reposentry:coverage", "value": COVERAGE_NOTE}]
    return build_bom(subject=subject, components=list(by_ref.values()), depends=depends, vulns=vulns, properties=props, seed=f"reposentry:{scan.id}")
