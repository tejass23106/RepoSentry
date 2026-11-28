"""Persist the dependency inventory/graph, and make sure every dependency finding has a package node."""
import uuid

from sqlalchemy.orm import Session

from app.core.text import strip_nul
from app.dependency_graph.extract import DepGraph, PkgNode, pkey
from app.models import DependencyEdge, Package, Scan
from app.normalization.model import NormalizedFinding
from app.normalization.osv import make_purl


def finding_key(f) -> tuple:
    return pkey(f.ecosystem or "", f.manifest_path, f.package_name or "", f.installed_version or "")


def persist_graph(db: Session, scan: Scan, graph: DepGraph, findings: list[NormalizedFinding]) -> dict[tuple, uuid.UUID]:
    nodes = dict(graph.packages)
    for f in findings:  # ecosystems without a lockfile parser still get a node (unknown constraints)
        if f.category == "dependency" and f.package_name and f.installed_version and f.ecosystem:
            nodes.setdefault(finding_key(f), PkgNode(f.ecosystem, f.package_name, f.installed_version,
                                                     f.manifest_path or "", f.directness, f.dependency_scope))
    names = {finding_key(f): f.package_name for f in findings if f.category == "dependency" and f.package_name}
    ids: dict[tuple, uuid.UUID] = {}
    for key, n in nodes.items():
        row = Package(scan_id=scan.id, ecosystem=strip_nul(n.ecosystem), name=strip_nul(names.get(key, n.name)), version=strip_nul(n.version),
                      purl=strip_nul(make_purl(n.ecosystem, n.name, n.version)), manifest_path=strip_nul(n.manifest_path),
                      directness=n.directness, scope=n.scope, declared_range=strip_nul(n.declared_range))
        db.add(row)
        ids[key] = row.id = uuid.uuid4()
    db.flush()
    for (src, dst), rng in graph.edges.items():
        db.add(DependencyEdge(scan_id=scan.id, source_package_id=ids[src], target_package_id=ids[dst],
                              requested_range=strip_nul(rng)))
    db.commit()
    return ids
