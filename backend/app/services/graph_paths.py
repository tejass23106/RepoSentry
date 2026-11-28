from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import DependencyEdge, Package


def dependency_paths(db: Session, scan_id, package_id, max_paths: int = 3, max_depth: int = 8) -> list[list[str]]:
    """Up to a few paths from a direct dependency down to the package (FR-014)."""
    pk = {p.id: p for p in db.scalars(select(Package).where(Package.scan_id == scan_id))}
    if package_id not in pk:
        return []
    parents: dict = {}
    for e in db.scalars(select(DependencyEdge).where(DependencyEdge.scan_id == scan_id)):
        parents.setdefault(e.target_package_id, []).append(e.source_package_id)
    label = lambda i: f"{pk[i].name}@{pk[i].version}"  # noqa: E731
    paths: list[list[str]] = []
    steps = 0

    def walk(node, trail):
        nonlocal steps
        steps += 1
        if len(paths) >= max_paths or steps > 5000:
            return
        if pk[node].directness == "direct":
            paths.append([label(i) for i in reversed(trail)])
            return
        if len(trail) >= max_depth:
            return
        for par in sorted(parents.get(node, []), key=lambda i: label(i)):
            if par not in trail:
                walk(par, trail + [par])

    walk(package_id, [package_id])
    return paths
