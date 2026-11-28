#!/usr/bin/env python3
"""CycloneDX SBOM of RepoSentry's own dependencies (PRD SEC-09), from the committed lock files.
Run from the repository root:  python scripts/make_sbom.py   ->  docs/sbom.cdx.json
Vulnerability data is NOT included: scan this repository with RepoSentry itself (needs internet access) to add it."""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.dependency_graph.extract import extract_graph  # noqa: E402
from app.normalization.osv import make_purl  # noqa: E402
from app.services.sbom import build_bom  # noqa: E402


def main() -> None:
    comps: dict[str, dict] = {}
    depends: dict[str, set] = {}
    for line in (ROOT / "backend" / "requirements.lock").read_text().splitlines():
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;]+)", line)
        if m:
            purl = make_purl("PyPI", m.group(1), m.group(2))
            comps[purl] = {"type": "library", "bom-ref": purl, "name": m.group(1), "version": m.group(2), "purl": purl, "scope": "required",
                           "properties": [{"name": "reposentry:manifest", "value": "backend/requirements.lock"}]}
    g = extract_graph(ROOT / "frontend")
    ref = {}
    for key, n in g.packages.items():
        if key[1] != "package-lock.json":
            continue
        purl = make_purl("npm", n.name, n.version)
        ref[key] = purl
        c = comps.setdefault(purl, {"type": "library", "bom-ref": purl, "name": n.name, "version": n.version, "purl": purl, "properties": []})
        c["scope"] = "required" if n.scope == "prod" or c.get("scope") == "required" else "optional"
        c["properties"] += [{"name": "reposentry:manifest", "value": "frontend/package-lock.json"}, {"name": "reposentry:directness", "value": n.directness or "unknown"}]
    for (src, dst) in g.edges:
        if src in ref and dst in ref:
            depends.setdefault(ref[src], set()).add(ref[dst])
    bom = build_bom(subject={"type": "application", "bom-ref": "reposentry", "name": "RepoSentry", "version": "0.6"},
                    components=sorted(comps.values(), key=lambda c: c["bom-ref"]), depends=depends, vulns=[], seed="reposentry:self",
                    properties=[{"name": "reposentry:vulnerabilities", "value": "not included; no vulnerability scan was run"},
                                {"name": "reposentry:sources", "value": "backend/requirements.lock, frontend/package-lock.json"}])
    out = ROOT / "docs" / "sbom.cdx.json"
    out.write_text(json.dumps(bom, indent=1))
    print(f"{len(bom['components'])} components, {sum(len(d['dependsOn']) for d in bom['dependencies'])} dependency edges -> {out}")


if __name__ == "__main__":
    main()
