import json
from pathlib import Path

import pytest

from app.dependency_graph.extract import extract_graph
from tests.test_remediation_api import API
from tests.test_remediation_api import scanned as rem_scanned

ROOT = Path(__file__).resolve().parents[2]


def sbom(client, sid):
    r = client.get(f"{API}/scans/{sid}/export?format=sbom")
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/vnd.cyclonedx+json")
    assert r.headers["content-disposition"].endswith('-sbom.cdx.json"')
    return r.json()


def test_scan_sbom_is_a_consistent_cyclonedx_document(client, monkeypatch):
    _, sid = rem_scanned(client, monkeypatch)
    b = sbom(client, sid)
    assert (b["bomFormat"], b["specVersion"], b["version"]) == ("CycloneDX", "1.5", 1) and b["serialNumber"].startswith("urn:uuid:")
    assert b["metadata"]["component"]["name"] == "acme/demo" and b["metadata"]["component"]["version"] == "e" * 40
    props = {p["name"]: p["value"] for p in b["metadata"]["properties"]}
    assert "may be missing" in props["reposentry:coverage"] and props["reposentry:scanState"] == "complete"
    refs = [c["bom-ref"] for c in b["components"]]
    assert len(refs) == len(set(refs)) == 10
    comp = {c["name"]: c for c in b["components"]}
    assert comp["lodash"]["purl"] == "pkg:npm/lodash@4.17.15" and comp["lodash"]["scope"] == "required"
    assert comp["mkdirp"]["scope"] == "optional" and {"name": "reposentry:directness", "value": "direct"} in comp["lodash"]["properties"]
    deps = {d["ref"]: d["dependsOn"] for d in b["dependencies"]}
    assert set(deps) == set(refs) and all(set(v) <= set(refs) for v in deps.values())
    assert deps[comp["mkdirp"]["bom-ref"]] == [comp["minimist"]["bom-ref"]] and deps[comp["lodash"]["bom-ref"]] == []


def test_scan_sbom_vulnerabilities_reference_real_components(client, monkeypatch):
    _, sid = rem_scanned(client, monkeypatch)
    b = sbom(client, sid)
    refs = {c["bom-ref"] for c in b["components"]}
    assert len(b["vulnerabilities"]) == 9 and len({v["bom-ref"] for v in b["vulnerabilities"]}) == 9
    assert all(v["affects"][0]["ref"] in refs for v in b["vulnerabilities"])
    lod = next(v for v in b["vulnerabilities"] if v["id"] == "CVE-2021-23337")
    assert lod["ratings"][0]["method"] == "CVSSv31" and lod["ratings"][0]["vector"].startswith("CVSS:3.1/") and lod["ratings"][0]["score"] == 9.8
    assert "4.17.21" in lod["recommendation"] and {"name": "reposentry:kevListed", "value": "unknown"} in lod["properties"]
    nofix = next(v for v in b["vulnerabilities"] if v["id"] == "CVE-2099-0001")
    assert "recommendation" not in nofix


def test_sbom_serial_number_is_stable_per_scan(client, monkeypatch):
    _, sid = rem_scanned(client, monkeypatch)
    assert sbom(client, sid)["serialNumber"] == sbom(client, sid)["serialNumber"]


def test_empty_scan_gives_an_empty_but_valid_sbom(client, monkeypatch):
    _, sid = rem_scanned(client, monkeypatch, files={}, raws={})
    b = sbom(client, sid)
    assert b["components"] == [] and b["dependencies"] == [] and b["vulnerabilities"] == [] and b["bomFormat"] == "CycloneDX"


# ---- the lockfile parser against a REAL, large npm lockfile (this repository's own frontend)
LOCK = ROOT / "frontend" / "package-lock.json"


@pytest.mark.skipif(not LOCK.exists(), reason="frontend lockfile not present")
def test_parser_handles_this_projects_real_package_lock():
    g = extract_graph(ROOT / "frontend")
    pj = json.loads((ROOT / "frontend" / "package.json").read_text())
    lock = json.loads(LOCK.read_text())
    assert lock["lockfileVersion"] >= 2 and len(g.packages) > 150
    direct = {k[2]: n for k, n in g.packages.items() if n.directness == "direct"}
    declared = {**pj["dependencies"], **pj["devDependencies"]}
    assert set(direct) == set(declared), set(declared) ^ set(direct)
    for name, rng in declared.items():
        assert direct[name].declared_range == rng
    assert direct["react"].scope == "prod" and direct["vitest"].scope == "dev" and direct["@xyflow/react"].scope == "prod"
    assert g.edges and all(s in g.packages and d in g.packages for s, d in g.edges)
    assert all(n.version and n.manifest_path == "package-lock.json" for n in g.packages.values())
    assert not g.truncated
    # every package that is not direct must be reachable from a direct one (no orphans from resolution mistakes)
    kids: dict = {}
    for s, d in g.edges:
        kids.setdefault(s, []).append(d)
    seen = {k for k, n in g.packages.items() if n.directness == "direct"}
    stack = list(seen)
    while stack:
        for c in kids.get(stack.pop(), []):
            if c not in seen:
                seen.add(c)
                stack.append(c)
    orphans = [k[2] for k in g.packages if k not in seen]
    assert orphans == [], orphans[:10]  # incl. peer dependencies, which npm 7+ installs automatically


SELF = ROOT / "docs" / "sbom.cdx.json"


@pytest.mark.skipif(not SELF.exists(), reason="self SBOM not generated")
def test_self_sbom_is_wellformed():
    b = json.loads(SELF.read_text())
    refs = [c["bom-ref"] for c in b["components"]]
    assert b["bomFormat"] == "CycloneDX" and len(refs) == len(set(refs)) > 200
    assert any(r.startswith("pkg:pypi/fastapi@") for r in refs) and any(r.startswith("pkg:npm/react@") for r in refs)
    assert all(set(d["dependsOn"]) <= set(refs) for d in b["dependencies"]) and b["vulnerabilities"] == []
    assert "no vulnerability scan" in json.dumps(b["metadata"]["properties"])
