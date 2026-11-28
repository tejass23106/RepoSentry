"""Dependency inventory and graph from lockfiles, read while the source exists (FR-014).
Supported: npm package-lock v1/v2/v3 (packages, edges, declared ranges) and pinned requirements*.txt (inventory only)."""
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

MAX_PACKAGES = 20_000
MAX_LOCK_BYTES = 20 * 1024 * 1024
_SKIP_DIRS = ("node_modules", ".git", ".venv", "venv")
_REQ = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*===?\s*([A-Za-z0-9.+!_-]+)")


def canon(ecosystem: str, name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "PyPI" else name


def pkey(ecosystem: str, manifest: str | None, name: str, version: str) -> tuple:
    return (ecosystem, manifest or "", canon(ecosystem, name), version)


@dataclass
class PkgNode:
    ecosystem: str
    name: str
    version: str
    manifest_path: str
    directness: str | None = None
    scope: str | None = None
    declared_range: str | None = None


@dataclass
class DepGraph:
    packages: dict = field(default_factory=dict)  # key -> PkgNode
    edges: dict = field(default_factory=dict)     # (src_key, dst_key) -> requested range
    truncated: bool = False

    def add(self, key, node: PkgNode, direct: bool, dev: bool, declared: str | None) -> None:
        if key not in self.packages and len(self.packages) >= MAX_PACKAGES:
            self.truncated = True
            return
        cur = self.packages.get(key) or node
        cur.directness = "direct" if direct or cur.directness == "direct" else "transitive"
        cur.scope = "dev" if (dev and cur.scope in (None, "dev")) else "prod"
        cur.declared_range = cur.declared_range or (declared if direct else None)
        self.packages[key] = cur

    def link(self, src, dst, rng) -> None:
        if src != dst and src in self.packages and dst in self.packages:
            self.edges.setdefault((src, dst), rng)


def _resolve(pk: dict, path: str, name: str) -> str | None:
    base = path
    while True:
        cand = (base + "/" if base else "") + "node_modules/" + name
        if cand in pk:
            return cand
        if not base:
            return None
        idx = base.rfind("node_modules/")
        base = base[:idx].rstrip("/") if idx >= 0 else ""


def _npm_v2(rel: str, lock: dict, g: DepGraph) -> None:
    pk = lock["packages"]
    root = pk.get("") or {}
    prod = {**(root.get("dependencies") or {}), **(root.get("optionalDependencies") or {})}
    dev = dict(root.get("devDependencies") or {})

    def usable(path, e):
        return bool(path) and "node_modules/" in path and not e.get("link") and bool(e.get("version"))

    for path, e in pk.items():
        if not usable(path, e):
            continue
        name = path.rsplit("node_modules/", 1)[1]
        top = path.count("node_modules/") == 1
        direct = top and (name in prod or name in dev)
        g.add(pkey("npm", rel, name, e["version"]), PkgNode("npm", name, e["version"], rel), direct,
              bool(e.get("dev")), prod.get(name) or dev.get(name))
    for path, e in pk.items():
        if not path or not usable(path, e):
            continue
        src = pkey("npm", rel, path.rsplit("node_modules/", 1)[1], e["version"])
        # npm 7+ installs peer dependencies, so they are real edges (and real range constraints)
        for dep, rng in {**(e.get("dependencies") or {}), **(e.get("optionalDependencies") or {}), **(e.get("peerDependencies") or {})}.items():
            dst_path = _resolve(pk, path, dep)
            if dst_path and usable(dst_path, pk[dst_path]):
                g.link(src, pkey("npm", rel, dep, pk[dst_path]["version"]), rng)


def _npm_v1(rel: str, lock: dict, pkg_json: dict, g: DepGraph) -> None:
    prod, dev = dict(pkg_json.get("dependencies") or {}), dict(pkg_json.get("devDependencies") or {})

    def add(deps, top):
        for name, e in (deps or {}).items():
            if e.get("version"):
                g.add(pkey("npm", rel, name, e["version"]), PkgNode("npm", name, e["version"], rel),
                      top and (name in prod or name in dev), bool(e.get("dev")), prod.get(name) or dev.get(name))
            add(e.get("dependencies"), False)

    def edges(deps, scopes):
        for name, e in (deps or {}).items():
            if not e.get("version"):
                continue
            chain = scopes + [e.get("dependencies") or {}]
            for req, rng in (e.get("requires") or {}).items():
                found = next((s[req] for s in reversed(chain) if req in s and s[req].get("version")), None)
                if found:
                    g.link(pkey("npm", rel, name, e["version"]), pkey("npm", rel, req, found["version"]), rng)
            edges(e.get("dependencies"), chain)

    add(lock.get("dependencies"), True)
    edges(lock.get("dependencies"), [lock.get("dependencies") or {}])


def _walk(root: Path, filename_ok):
    for base, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        for n in names:
            if filename_ok(n):
                yield Path(base) / n


def extract_graph(root: Path) -> DepGraph:
    g = DepGraph()
    for path in _walk(root, lambda n: n == "package-lock.json"):
        if path.stat().st_size > MAX_LOCK_BYTES:
            continue
        try:
            lock = json.loads(path.read_text())
            rel = str(path.relative_to(root))
            if "packages" in lock:
                _npm_v2(rel, lock, g)
            else:
                pj = path.parent / "package.json"
                _npm_v1(rel, lock, json.loads(pj.read_text()) if pj.is_file() else {}, g)
        except (ValueError, KeyError, TypeError, AttributeError):
            continue
    for path in _walk(root, lambda n: n.startswith("requirements") and n.endswith(".txt")):
        rel = str(path.relative_to(root))
        try:
            lines = path.read_text(errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            m = _REQ.match(line.split("#")[0].split(";")[0].strip())
            if m:  # an exact pin in a requirements file is both the declaration and the lock
                g.add(pkey("PyPI", rel, m.group(1), m.group(3)), PkgNode("PyPI", m.group(1), m.group(3), rel),
                      True, False, None)
    return g
