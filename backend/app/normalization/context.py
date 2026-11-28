"""Repository context inferred from manifests while the source still exists (PRD 11.2).
Only what a lockfile states is recorded; exposure and reachability are never inferred."""
import json
import os
from pathlib import Path

MAX_LOCK_BYTES = 20 * 1024 * 1024


def _direct_sets(lock_dir: Path, lock: dict) -> tuple[set[str], set[str]]:
    src = None
    pkg_json = lock_dir / "package.json"
    if pkg_json.is_file() and pkg_json.stat().st_size < 2_000_000:
        try:
            src = json.loads(pkg_json.read_text())
        except ValueError:
            src = None
    if src is None:
        src = (lock.get("packages") or {}).get("") or {}
    return set(src.get("dependencies") or {}), set(src.get("devDependencies") or {})


def extract_npm_context(root: Path) -> dict[tuple[str, str, str], tuple[str, str]]:
    """{(manifest_rel_path, name, version): (scope, directness)} from package-lock.json files."""
    out: dict[tuple[str, str, str], tuple[str, str]] = {}
    for base, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git")]
        if "package-lock.json" not in names:
            continue
        path = Path(base) / "package-lock.json"
        if path.stat().st_size > MAX_LOCK_BYTES:
            continue
        try:
            lock = json.loads(path.read_text())
        except ValueError:
            continue
        rel = str(path.relative_to(root))
        prod, dev = _direct_sets(path.parent, lock)
        direct = prod | dev
        if "packages" in lock:
            for key, entry in lock["packages"].items():
                if not key.startswith("node_modules/") or not entry.get("version"):
                    continue
                name = key.rsplit("node_modules/", 1)[1]
                top_level = key.count("node_modules/") == 1
                out[(rel, name, entry["version"])] = (
                    "dev" if entry.get("dev") else "prod",
                    "direct" if top_level and name in direct else "transitive")
        else:  # lockfile v1
            def walk(deps: dict, top: bool):
                for name, entry in (deps or {}).items():
                    if entry.get("version"):
                        out[(rel, name, entry["version"])] = (
                            "dev" if entry.get("dev") else "prod",
                            "direct" if top and name in direct else "transitive")
                    walk(entry.get("dependencies"), False)
            walk(lock.get("dependencies"), True)
    return out


def apply_context(findings, ctx: dict) -> None:
    for f in findings:
        if f.category != "dependency" or f.ecosystem != "npm":
            continue
        hit = ctx.get((f.manifest_path or "", f.package_name or "", f.installed_version or ""))
        if hit:
            f.dependency_scope, f.directness = hit
            f.context_source = "package-lock.json"
