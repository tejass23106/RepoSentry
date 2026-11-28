from urllib.parse import quote

from app.intelligence.cvss import base_score_v3, cvss_version, severity_from_score
from app.normalization.common import SEVERITY, cwe_list, rel_path, snippet
from app.normalization.model import EvidenceItem, NormalizedFinding

_PURL = {"npm": "npm", "PyPI": "pypi", "Go": "golang", "Maven": "maven", "crates.io": "cargo",
         "RubyGems": "gem", "NuGet": "nuget", "Packagist": "composer"}


def make_purl(eco: str | None, name: str | None, ver: str | None) -> str | None:
    t = _PURL.get(eco or "")
    if not t or not name:
        return None
    if t == "npm" and name.startswith("@"):
        ns, _, n = name[1:].partition("/")
        path = f"%40{quote(ns)}/{quote(n)}"
    elif t == "maven" and ":" in name:
        g, _, a = name.partition(":")
        path = f"{quote(g)}/{quote(a)}"
    elif t == "pypi":
        path = quote(name.lower().replace("_", "-"))
    else:
        path = quote(name, safe="/")
    return f"pkg:{t}/{path}@{quote(ver)}" if ver else f"pkg:{t}/{path}"


def _version_key(v: str):
    from packaging.version import Version
    return Version(v)


def _ranges(vuln: dict, name: str | None, eco: str | None) -> list[tuple[str | None, str | None]]:
    out = []
    for aff in vuln.get("affected") or []:
        pkg = aff.get("package") or {}
        if pkg.get("name") != name or pkg.get("ecosystem") != eco:
            continue
        for rng in aff.get("ranges") or []:
            if rng.get("type") not in ("SEMVER", "ECOSYSTEM"):
                continue
            intro = fixed = None
            for ev in rng.get("events") or []:
                if "introduced" in ev:
                    intro = ev["introduced"]
                if "fixed" in ev:
                    fixed = ev["fixed"]
                    out.append((intro, fixed))
                    intro = None
            if intro is not None:
                out.append((intro, None))
    return out


def pick_fixed(ranges, installed: str | None) -> str | None:
    """Fixed version of the advisory range that contains the installed version. A lookup, never a guess."""
    fixed = sorted({f for _, f in ranges if f})
    if not fixed:
        return None
    if len(fixed) == 1:
        return fixed[0]
    try:
        cur = _version_key(installed or "")
        for intro, fx in ranges:
            if fx and (intro in (None, "0") or _version_key(intro) <= cur) and cur < _version_key(fx):
                return fx
    except Exception:
        pass
    return None


def normalize_osv(data: dict, version: str | None, root: str) -> list[NormalizedFinding]:
    out = []
    for res in data.get("results") or []:
        manifest = rel_path((res.get("source") or {}).get("path"), root)
        for pk in res.get("packages") or []:
            pkg = pk.get("package") or {}
            name, ver, eco = pkg.get("name"), pkg.get("version"), pkg.get("ecosystem")
            for v in pk.get("vulnerabilities") or []:
                osv_id = v.get("id")
                ids = [osv_id, *(v.get("aliases") or [])]
                cve = next((i for i in ids if i and i.upper().startswith("CVE-")), None)
                advisory = cve or osv_id
                vector = next((s.get("score") for s in v.get("severity") or []
                               if str(s.get("type", "")).startswith("CVSS_V3")), None)
                v4 = next((s.get("score") for s in v.get("severity") or []
                           if str(s.get("type", "")).startswith("CVSS_V4")), None)
                score = base_score_v3(vector)
                label = (v.get("database_specific") or {}).get("severity")
                if score is not None:
                    sev, sev_source = severity_from_score(score), "cvss"
                else:
                    sev, sev_source = SEVERITY.get(str(label).upper(), "unknown"), "scanner"
                vec = vector if score is not None else (v4 or vector)
                rngs = _ranges(v, name, eco)
                refs = v.get("references") or []
                url = next((r.get("url") for r in refs if r.get("type") == "ADVISORY"), None) \
                    or (f"https://osv.dev/vulnerability/{osv_id}" if osv_id else None)
                purl = make_purl(eco, name, ver)
                out.append(NormalizedFinding(
                    category="dependency", title=v.get("summary") or f"{advisory} in {name}",
                    description=v.get("details"), severity=sev, source_severity=label, severity_source=sev_source,
                    scanner_name="osv-scanner", scanner_version=version, native_finding_id=osv_id,
                    dedup_key=f"dep|{eco}|{purl or name}|{ver}|{advisory}",
                    cve_id=cve, osv_id=osv_id, cwe_ids=cwe_list((v.get("database_specific") or {}).get("cwe_ids")),
                    ecosystem=eco, package_purl=purl, package_name=name, installed_version=ver, manifest_path=manifest,
                    cvss_score=score, cvss_vector=vec, cvss_version=cvss_version(vec),
                    fixed_version=pick_fixed(rngs, ver),
                    affected_range="; ".join(f"introduced {i or '0'}" + (f", fixed {f}" if f else "") for i, f in rngs) or None,
                    evidence=[EvidenceItem(source="osv-scanner", source_url=url, snippet=snippet(v.get("summary")),
                                           raw_ref=osv_id, rule_id=osv_id, location=manifest)],
                    source_metadata={"aliases": v.get("aliases") or [], "osv_ids": [osv_id] if osv_id else [],
                                     "all_fixed_versions": sorted({f for _, f in rngs if f}),
                                     "affected_ranges": [[i, f] for i, f in rngs]},
                ))
    return out
