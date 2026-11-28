"""FR-008: merge only when a deterministic identity key matches; keep every source reference."""
from app.normalization.common import display_id
from app.normalization.model import NormalizedFinding

_FILL = ("cve_id", "osv_id", "cvss_score", "cvss_vector", "cvss_version", "fixed_version", "affected_range",
         "description")


def deduplicate(findings: list[NormalizedFinding]) -> list[NormalizedFinding]:
    groups: dict[str, NormalizedFinding] = {}
    for f in findings:
        base = groups.get(f.dedup_key)
        if base is None:
            groups[f.dedup_key] = f
            continue
        base.evidence.extend(f.evidence)
        for name in _FILL:
            if getattr(base, name) is None and getattr(f, name) is not None:
                setattr(base, name, getattr(f, name))
        base.cwe_ids = sorted({*base.cwe_ids, *f.cwe_ids})
        meta = base.source_metadata
        meta.setdefault("merged_sources", []).append(
            {"scanner": f.scanner_name, "native_finding_id": f.native_finding_id})
        if f.osv_id:
            meta["osv_ids"] = sorted({*meta.get("osv_ids", []), f.osv_id})
        meta["aliases"] = sorted({*meta.get("aliases", []), *f.source_metadata.get("aliases", [])})
    return sorted(groups.values(), key=lambda x: display_id(x.dedup_key))
