from app.normalization.common import SEVERITY, rel_path, snippet
from app.normalization.model import EvidenceItem, NormalizedFinding


def normalize_trivy(data: dict, version: str | None, root: str) -> list[NormalizedFinding]:
    out = []
    for res in data.get("Results") or []:
        target = rel_path(res.get("Target"), root)
        for m in res.get("Misconfigurations") or []:
            if m.get("Status", "FAIL") != "FAIL":
                continue
            rid = m.get("AVDID") or m.get("ID") or "unknown-check"
            cause = m.get("CauseMetadata") or {}
            ls, le = cause.get("StartLine") or None, cause.get("EndLine") or None
            code = "\n".join(line.get("Content", "") for line in (cause.get("Code") or {}).get("Lines") or [])
            sev = m.get("Severity")
            out.append(NormalizedFinding(
                category="iac", title=m.get("Title") or rid, description=m.get("Description") or m.get("Message"),
                severity=SEVERITY.get(str(sev).upper(), "unknown"), source_severity=sev,
                scanner_name="trivy", scanner_version=version, native_finding_id=rid,
                dedup_key=f"iac|{rid}|{target}|{cause.get('Resource', '')}|{ls}",
                file_path=target, line_start=ls, line_end=le,
                evidence=[EvidenceItem(source="trivy", source_url=m.get("PrimaryURL"), snippet=snippet(code),
                                       raw_ref=rid, rule_id=rid, location=f"{target}:{ls}" if ls else target)],
                source_metadata={"type": res.get("Type"), "class": res.get("Class"), "resolution": m.get("Resolution"),
                                 "resource": cause.get("Resource"), "provider": cause.get("Provider")},
            ))
    return out
