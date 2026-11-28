from app.normalization.common import cwe_list, rel_path, short_hash, snippet
from app.normalization.model import EvidenceItem, NormalizedFinding
from app.services.redaction import scrub_text

_SEV = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}


def normalize_semgrep(data: dict, version: str | None, root: str) -> list[NormalizedFinding]:
    out = []
    for r in data.get("results") or []:
        extra = r.get("extra") or {}
        meta = extra.get("metadata") or {}
        rule = r.get("check_id") or "unknown-rule"
        path = rel_path(r.get("path"), root)
        ls = (r.get("start") or {}).get("line")
        le = (r.get("end") or {}).get("line")
        lines = extra.get("lines")
        lines = None if (not lines or lines == "requires login") else lines
        src_sev = extra.get("severity")
        refs = meta.get("references") or []
        message = scrub_text(extra.get("message") or rule)  # rule messages can interpolate matched code
        out.append(NormalizedFinding(
            category="sast", title=message.split("\n")[0][:160], description=message,
            severity=_SEV.get(str(src_sev).upper(), "unknown"), source_severity=src_sev,
            scanner_name="semgrep", scanner_version=version, native_finding_id=f"{rule}:{path}:{ls}",
            dedup_key=f"sast|{rule}|{path}|{ls}-{le}|{short_hash(lines or '')}",
            cwe_ids=cwe_list(meta.get("cwe")), file_path=path, line_start=ls, line_end=le,
            confidence=str(meta.get("confidence", "unknown")).lower()
            if str(meta.get("confidence", "")).lower() in ("high", "medium", "low") else "unknown",
            evidence=[EvidenceItem(source="semgrep", source_url=refs[0] if refs else None,
                                   snippet=snippet(lines), raw_ref=rule, rule_id=rule,
                                   location=f"{path}:{ls}" if path else None)],
            source_metadata={"check_id": rule, "metadata": {k: v for k, v in meta.items() if k != "source-rule-url"}},
        ))
    return out
