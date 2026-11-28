from app.normalization.common import rel_path
from app.normalization.model import EvidenceItem, NormalizedFinding

_DROP = {"Secret", "Match", "Line", "Author", "Email", "Message"}  # secret material and personal data stay out


def normalize_gitleaks(data, version: str | None, root: str) -> list[NormalizedFinding]:
    out = []
    for r in data if isinstance(data, list) else []:
        rule = r.get("RuleID") or "unknown-rule"
        path = rel_path(r.get("File"), root)
        ls, le = r.get("StartLine"), r.get("EndLine")
        fp = r.get("Fingerprint") or f"{r.get('Commit', '')}:{path}:{rule}:{ls}"
        out.append(NormalizedFinding(
            category="secret", title=f"Possible secret ({rule})",
            description=r.get("Description"),
            # Gitleaks reports no severity: documented category default, labelled as such.
            severity="high", source_severity=None, severity_source="category_default",
            scanner_name="gitleaks", scanner_version=version, native_finding_id=fp,
            dedup_key=f"secret|{fp}", file_path=path, line_start=ls, line_end=le,
            evidence=[EvidenceItem(source="gitleaks", snippet=f"Rule {rule} matched (value redacted)",
                                   raw_ref=fp, rule_id=rule, location=f"{path}:{ls}" if path else None)],
            source_metadata={k: v for k, v in r.items() if k not in _DROP},
        ))
    return out
