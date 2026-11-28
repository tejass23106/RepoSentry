"""PRD 10.4: when identity is not certain enough to merge, keep findings separate and mark them 'possibly related'.
Nothing here merges, hides or re-scores a finding; it only adds a reviewable hint."""
from collections import defaultdict
from itertools import combinations

from app.normalization.common import display_id
from app.normalization.model import NormalizedFinding

NEAR_LINES = 3
MAX_PER_FILE = 200
MAX_LINKS = 10


def _link(links: dict, a: NormalizedFinding, b: NormalizedFinding, reason: str) -> None:
    links[id(a)].setdefault(display_id(b.dedup_key), reason)
    links[id(b)].setdefault(display_id(a.dedup_key), reason)


def _near(a: NormalizedFinding, b: NormalizedFinding) -> bool:
    a2, b2 = a.line_end or a.line_start, b.line_end or b.line_start
    return a.line_start <= b2 + NEAR_LINES and b.line_start <= a2 + NEAR_LINES


def mark_possibly_related(findings: list[NormalizedFinding]) -> None:
    links: dict = defaultdict(dict)
    sast = defaultdict(list)
    secrets = defaultdict(list)
    deps = defaultdict(list)
    for f in findings:
        if f.category == "sast" and f.file_path and f.line_start:
            sast[f.file_path].append(f)
        elif f.category == "secret" and f.file_path:
            secrets[(f.evidence[0].rule_id if f.evidence else None, f.file_path)].append(f)
        elif f.category == "dependency" and f.package_name and (f.cve_id or f.osv_id):
            deps[(f.ecosystem, f.package_name, f.cve_id or f.osv_id)].append(f)
    for fs in sast.values():
        fs = sorted(fs, key=lambda x: (x.line_start, x.dedup_key))[:MAX_PER_FILE]
        for a, b in combinations(fs, 2):
            if not _near(a, b):
                continue
            rule = {e.rule_id for e in a.evidence} & {e.rule_id for e in b.evidence} - {None}
            cwe = set(a.cwe_ids) & set(b.cwe_ids)
            if rule:
                _link(links, a, b, "Same rule on nearby lines of the same file.")
            elif cwe:
                _link(links, a, b, f"Nearby lines of the same file with the same weakness ({', '.join(sorted(cwe))}).")
    for fs in secrets.values():
        for a, b in combinations(fs, 2):
            _link(links, a, b, "Same secret rule in the same file (another line or commit).")
    for fs in deps.values():
        for a, b in combinations(fs, 2):
            if a.installed_version != b.installed_version:
                _link(links, a, b, f"Same advisory on another version of this package ({b.installed_version}).")
    for f in findings:
        mine = links.get(id(f))
        if mine:
            f.source_metadata["possibly_related"] = [{"display_id": k, "reason": v} for k, v in sorted(mine.items())[:MAX_LINKS]]
