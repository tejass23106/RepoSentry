"""Canonical finding schema (PRD 10.3)."""
from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class EvidenceItem:
    source: str                      # scanner or advisory source
    source_url: str | None = None
    snippet: str | None = None       # always redacted
    raw_ref: str | None = None       # native finding / advisory id
    rule_id: str | None = None
    location: str | None = None


@dataclass
class NormalizedFinding:
    category: str                    # sast | dependency | secret | iac | other
    title: str
    description: str | None
    severity: str                    # critical|high|medium|low|info|unknown
    source_severity: str | None
    scanner_name: str
    scanner_version: str | None
    native_finding_id: str | None
    dedup_key: str
    severity_source: str = "scanner"  # scanner | cvss | category_default
    cve_id: str | None = None
    osv_id: str | None = None
    cwe_ids: list[str] = field(default_factory=list)
    ecosystem: str | None = None
    package_purl: str | None = None
    package_name: str | None = None
    installed_version: str | None = None
    manifest_path: str | None = None
    file_path: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    cvss_score: float | None = None
    cvss_vector: str | None = None
    cvss_version: str | None = None
    fixed_version: str | None = None
    affected_range: str | None = None
    confidence: str = "unknown"      # high|medium|low|unknown (never invented)
    reachability: str = "unknown"    # unknown is not false
    evidence: list[EvidenceItem] = field(default_factory=list)
    source_metadata: dict = field(default_factory=dict)
    # context (inferred from manifests when available)
    dependency_scope: str | None = None   # prod | dev | None
    directness: str | None = None         # direct | transitive | None
    context_source: str | None = None
    # threat intelligence (None = not available, never 0)
    epss_probability: float | None = None
    epss_percentile: float | None = None
    epss_date: str | None = None
    kev_status: bool | None = None
    kev_catalog_date: str | None = None
    # risk score
    score: float | None = None
    score_band: str | None = None
    scoring_model_version: str | None = None
    score_breakdown: dict = field(default_factory=dict)
    score_computed_at: datetime | None = None
