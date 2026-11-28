import math
import re
import uuid
from datetime import datetime, timezone

from pydantic import BaseModel, ConfigDict, field_validator


class ProjectCreate(BaseModel):
    repository_url: str


class ScanToolOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    tool_name: str
    tool_version: str | None
    status: str
    exit_code: int | None
    duration_ms: int | None
    finding_count: int | None
    error_code: str | None
    sanitized_error: str | None


class ScanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    project_id: uuid.UUID
    commit_sha: str | None
    branch: str | None
    state: str
    stage: str
    tool_coverage: dict
    tools: list[ScanToolOut] = []
    feed_info: dict = {}
    cancel_requested: bool = False
    policy_snapshot: dict | None = None
    error_code: str | None
    sanitized_error: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    severity_counts: dict[str, int] | None = None
    total_findings: int | None = None


class ProjectOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    name: str
    provider: str
    repository_url: str
    default_branch: str | None
    created_at: datetime
    latest_scan: ScanOut | None = None


class ScanAccepted(BaseModel):
    scan_id: uuid.UUID
    state: str


TRIAGE_STATUSES = ("open", "acknowledged", "accepted_risk", "resolved", "false_positive")


class FindingRow(BaseModel):
    id: uuid.UUID
    display_id: str
    category: str
    title: str
    severity: str
    source_severity: str | None
    score: float | None
    score_band: str | None
    scanner_name: str
    scanner_version: str | None
    package_name: str | None
    installed_version: str | None
    file_path: str | None
    manifest_path: str | None
    line_start: int | None
    cve_id: str | None
    osv_id: str | None
    epss_probability: float | None
    epss_date: str | None
    kev_status: bool | None
    fixed_version: str | None
    status: str


class EvidenceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    source: str
    source_url: str | None
    rule_id: str | None
    location: str | None
    redacted_snippet: str | None
    raw_ref: str | None


class FindingDetail(FindingRow):
    scan_id: uuid.UUID
    description: str | None
    severity_source: str
    cwe_ids: list
    ecosystem: str | None
    package_purl: str | None
    line_end: int | None
    cvss_score: float | None
    cvss_vector: str | None
    cvss_version: str | None
    epss_percentile: float | None
    kev_catalog_date: str | None
    affected_range: str | None
    confidence: str
    reachability: str
    dependency_scope: str | None
    directness: str | None
    context_source: str | None
    scoring_model_version: str | None
    score_breakdown: dict
    score_computed_at: datetime | None
    source_metadata: dict
    evidence: list[EvidenceOut]
    triage_note: str | None
    feed_info: dict
    dependency_paths: list[list[str]] = []
    related: list[dict] = []


class FindingPage(BaseModel):
    items: list[FindingRow]
    total: int
    limit: int
    offset: int


class TriageIn(BaseModel):
    status: str
    note: str | None = None


class CancelOut(BaseModel):
    scan_id: uuid.UUID
    state: str
    cancel_requested: bool


_PKG = r"^[A-Za-z0-9@/._:-]+$"


class PolicyIn(BaseModel):
    name: str
    weights: dict[str, float]
    effort_table: dict[str, int]
    excluded_packages: list[str] = []
    only_constraint_consistent: bool = False

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        v = v.replace("\x00", "").strip()
        if not 1 <= len(v) <= 60:
            raise ValueError("Name must be 1 to 60 characters.")
        return v

    @field_validator("weights")
    @classmethod
    def _weights(cls, v: dict) -> dict:
        if set(v) != {"impact", "threat", "context", "evidence"}:
            raise ValueError("Weights must be exactly: impact, threat, context, evidence.")
        if any(not math.isfinite(x) or x < 0 or x > 1000 for x in v.values()) or sum(v.values()) <= 0:
            raise ValueError("Weights must be finite, not negative, and not all zero.")
        total = sum(v.values())
        return {k: round(x / total, 4) for k, x in v.items()}  # relative weights, stored as fractions of 1

    @field_validator("effort_table")
    @classmethod
    def _effort(cls, v: dict) -> dict:
        if set(v) != {"patch", "minor", "major", "conflict", "unknown"}:
            raise ValueError("Effort classes must be exactly: patch, minor, major, conflict, unknown.")
        if any(not 1 <= x <= 50 for x in v.values()):
            raise ValueError("Each effort value must be a whole number from 1 to 50.")
        return v

    @field_validator("excluded_packages")
    @classmethod
    def _pkgs(cls, v: list) -> list:
        out = list(dict.fromkeys(x.strip() for x in v if x.strip()))
        if len(out) > 100 or any(len(x) > 100 or not re.match(_PKG, x) for x in out):
            raise ValueError("Up to 100 package names (letters, digits and @ / . _ : - only, 100 characters each).")
        return out


class PolicyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    name: str
    is_default: bool
    weights: dict[str, float]
    effort_table: dict[str, int]
    excluded_packages: list[str]
    only_constraint_consistent: bool
    created_at: datetime
    updated_at: datetime

    @field_validator("created_at", "updated_at")
    @classmethod
    def _utc(cls, v: datetime) -> datetime:
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)  # same output on SQLite and PostgreSQL
