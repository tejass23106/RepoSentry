"""Data model subset for Stage 1 (PRD 14): projects, scans, scan_tools."""
import uuid
from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, false, true, DateTime, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint, Uuid, text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def _now() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    __table_args__ = (UniqueConstraint("email", name="uq_users_email"),)
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(String(254), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    sessions: Mapped[list["AuthSession"]] = relationship(back_populates="user", cascade="all, delete-orphan")
    projects: Mapped[list["Project"]] = relationship(back_populates="owner")
    policies: Mapped[list["Policy"]] = relationship(back_populates="owner")


class AuthSession(Base):
    __tablename__ = "auth_sessions"
    __table_args__ = (UniqueConstraint("token_hash", name="uq_auth_sessions_token_hash"),)
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    csrf_token: Mapped[str] = mapped_column(String(64), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    user: Mapped[User] = relationship(back_populates="sessions")


class Project(Base):
    __tablename__ = "projects"
    __table_args__ = (UniqueConstraint("user_id", "repository_url", name="uq_projects_user_repository"),)
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=True)
    name: Mapped[str] = mapped_column(String(200))
    provider: Mapped[str] = mapped_column(String(20), default="github")
    repository_url: Mapped[str] = mapped_column(String(300))
    default_branch: Mapped[str | None] = mapped_column(String(200), nullable=True)
    retention_days: Mapped[int] = mapped_column(Integer, default=7)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    scans: Mapped[list["Scan"]] = relationship(
        back_populates="project", cascade="all, delete-orphan", order_by="Scan.created_at.desc()")
    owner: Mapped[User | None] = relationship(back_populates="projects")


class Scan(Base):
    __tablename__ = "scans"
    __table_args__ = (UniqueConstraint("project_id", "idempotency_key", name="uq_scans_project_idempotency"),)
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    commit_sha: Mapped[str | None] = mapped_column(String(40), nullable=True)
    branch: Mapped[str | None] = mapped_column(String(200), nullable=True)
    state: Mapped[str] = mapped_column(String(20), default="queued")  # queued|running|complete|partial|failed
    stage: Mapped[str] = mapped_column(String(30), default="queued")
    model_version: Mapped[str | None] = mapped_column(String(50), nullable=True)
    tool_coverage: Mapped[dict] = mapped_column(JSON, default=dict)
    idempotency_key: Mapped[str | None] = mapped_column(String(100), nullable=True)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    policy_snapshot: Mapped[dict | None] = mapped_column(JSON, nullable=True)  # the policy this scan was scored with
    feed_info: Mapped[dict] = mapped_column(JSON, default=dict)  # EPSS/KEV snapshots used (NFR-06)
    error_code: Mapped[str | None] = mapped_column(String(50), nullable=True)
    sanitized_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    findings: Mapped[list["Finding"]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    packages: Mapped[list["Package"]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    dependency_edges: Mapped[list["DependencyEdge"]] = relationship(cascade="all, delete-orphan")
    actions: Mapped[list["RemediationAction"]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    plans: Mapped[list["RemediationPlan"]] = relationship(back_populates="scan", cascade="all, delete-orphan",
                                                          order_by="RemediationPlan.created_at")
    project: Mapped[Project] = relationship(back_populates="scans")
    tools: Mapped[list["ScanTool"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", order_by="ScanTool.started_at")


class ScanTool(Base):
    """One execution record per scanner (FR-004)."""
    __tablename__ = "scan_tools"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    tool_name: Mapped[str] = mapped_column(String(30))
    tool_version: Mapped[str | None] = mapped_column(String(80), nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="queued")  # running|completed|failed|timed_out|skipped
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    finding_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    artifact_ref: Mapped[str | None] = mapped_column(String(300), nullable=True)
    error_code: Mapped[str | None] = mapped_column(String(50), nullable=True)
    sanitized_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    scan: Mapped[Scan] = relationship(back_populates="tools")


FINDING_FIELDS = (
    "category", "title", "description", "severity", "source_severity", "severity_source", "cve_id", "osv_id",
    "cwe_ids", "ecosystem", "package_purl", "package_name", "installed_version", "manifest_path", "file_path",
    "line_start", "line_end", "cvss_score", "cvss_vector", "cvss_version", "epss_probability", "epss_percentile",
    "epss_date", "kev_status", "kev_catalog_date", "fixed_version", "affected_range", "confidence", "reachability",
    "scanner_name", "scanner_version", "dedup_key", "dependency_scope", "directness", "context_source", "score",
    "score_band", "scoring_model_version", "score_breakdown", "score_computed_at", "source_metadata",
)


class Finding(Base):
    """Normalized finding (PRD 10.3). Immutable scan output: triage state lives in finding_triage."""
    __tablename__ = "findings"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    package_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("packages.id", ondelete="SET NULL"), nullable=True,
                                                         index=True)
    display_id: Mapped[str] = mapped_column(String(16), index=True)
    native_finding_id: Mapped[str | None] = mapped_column(String(300), nullable=True)
    category: Mapped[str] = mapped_column(String(20), index=True)
    title: Mapped[str] = mapped_column(Text)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(String(12), index=True)
    source_severity: Mapped[str | None] = mapped_column(String(30), nullable=True)
    severity_source: Mapped[str] = mapped_column(String(20), default="scanner")
    cve_id: Mapped[str | None] = mapped_column(String(30), index=True, nullable=True)
    osv_id: Mapped[str | None] = mapped_column(String(60), index=True, nullable=True)
    cwe_ids: Mapped[list] = mapped_column(JSON, default=list)
    ecosystem: Mapped[str | None] = mapped_column(String(30), nullable=True)
    package_purl: Mapped[str | None] = mapped_column(String(300), index=True, nullable=True)
    package_name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    installed_version: Mapped[str | None] = mapped_column(String(100), nullable=True)
    manifest_path: Mapped[str | None] = mapped_column(String(500), nullable=True)
    file_path: Mapped[str | None] = mapped_column(String(500), nullable=True)
    line_start: Mapped[int | None] = mapped_column(Integer, nullable=True)
    line_end: Mapped[int | None] = mapped_column(Integer, nullable=True)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(200), nullable=True)
    cvss_version: Mapped[str | None] = mapped_column(String(10), nullable=True)
    epss_probability: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_percentile: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_date: Mapped[str | None] = mapped_column(String(20), nullable=True)
    kev_status: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    kev_catalog_date: Mapped[str | None] = mapped_column(String(20), nullable=True)
    fixed_version: Mapped[str | None] = mapped_column(String(100), nullable=True)
    affected_range: Mapped[str | None] = mapped_column(Text, nullable=True)
    confidence: Mapped[str] = mapped_column(String(10), default="unknown")
    reachability: Mapped[str] = mapped_column(String(10), default="unknown")
    scanner_name: Mapped[str] = mapped_column(String(30), index=True)
    scanner_version: Mapped[str | None] = mapped_column(String(80), nullable=True)
    dedup_key: Mapped[str] = mapped_column(String(600))
    dependency_scope: Mapped[str | None] = mapped_column(String(10), nullable=True)
    directness: Mapped[str | None] = mapped_column(String(12), nullable=True)
    context_source: Mapped[str | None] = mapped_column(String(50), nullable=True)
    score: Mapped[float | None] = mapped_column(Float, index=True, nullable=True)
    score_band: Mapped[str | None] = mapped_column(String(12), index=True, nullable=True)
    scoring_model_version: Mapped[str | None] = mapped_column(String(50), nullable=True)
    score_breakdown: Mapped[dict] = mapped_column(JSON, default=dict)
    score_computed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    source_metadata: Mapped[dict] = mapped_column(JSON, default=dict)
    scan: Mapped[Scan] = relationship(back_populates="findings")
    evidence: Mapped[list["FindingEvidence"]] = relationship(back_populates="finding", cascade="all, delete-orphan")
    triage: Mapped["FindingTriage | None"] = relationship(back_populates="finding", cascade="all, delete-orphan",
                                                          uselist=False)


class FindingEvidence(Base):
    __tablename__ = "finding_evidence"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), index=True)
    source: Mapped[str] = mapped_column(String(30))
    source_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    rule_id: Mapped[str | None] = mapped_column(String(200), nullable=True)
    location: Mapped[str | None] = mapped_column(String(500), nullable=True)
    redacted_snippet: Mapped[str | None] = mapped_column(Text, nullable=True)
    raw_ref: Mapped[str | None] = mapped_column(String(300), nullable=True)
    retrieved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    finding: Mapped[Finding] = relationship(back_populates="evidence")


class FindingTriage(Base):
    """Local triage state, kept apart from scanner output (FR-013)."""
    __tablename__ = "finding_triage"
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), primary_key=True)
    status: Mapped[str] = mapped_column(String(20), default="open", index=True)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    finding: Mapped[Finding] = relationship(back_populates="triage")


class FeedSnapshot(Base):
    """Traceable EPSS / KEV data snapshot (PRD 14)."""
    __tablename__ = "feed_snapshots"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    source: Mapped[str] = mapped_column(String(10), index=True)  # epss | kev
    version_or_date: Mapped[str] = mapped_column(String(40))
    retrieved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    checksum: Mapped[str] = mapped_column(String(64))
    record_count: Mapped[int] = mapped_column(Integer, default=0)


class KevEntry(Base):
    __tablename__ = "kev_entries"
    snapshot_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("feed_snapshots.id", ondelete="CASCADE"), primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(30), primary_key=True)
    date_added: Mapped[str | None] = mapped_column(String(20), nullable=True)


class EpssScore(Base):
    __tablename__ = "epss_scores"
    snapshot_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("feed_snapshots.id", ondelete="CASCADE"), primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(30), primary_key=True, index=True)
    probability: Mapped[float] = mapped_column(Float)
    percentile: Mapped[float | None] = mapped_column(Float, nullable=True)
    score_date: Mapped[str | None] = mapped_column(String(20), nullable=True)


class Package(Base):
    """Package inventory / dependency graph node (FR-014)."""
    __tablename__ = "packages"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    ecosystem: Mapped[str] = mapped_column(String(30))
    name: Mapped[str] = mapped_column(String(200), index=True)
    version: Mapped[str] = mapped_column(String(100))
    purl: Mapped[str | None] = mapped_column(String(300), index=True, nullable=True)
    manifest_path: Mapped[str] = mapped_column(String(500), default="")
    directness: Mapped[str | None] = mapped_column(String(12), nullable=True)
    scope: Mapped[str | None] = mapped_column(String(10), nullable=True)
    declared_range: Mapped[str | None] = mapped_column(String(200), nullable=True)
    scan: Mapped[Scan] = relationship(back_populates="packages")


class DependencyEdge(Base):
    __tablename__ = "dependency_edges"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    source_package_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("packages.id", ondelete="CASCADE"), index=True)
    target_package_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("packages.id", ondelete="CASCADE"), index=True)
    relation_type: Mapped[str] = mapped_column(String(20), default="depends_on")
    requested_range: Mapped[str | None] = mapped_column(String(200), nullable=True)


class RemediationAction(Base):
    """Candidate package update (FR-015). Exists only when an advisory gives a fixed version."""
    __tablename__ = "remediation_actions"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    package_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("packages.id", ondelete="CASCADE"), index=True)
    display_id: Mapped[str] = mapped_column(String(16), index=True)
    target_version: Mapped[str] = mapped_column(String(100))
    update_class: Mapped[str] = mapped_column(String(10))
    compatibility: Mapped[str] = mapped_column(String(25))
    compatibility_evidence: Mapped[str] = mapped_column(Text)
    effort_units: Mapped[int] = mapped_column(Integer)
    covered_findings: Mapped[list] = mapped_column(JSON, default=list)  # finding ids this update resolves
    scan: Mapped[Scan] = relationship(back_populates="actions")
    package: Mapped[Package] = relationship()


class RemediationPlan(Base):
    """One algorithm's result for a budget; reproducible from its stored settings (FR-017, FR-018)."""
    __tablename__ = "remediation_plans"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    algorithm: Mapped[str] = mapped_column(String(20))  # cpsat | greedy | finding_first
    budget: Mapped[int] = mapped_column(Integer)
    solver_status: Mapped[str] = mapped_column(String(20))
    total_effort: Mapped[int] = mapped_column(Integer, default=0)
    risk_covered: Mapped[float] = mapped_column(Float, default=0.0)
    risk_total: Mapped[float] = mapped_column(Float, default=0.0)
    findings_covered: Mapped[int] = mapped_column(Integer, default=0)
    findings_total: Mapped[int] = mapped_column(Integer, default=0)
    runtime_ms: Mapped[int] = mapped_column(Integer, default=0)
    scoring_model_version: Mapped[str | None] = mapped_column(String(50), nullable=True)
    fallback: Mapped[str | None] = mapped_column(String(20), nullable=True)
    settings: Mapped[dict] = mapped_column(JSON, default=dict)
    excluded: Mapped[list] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    scan: Mapped[Scan] = relationship(back_populates="plans")
    plan_actions: Mapped[list["PlanAction"]] = relationship(back_populates="plan", cascade="all, delete-orphan",
                                                            order_by="PlanAction.order_index")


class PlanAction(Base):
    __tablename__ = "plan_actions"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    plan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("remediation_plans.id", ondelete="CASCADE"), index=True)
    action_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("remediation_actions.id", ondelete="CASCADE"), index=True)
    order_index: Mapped[int] = mapped_column(Integer)
    selection_reason: Mapped[str] = mapped_column(Text)
    marginal_risk: Mapped[float] = mapped_column(Float, default=0.0)
    unique_risk: Mapped[float] = mapped_column(Float, default=0.0)
    covered_ids: Mapped[list] = mapped_column(JSON, default=list)
    effort_units: Mapped[int | None] = mapped_column(Integer, nullable=True)  # effort under the plan's policy
    plan: Mapped[RemediationPlan] = relationship(back_populates="plan_actions")
    action: Mapped[RemediationAction] = relationship()


class Policy(Base):
    """FR-024: reusable scoring weights, effort classes and update constraints."""
    __tablename__ = "policies"
    __table_args__ = (UniqueConstraint("user_id", "name", name="uq_policies_user_name"),
                      Index("ix_policies_user_default", "user_id", unique=True,
                            postgresql_where=text("is_default = true"),
                            sqlite_where=text("is_default = 1")))
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=True)
    name: Mapped[str] = mapped_column(String(60))
    is_default: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    weights: Mapped[dict] = mapped_column(JSON)
    effort_table: Mapped[dict] = mapped_column(JSON)
    excluded_packages: Mapped[list] = mapped_column(JSON, default=list)
    only_constraint_consistent: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    owner: Mapped[User | None] = relationship(back_populates="policies")
