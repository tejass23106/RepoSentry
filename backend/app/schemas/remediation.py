import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class PlanRequest(BaseModel):
    budget: int = Field(ge=0, le=1000)
    algorithm: Literal["all", "cpsat", "greedy", "finding_first"] = "all"
    only_constraint_consistent: bool = False
    time_limit_seconds: int = Field(10, ge=1, le=30)
    policy_id: uuid.UUID | None = None  # default: the policy the scan was made with


class CoveredFinding(BaseModel):
    id: str
    display_id: str
    title: str
    score: float | None
    severity: str


class PlanActionOut(BaseModel):
    order: int
    action_id: uuid.UUID
    display_id: str
    package_name: str
    ecosystem: str
    manifest_path: str
    current_version: str
    target_version: str
    update_class: str
    compatibility: str
    compatibility_evidence: str
    effort_units: int
    selection_reason: str
    marginal_risk: float
    unique_risk: float
    covered_findings: list[CoveredFinding]


class PlanOut(BaseModel):
    id: uuid.UUID
    scan_id: uuid.UUID
    algorithm: str
    budget: int
    solver_status: str
    fallback: str | None
    total_effort: int
    risk_covered: float
    risk_total: float
    risk_per_effort: float | None
    findings_covered: int
    findings_total: int
    action_count: int
    runtime_ms: int
    scoring_model_version: str | None
    settings: dict
    excluded: list[dict]
    limitations: list[str]
    actions: list[PlanActionOut]
    created_at: datetime


class PlanSet(BaseModel):
    plans: list[PlanOut]


class CandidateOut(BaseModel):
    action_id: uuid.UUID
    display_id: str
    package_name: str
    ecosystem: str
    manifest_path: str
    directness: str | None
    current_version: str
    target_version: str
    update_class: str
    compatibility: str
    compatibility_evidence: str
    effort_units: int
    covered_findings: list[CoveredFinding]
    covered_risk: float
