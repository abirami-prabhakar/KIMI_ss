from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


def utc_now() -> datetime:
    return datetime.now(UTC)


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid4().hex[:16]}"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"


class EvidenceKind(StrEnum):
    OBSERVED = "observed"
    INFERRED = "inferred"
    SIMULATED = "simulated"
    RECOMMENDED = "recommended"


class Reachability(StrEnum):
    REACHABLE = "reachable"
    CONDITIONALLY_REACHABLE = "conditionally_reachable"
    UNREACHABLE = "unreachable"
    UNKNOWN = "unknown"
    UNSUPPORTED = "unsupported"


class ScanStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class CandidateStatus(StrEnum):
    PROPOSED = "proposed"
    VALIDATED = "validated"
    REJECTED = "rejected"
    APPROVED = "approved"


class Evidence(BaseModel):
    id: str = Field(default_factory=lambda: new_id("ev"))
    kind: EvidenceKind
    source: str
    summary: str
    confidence: Confidence = Confidence.MEDIUM
    collected_at: datetime = Field(default_factory=utc_now)
    details: dict[str, Any] = Field(default_factory=dict)


class Component(BaseModel):
    id: str = Field(default_factory=lambda: new_id("cmp"))
    name: str
    version: str
    ecosystem: str
    purl: str
    direct: bool = True
    development: bool = False
    manifest_path: str
    licenses: list[str] = Field(default_factory=list)
    hashes: dict[str, str] = Field(default_factory=dict)


class Finding(BaseModel):
    id: str = Field(default_factory=lambda: new_id("fnd"))
    category: str
    title: str
    description: str
    severity: Severity
    confidence: Confidence
    component_purl: str | None = None
    advisory_id: str | None = None
    file_path: str | None = None
    line: int | None = None
    reachability: Reachability = Reachability.UNKNOWN
    risk_score: float = 0.0
    factors: dict[str, Any] = Field(default_factory=dict)
    evidence: list[Evidence] = Field(default_factory=list)
    remediation: str | None = None


class PatchCandidate(BaseModel):
    id: str = Field(default_factory=lambda: new_id("patch"))
    finding_id: str
    strategy: str
    title: str
    description: str
    target_version: str | None = None
    changed_files: list[str] = Field(default_factory=list)
    patch: str | None = None
    status: CandidateStatus = CandidateStatus.PROPOSED
    security_score: float = 0.0
    compatibility_score: float = 0.0
    operational_score: float = 0.0
    overall_score: float = 0.0
    validation_id: str | None = None
    rationale: list[str] = Field(default_factory=list)


class ValidationResult(BaseModel):
    id: str = Field(default_factory=lambda: new_id("val"))
    candidate_id: str
    provider: str
    isolated: bool
    status: str
    checks: dict[str, bool | str | float] = Field(default_factory=dict)
    logs: list[str] = Field(default_factory=list)
    started_at: datetime = Field(default_factory=utc_now)
    completed_at: datetime = Field(default_factory=utc_now)


class AttackPath(BaseModel):
    id: str = Field(default_factory=lambda: new_id("path"))
    name: str
    steps: list[str]
    base_probability: float = Field(ge=0, le=1)
    impact: float = Field(ge=0, le=1)
    controls: dict[str, float] = Field(default_factory=dict)


class SimulationResult(BaseModel):
    id: str = Field(default_factory=lambda: new_id("sim"))
    runs: int
    successful_runs: int
    modeled_success_rate: float
    confidence_interval: tuple[float, float]
    paths: list[dict[str, Any]]
    assumptions: list[str]
    evidence_kind: EvidenceKind = EvidenceKind.SIMULATED


class CodeReviewRequest(BaseModel):
    repository_path: str
    changed_files: list[str] = Field(default_factory=list)
    organization_id: str = "default"


class ScanRequest(BaseModel):
    repository_path: str
    organization_id: str = "default"
    repository_name: str | None = None
    commit_sha: str | None = None
    internet_exposed: bool = False
    business_criticality: float = Field(default=0.5, ge=0, le=1)
    generate_candidates: bool = True
    run_simulation: bool = True


class ScanReport(BaseModel):
    id: str = Field(default_factory=lambda: new_id("scan"))
    organization_id: str
    repository_name: str
    repository_path: str
    commit_sha: str | None = None
    status: ScanStatus = ScanStatus.QUEUED
    started_at: datetime = Field(default_factory=utc_now)
    completed_at: datetime | None = None
    languages: list[str] = Field(default_factory=list)
    manifests: list[str] = Field(default_factory=list)
    components: list[Component] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    candidates: list[PatchCandidate] = Field(default_factory=list)
    validations: list[ValidationResult] = Field(default_factory=list)
    simulation: SimulationResult | None = None
    sbom: dict[str, Any] = Field(default_factory=dict)
    summary: dict[str, Any] = Field(default_factory=dict)
    errors: list[str] = Field(default_factory=list)


class ApprovalRequest(BaseModel):
    candidate_id: str
    decision: str
    actor: str
    reason: str


class ApprovalRecord(BaseModel):
    id: str = Field(default_factory=lambda: new_id("approval"))
    scan_id: str
    candidate_id: str
    organization_id: str
    decision: str
    actor: str
    reason: str
    created_at: datetime = Field(default_factory=utc_now)


class AuditEvent(BaseModel):
    id: str = Field(default_factory=lambda: new_id("audit"))
    organization_id: str
    action: str
    actor: str
    resource_type: str
    resource_id: str
    outcome: str
    details: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=utc_now)


class RuntimeEvent(BaseModel):
    id: str = Field(default_factory=lambda: new_id("runtime"))
    organization_id: str = "default"
    repository_name: str
    scan_id: str | None = None
    candidate_id: str | None = None
    environment: str
    event_type: str
    signals: dict[str, float | int | str | bool] = Field(default_factory=dict)
    observed_at: datetime = Field(default_factory=utc_now)


class ObservationResult(BaseModel):
    event_id: str
    health: str
    anomalies: list[str] = Field(default_factory=list)
    recommended_action: str
    requires_human: bool
    evidence: list[Evidence] = Field(default_factory=list)
