from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal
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
    MODELED = "modeled"
    SIMULATED = "simulated"
    RECOMMENDED = "recommended"
    DEMONSTRATION = "demonstration"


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


class JobStatus(StrEnum):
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
    dependencies: list[str] = Field(default_factory=list)
    dependency_graph_complete: bool = False
    dependency_graph_source: str | None = None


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
    replacement_package: str | None = None
    registry_evidence: dict[str, Any] = Field(default_factory=dict)
    rationale: list[str] = Field(default_factory=list)


class ValidationResult(BaseModel):
    id: str = Field(default_factory=lambda: new_id("val"))
    candidate_id: str
    provider: str
    isolated: bool
    status: str
    checks: dict[str, bool | str | float] = Field(default_factory=dict)
    logs: list[str] = Field(default_factory=list)
    artifacts: dict[str, str] = Field(default_factory=dict)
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


class GitHubSyncRequest(BaseModel):
    organization_id: str
    github_owner: str
    repositories: list[str] = Field(default_factory=list, max_length=500)
    include_archived: bool = False
    max_repositories: int = Field(default=100, ge=1, le=500)
    rescan_interval_minutes: int = Field(default=1440, ge=15, le=43_200)
    internet_exposed: bool = False
    business_criticality: float = Field(default=0.5, ge=0, le=1)
    generate_candidates: bool = True
    run_simulation: bool = False


class GitHubRepositoryScanRequest(BaseModel):
    organization_id: str = "default"
    repository_url: str = Field(min_length=1, max_length=500)
    ref: str | None = Field(default=None, max_length=200)
    rescan_interval_minutes: int = Field(default=1440, ge=15, le=43_200)
    internet_exposed: bool = False
    business_criticality: float = Field(default=0.5, ge=0, le=1)
    generate_candidates: bool = True
    run_simulation: bool = False


class RepositoryRegistration(BaseModel):
    id: str = Field(default_factory=lambda: new_id("repo"))
    organization_id: str
    provider: str = "github"
    external_id: str
    full_name: str
    default_branch: str
    private: bool = False
    archived: bool = False
    html_url: str = ""
    local_path: str | None = None
    last_commit_sha: str | None = None
    last_scan_id: str | None = None
    rescan_interval_minutes: int = 1440
    next_scan_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)


class ScanJob(BaseModel):
    id: str = Field(default_factory=lambda: new_id("job"))
    organization_id: str
    provider: str = "github"
    repository_id: str
    repository_name: str
    remote_full_name: str
    ref: str
    commit_sha: str | None = None
    repository_path: str | None = None
    trigger: str
    delivery_id: str | None = None
    dedup_key: str
    status: JobStatus = JobStatus.QUEUED
    attempts: int = 0
    max_attempts: int = 3
    scheduled_at: datetime = Field(default_factory=utc_now)
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)
    scan_id: str | None = None
    error: str | None = None
    sync_warnings: list[str] = Field(default_factory=list)
    internet_exposed: bool = False
    business_criticality: float = 0.5
    generate_candidates: bool = True
    run_simulation: bool = False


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
    spdx: dict[str, Any] = Field(default_factory=dict)
    artifact_ids: list[str] = Field(default_factory=list)
    providers: dict[str, dict[str, Any]] = Field(default_factory=dict)
    summary: dict[str, Any] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


class ApprovalRequest(BaseModel):
    candidate_id: str
    decision: Literal["approve", "reject"]
    actor: str = Field(min_length=1, max_length=120)
    reason: str = Field(min_length=3, max_length=1000)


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


class AttackLabRequest(BaseModel):
    organization_id: str = "default"
    scenario: Literal[
        "malicious_install_script",
        "dependency_confusion",
        "typosquatting",
        "compromised_maintainer",
        "mcp_tool_poisoning",
    ]


class PullRequestReleaseRequest(BaseModel):
    organization_id: str = "default"
    scan_id: str
    candidate_id: str
    repository_full_name: str = Field(pattern=r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
    base_branch: str = Field(default="main", pattern=r"^[A-Za-z0-9._/-]+$")


class MergeReleaseRequest(BaseModel):
    organization_id: str = "default"
    expected_head_sha: str | None = Field(default=None, pattern=r"^[0-9a-f]{40}$")


class ReleaseRecord(BaseModel):
    id: str = Field(default_factory=lambda: new_id("release"))
    organization_id: str
    scan_id: str
    candidate_id: str
    repository_full_name: str
    base_branch: str
    head_branch: str
    pull_request_number: int | None = None
    pull_request_url: str | None = None
    head_sha: str | None = None
    status: str
    requires_human: bool
    provider: str = "github"
    details: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)


class DeploymentCreateRequest(BaseModel):
    organization_id: str = "default"
    release_id: str
    environment: str = Field(min_length=1, max_length=120)
    artifact_ref: str = Field(min_length=1, max_length=500)


class DeploymentObservationRequest(BaseModel):
    organization_id: str = "default"
    signals: dict[str, float | int | str | bool] = Field(default_factory=dict)


class RollbackRequest(BaseModel):
    organization_id: str = "default"
    reason: str = Field(min_length=3, max_length=1000)


class DeploymentRecord(BaseModel):
    id: str = Field(default_factory=lambda: new_id("deploy"))
    organization_id: str
    release_id: str
    repository_name: str
    environment: str
    artifact_ref: str
    provider_deployment_id: str | None = None
    revision: str | None = None
    status: str
    health: str = "unknown"
    provider: str = "signed-webhook"
    details: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)


class ArtifactRecord(BaseModel):
    id: str = Field(default_factory=lambda: new_id("artifact"))
    organization_id: str
    scan_id: str
    repository_name: str
    kind: Literal["cyclonedx", "spdx", "compliance", "executive_report"]
    media_type: str
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    payload: dict[str, Any]
    dsse_envelope: dict[str, Any] | None = None
    signature_status: Literal["signed", "unsigned"] = "unsigned"
    signer_key_id: str | None = None
    created_at: datetime = Field(default_factory=utc_now)


class ThreatGraphNode(BaseModel):
    organization_id: str
    key: str
    type: str
    label: str
    properties: dict[str, Any] = Field(default_factory=dict)
    provenance: list[dict[str, Any]] = Field(default_factory=list)
    first_seen: datetime = Field(default_factory=utc_now)
    last_seen: datetime = Field(default_factory=utc_now)
    observation_count: int = 1


class ThreatGraphEdge(BaseModel):
    organization_id: str
    source: str
    target: str
    relationship: str
    properties: dict[str, Any] = Field(default_factory=dict)
    provenance: list[dict[str, Any]] = Field(default_factory=list)
    first_seen: datetime = Field(default_factory=utc_now)
    last_seen: datetime = Field(default_factory=utc_now)
    observation_count: int = 1


class LearningOutcome(BaseModel):
    id: str = Field(default_factory=lambda: new_id("outcome"))
    organization_id: str
    repository_name: str
    scan_id: str
    candidate_id: str
    component_purl: str
    strategy: str
    target_version: str | None = None
    outcome_type: Literal[
        "validation",
        "human_decision",
        "release",
        "deployment",
        "runtime",
        "rollback",
    ]
    result: Literal["success", "failure", "approved", "rejected", "healthy", "critical"]
    weight: float = Field(default=1.0, ge=0.1, le=5.0)
    source: str
    details: dict[str, Any] = Field(default_factory=dict)
    occurred_at: datetime = Field(default_factory=utc_now)


class OutcomeFeedbackRequest(BaseModel):
    organization_id: str = "default"
    scan_id: str
    candidate_id: str
    result: Literal["success", "failure"]
    actor: str = Field(min_length=1, max_length=120)
    reason: str = Field(min_length=3, max_length=1000)


class AgentStepRecord(BaseModel):
    agent: str
    status: Literal["pending", "running", "completed", "blocked", "failed"] = "pending"
    allowed_tools: list[str] = Field(default_factory=list)
    output: dict[str, Any] = Field(default_factory=dict)
    evaluation: dict[str, Any] = Field(default_factory=dict)
    started_at: datetime | None = None
    completed_at: datetime | None = None
    error: str | None = None


class AgentRun(BaseModel):
    id: str = Field(default_factory=lambda: new_id("agent_run"))
    organization_id: str
    scan_id: str
    status: Literal["queued", "running", "completed", "blocked", "failed"] = "queued"
    current_step: int = 0
    steps: list[AgentStepRecord] = Field(default_factory=list)
    final_decision: str | None = None
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)
