from pathlib import Path

from kimi.config import Settings
from kimi.domain import (
    ApprovalRequest,
    CandidateStatus,
    Confidence,
    Finding,
    PatchCandidate,
    ScanReport,
    Severity,
    ValidationResult,
)
from kimi.services.policy import ReleasePolicyEngine
from kimi.services.workflow import ScanWorkflow
from kimi.storage import SQLiteStore


def policy_report(severity: Severity = Severity.LOW) -> tuple[ScanReport, PatchCandidate]:
    finding = Finding(
        category="vulnerability",
        title="Test advisory",
        description="A verified test finding",
        severity=severity,
        confidence=Confidence.HIGH,
    )
    candidate = PatchCandidate(
        finding_id=finding.id,
        strategy="minimum_safe_upgrade",
        title="Upgrade dependency",
        description="Use the verified fixed version",
        target_version="1.2.3",
        registry_evidence={"status": "verified", "source": "test-registry"},
    )
    validation = ValidationResult(
        candidate_id=candidate.id,
        provider="test-isolated-provider",
        isolated=True,
        status="passed",
        checks={"dependency_resolution": True, "tests_passed": True},
    )
    candidate.validation_id = validation.id
    report = ScanReport(
        organization_id="policy-test",
        repository_name="checkout",
        repository_path="checkout",
        findings=[finding],
        candidates=[candidate],
        validations=[validation],
    )
    return report, candidate


def test_release_policy_allows_only_complete_low_risk_evidence() -> None:
    report, candidate = policy_report()
    decision = ReleasePolicyEngine().evaluate(report, candidate)
    assert decision.allowed is True
    assert decision.requires_human is False

    candidate.registry_evidence = {"status": "not_found"}
    blocked = ReleasePolicyEngine().evaluate(report, candidate)
    assert blocked.allowed is False
    assert any("registry" in reason for reason in blocked.reasons)


def test_human_approval_is_persisted_after_mandatory_evidence(
    tmp_path: Path,
) -> None:
    report, candidate = policy_report(Severity.HIGH)
    store = SQLiteStore(tmp_path / "policy.db")
    store.save_scan(report)
    workflow = ScanWorkflow(
        Settings(
            workspace_root=tmp_path,
            database_path=store.path,
            allow_local_execution=False,
            osv_api_url="https://invalid.local",
            monte_carlo_runs=100,
            cors_origins=(),
            enable_external_intel=False,
            enable_registry_intel=False,
        ),
        store,
    )

    approval, automation = workflow.approve(
        report.id,
        report.organization_id,
        ApprovalRequest(
            candidate_id=candidate.id,
            decision="approve",
            actor="security-owner",
            reason="Verified isolated evidence reviewed by the service owner",
        ),
    )

    assert approval.decision == "approve"
    assert automation.allowed is False
    persisted = store.get_scan(report.id, report.organization_id)
    assert persisted is not None
    assert persisted.candidates[0].status is CandidateStatus.APPROVED
    assert any(item.action == "candidate.decision" for item in store.list_audit("policy-test"))
