from pathlib import Path

from kimi.domain import (
    Confidence,
    Finding,
    LearningOutcome,
    PatchCandidate,
    Severity,
)
from kimi.services.learning import OrganizationalLearningService
from kimi.storage import SQLiteStore


def outcome(result: str) -> LearningOutcome:
    return LearningOutcome(
        organization_id="tenant-a",
        repository_name="checkout",
        scan_id=f"scan-{result}",
        candidate_id=f"candidate-{result}",
        component_purl="pkg:npm/demo@1.0.0",
        strategy="minimum_safe_upgrade",
        outcome_type="validation",
        result=result,
        source="test",
    )


def test_learning_requires_minimum_history_and_caps_explainable_adjustment(
    tmp_path: Path,
) -> None:
    learning = OrganizationalLearningService(SQLiteStore(tmp_path / "kimi.db"))
    for _ in range(4):
        learning.record(outcome("failure"))
    finding = Finding(
        id="finding-1",
        category="vulnerability",
        title="Demo",
        description="Demo",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        component_purl="pkg:npm/demo@1.0.0",
    )
    candidate = PatchCandidate(
        finding_id=finding.id,
        strategy="minimum_safe_upgrade",
        title="Upgrade demo",
        description="Upgrade demo",
        operational_score=80,
        security_score=90,
        compatibility_score=90,
        overall_score=88,
    )

    result = learning.rerank("tenant-a", [candidate], [finding])

    assert result["adjusted_candidates"] == 1
    assert candidate.operational_score < 80
    assert candidate.operational_score >= 68
    assert "posterior success" in candidate.rationale[-1]


def test_learning_is_tenant_scoped_and_exposes_model_limitations(tmp_path: Path) -> None:
    learning = OrganizationalLearningService(SQLiteStore(tmp_path / "kimi.db"))
    learning.record(outcome("success"))

    own = learning.organization_summary("tenant-a")
    other = learning.organization_summary("tenant-b")

    assert own["outcomes"] == 1
    assert other["outcomes"] == 0
    assert own["trained_neural_model"] is False
    assert own["model"] == "bounded_beta_binomial"
