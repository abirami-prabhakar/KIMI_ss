from pathlib import Path

import pytest

from kimi.domain import ArtifactRecord, ScanReport, ScanStatus
from kimi.services.agent_orchestration import AgentContext, DurableAgentOrchestrator
from kimi.services.policy import ReleasePolicyEngine
from kimi.storage import SQLiteStore


def publish_required_artifacts(store: SQLiteStore, report: ScanReport) -> None:
    for index, kind in enumerate(
        ("cyclonedx", "spdx", "compliance", "executive_report"), start=1
    ):
        store.publish_artifact(
            ArtifactRecord(
                organization_id=report.organization_id,
                scan_id=report.id,
                repository_name=report.repository_name,
                kind=kind,
                media_type="application/json",
                sha256=f"{index:x}" * 64,
                payload={},
            )
        )


def test_agent_orchestration_is_durable_bounded_and_permissioned(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "kimi.db")
    report = ScanReport(
        organization_id="tenant-a",
        repository_name="demo",
        repository_path=".",
        status=ScanStatus.COMPLETED,
    )
    store.save_scan(report)
    publish_required_artifacts(store, report)
    orchestrator = DurableAgentOrchestrator(store, ReleasePolicyEngine())

    run = orchestrator.create(report)

    assert run.status == "completed"
    assert len(run.steps) == 6
    assert len(run.steps) <= orchestrator.max_steps
    assert all(step.status == "completed" for step in run.steps)
    assert all(step.evaluation["passed"] for step in run.steps)
    assert all(step.allowed_tools for step in run.steps)
    assert store.get_agent_run(run.id, "tenant-a") == run


def test_agent_run_can_resume_after_evidence_blocker_is_resolved(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "kimi.db")
    report = ScanReport(
        organization_id="tenant-a",
        repository_name="demo",
        repository_path=".",
        status=ScanStatus.RUNNING,
    )
    orchestrator = DurableAgentOrchestrator(store, ReleasePolicyEngine())
    run = orchestrator.create(report)
    assert run.status == "blocked"

    report.status = ScanStatus.COMPLETED
    publish_required_artifacts(store, report)
    resumed = orchestrator.resume(run, report)

    assert resumed.status == "completed"
    assert resumed.current_step == len(resumed.steps)


def test_agent_context_rejects_unlisted_tool(tmp_path: Path) -> None:
    context = AgentContext(
        report=ScanReport(
            organization_id="tenant-a",
            repository_name="demo",
            repository_path=".",
        ),
        store=SQLiteStore(tmp_path / "kimi.db"),
        policy=ReleasePolicyEngine(),
        allowed_tools=frozenset({"scan.inventory.read"}),
    )

    with pytest.raises(PermissionError):
        context.use("deployment.execute")
