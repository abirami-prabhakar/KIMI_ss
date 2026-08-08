from pathlib import Path

import pytest

from kimi.config import Settings
from kimi.domain import ApprovalRequest, ScanRequest
from kimi.services.policy import PolicyViolation
from kimi.services.workflow import ScanWorkflow
from kimi.storage import SQLiteStore

ROOT = Path(__file__).parents[1]
FIXTURE_RELATIVE = "tests/fixtures/vulnerable_app"


@pytest.mark.anyio
async def test_complete_scan_workflow(tmp_path: Path) -> None:
    settings = Settings(
        workspace_root=ROOT,
        database_path=tmp_path / "kimi.db",
        allow_local_execution=False,
        osv_api_url="https://invalid.local",
        monte_carlo_runs=1000,
        cors_origins=("http://localhost:5173",),
        enable_external_intel=False,
        enable_registry_intel=False,
        enable_exploit_intel=False,
    )
    store = SQLiteStore(settings.database_path)
    workflow = ScanWorkflow(settings, store)
    report = await workflow.run(
        ScanRequest(
            repository_path=FIXTURE_RELATIVE,
            internet_exposed=True,
            business_criticality=0.9,
        )
    )

    assert report.status.value == "completed"
    assert report.sbom["bomFormat"] == "CycloneDX"
    assert report.sbom["specVersion"] == "1.7"
    assert report.providers["sbom_validation"]["status"] == "valid"
    assert len(report.components) >= 3
    assert len(report.findings) >= 5
    assert report.candidates
    assert report.validations
    assert all(not item.isolated for item in report.validations)
    assert report.providers["vulnerability_intelligence"]["status"] == "disabled"
    assert all(item.advisory_id != "MAL-KIMI-DEMO-001" for item in report.findings)
    assert report.simulation is not None
    assert store.get_scan(report.id, "default") is not None
    assert store.list_audit("default")

    with pytest.raises(PolicyViolation):
        workflow.approve(
            report.id,
            "default",
            ApprovalRequest(
                candidate_id=report.candidates[0].id,
                decision="approve",
                actor="test-reviewer",
                reason="Attempt approval without passing isolated evidence",
            ),
        )
