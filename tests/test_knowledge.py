from pathlib import Path

from kimi.domain import Component, Confidence, Finding, ScanReport, Severity
from kimi.services.knowledge import OrganizationalKnowledgeService
from kimi.storage import SQLiteStore


def test_shared_component_graph_and_blast_radius_cross_repositories(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "knowledge.db")
    purl = "pkg:npm/lodash@4.17.20"
    for repository in ("checkout", "billing"):
        component = Component(
            name="lodash",
            version="4.17.20",
            ecosystem="npm",
            purl=purl,
            manifest_path="package-lock.json",
        )
        finding = Finding(
            category="vulnerability",
            title="Command injection in lodash",
            description="Observed vulnerable version",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            advisory_id="GHSA-35jh-r3h4-6jhm",
            component_purl=purl,
            risk_score=78,
        )
        store.save_scan(
            ScanReport(
                organization_id="organization-a",
                repository_name=repository,
                repository_path=repository,
                components=[component],
                findings=[finding],
            )
        )

    knowledge = OrganizationalKnowledgeService(store)
    blast_radius = knowledge.blast_radius("organization-a")
    graph = knowledge.graph("organization-a")

    assert blast_radius[0]["repository_count"] == 2
    assert blast_radius[0]["repositories"] == ["billing", "checkout"]
    assert any(node["id"] == f"component:{purl}" for node in graph["nodes"])
    uses = [link for link in graph["links"] if link["type"] == "USES"]
    assert len(uses) == 2
