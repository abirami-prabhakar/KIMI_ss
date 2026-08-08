from pathlib import Path

from kimi.domain import Component, Confidence, Evidence, EvidenceKind, Finding, ScanReport, Severity
from kimi.services.threat_graph import ThreatIntelligenceGraph
from kimi.storage import SQLiteStore


def report() -> ScanReport:
    component = Component(
        name="demo",
        version="1.0.0",
        ecosystem="npm",
        purl="pkg:npm/demo@1.0.0",
        manifest_path="package-lock.json",
        dependency_graph_complete=True,
        dependency_graph_source="package-lock.json",
    )
    finding = Finding(
        category="vulnerability",
        title="Demo vulnerability",
        description="Observed from a provider",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        component_purl=component.purl,
        advisory_id="GHSA-DEMO",
        factors={"aliases": ["CVE-2026-1000"], "cisa_kev": True},
        evidence=[
            Evidence(
                kind=EvidenceKind.OBSERVED,
                source="OSV.dev",
                summary="Provider response",
            )
        ],
    )
    return ScanReport(
        id="scan-1",
        organization_id="tenant-a",
        repository_name="checkout",
        repository_path=".",
        components=[component],
        findings=[finding],
    )


def test_threat_graph_persists_temporal_nodes_edges_and_provenance(tmp_path: Path) -> None:
    graph = ThreatIntelligenceGraph(SQLiteStore(tmp_path / "kimi.db"))
    scan = report()

    first = graph.ingest(scan)
    graph.ingest(scan.model_copy(update={"id": "scan-2"}))
    stored = graph.graph("tenant-a")

    assert first["persistent"] is True
    cve = next(node for node in stored["nodes"] if node.key == "cve:CVE-2026-1000")
    affected = next(edge for edge in stored["edges"] if edge.relationship == "AFFECTED_BY")
    assert cve.observation_count == 2
    assert affected.observation_count == 2
    assert {item["scan_id"] for item in affected.provenance} == {"scan-1", "scan-2"}
    assert stored["temporal"] is True


def test_threat_graph_node_type_filter_retains_connected_edges(tmp_path: Path) -> None:
    graph = ThreatIntelligenceGraph(SQLiteStore(tmp_path / "kimi.db"))
    graph.ingest(report())

    stored = graph.graph("tenant-a", "cve")

    assert [node.type for node in stored["nodes"]] == ["cve"]
    assert any(edge.target == "cve:CVE-2026-1000" for edge in stored["edges"])
