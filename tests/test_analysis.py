from pathlib import Path

import pytest

from kimi.domain import Component, Confidence, EvidenceKind, Finding, Reachability, Severity
from kimi.services.code_review import StaticCodeSecurityReviewer
from kimi.services.intelligence import VulnerabilityIntelligence, osv_severity
from kimi.services.mcp_watch import MCPWatch
from kimi.services.reachability import ReachabilityAnalyzer
from kimi.services.repository import DependencyAnalyzer, RepositoryScanner

FIXTURE = Path(__file__).parent / "fixtures" / "vulnerable_app"


@pytest.mark.anyio
async def test_intelligence_reachability_code_and_mcp_findings() -> None:
    scanner = RepositoryScanner(FIXTURE)
    _, manifests = scanner.inventory(FIXTURE)
    components = DependencyAnalyzer().analyze(FIXTURE, manifests)
    intelligence = VulnerabilityIntelligence(
        "https://invalid.local", enable_external=False, enable_demo=True
    )
    dependency_findings = await intelligence.findings(components)
    ReachabilityAnalyzer().analyze(FIXTURE, components, dependency_findings)

    advisory_ids = {item.advisory_id for item in dependency_findings}
    assert "GHSA-35jh-r3h4-6jhm" in advisory_ids
    assert "CVE-2024-35195" in advisory_ids
    assert any(item.reachability.value == "reachable" for item in dependency_findings)
    assert any(item.category == "malicious_package" for item in dependency_findings)

    code_findings = StaticCodeSecurityReviewer().review(FIXTURE)
    assert any("SQL injection" in item.title for item in code_findings)
    assert any("command injection" in item.title.lower() for item in code_findings)

    mcp_findings = MCPWatch().scan(FIXTURE)
    assert any("Unpinned MCP" in item.title for item in mcp_findings)
    assert any("credentials" in item.title for item in mcp_findings)


@pytest.mark.anyio
async def test_demo_malware_intelligence_is_opt_in() -> None:
    scanner = RepositoryScanner(FIXTURE)
    _, manifests = scanner.inventory(FIXTURE)
    components = DependencyAnalyzer().analyze(FIXTURE, manifests)

    production = VulnerabilityIntelligence("https://invalid.local", enable_external=False)
    production_findings, production_status = await production.analyze(components)
    demo = VulnerabilityIntelligence(
        "https://invalid.local", enable_external=False, enable_demo=True
    )
    demo_findings, demo_status = await demo.analyze(components)

    assert all(item.advisory_id != "MAL-KIMI-DEMO-001" for item in production_findings)
    assert any(item.advisory_id == "MAL-KIMI-DEMO-001" for item in demo_findings)
    assert production_status["demo_intelligence_enabled"] is False
    assert demo_status["demo_intelligence_enabled"] is True
    demo_finding = next(
        item for item in demo_findings if item.advisory_id == "MAL-KIMI-DEMO-001"
    )
    assert demo_finding.evidence[0].kind is EvidenceKind.DEMONSTRATION
    assert demo_status["sources"]["demonstration_intelligence"]["matches"] == 1
    assert production_status["sources"]["demonstration_intelligence"]["enabled"] is False


def test_osv_severity_prefers_provider_classification_over_cvss_version() -> None:
    vulnerability = {
        "database_specific": {"severity": "HIGH"},
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L"}],
    }
    assert osv_severity(vulnerability) is Severity.HIGH


def test_python_reachability_uses_ast_imports_not_string_patterns(tmp_path: Path) -> None:
    (tmp_path / "application.py").write_text(
        'example = "import requests"\nfrom flask import Flask\n', encoding="utf-8"
    )
    components = [
        Component(
            name=name,
            version="1.0.0",
            ecosystem="PyPI",
            purl=f"pkg:pypi/{name}@1.0.0",
            manifest_path="requirements.txt",
        )
        for name in ("requests", "flask")
    ]
    findings = [
        Finding(
            category="vulnerability",
            title=f"{component.name} advisory",
            description="test",
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            component_purl=component.purl,
        )
        for component in components
    ]

    ReachabilityAnalyzer().analyze(tmp_path, components, findings)
    by_name = {
        finding.component_purl.split("/")[-1].split("@")[0]: finding
        for finding in findings
    }

    assert by_name["flask"].reachability is Reachability.REACHABLE
    assert by_name["flask"].evidence[-1].source == "python-ast-import-analysis"
    assert by_name["requests"].reachability is Reachability.UNREACHABLE
