from pathlib import Path

import pytest

from kimi.services.code_review import AICodeReviewer
from kimi.services.intelligence import VulnerabilityIntelligence
from kimi.services.mcp_watch import MCPWatch
from kimi.services.reachability import ReachabilityAnalyzer
from kimi.services.repository import DependencyAnalyzer, RepositoryScanner

FIXTURE = Path(__file__).parent / "fixtures" / "vulnerable_app"


@pytest.mark.anyio
async def test_intelligence_reachability_code_and_mcp_findings() -> None:
    scanner = RepositoryScanner(FIXTURE)
    _, manifests = scanner.inventory(FIXTURE)
    components = DependencyAnalyzer().analyze(FIXTURE, manifests)
    intelligence = VulnerabilityIntelligence("https://invalid.local", enable_external=False)
    dependency_findings = await intelligence.findings(components)
    ReachabilityAnalyzer().analyze(FIXTURE, components, dependency_findings)

    advisory_ids = {item.advisory_id for item in dependency_findings}
    assert "GHSA-35jh-r3h4-6jhm" in advisory_ids
    assert "CVE-2024-35195" in advisory_ids
    assert any(item.reachability.value == "reachable" for item in dependency_findings)
    assert any(item.category == "malicious_package" for item in dependency_findings)

    code_findings = AICodeReviewer().review(FIXTURE)
    assert any("SQL injection" in item.title for item in code_findings)
    assert any("command injection" in item.title.lower() for item in code_findings)

    mcp_findings = MCPWatch().scan(FIXTURE)
    assert any("Unpinned MCP" in item.title for item in mcp_findings)
    assert any("credentials" in item.title for item in mcp_findings)
