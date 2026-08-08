import httpx
import pytest

from kimi.main import app


@pytest.mark.anyio
async def test_health_and_capabilities() -> None:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        health = await client.get("/api/v1/health")
        capabilities = await client.get("/api/v1/capabilities")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert capabilities.status_code == 200
    payload = capabilities.json()
    assert "static_mcp_configuration_watch" in payload["implemented"]
    assert "runtime_mcp_tool_call_observation" in payload["partial"]
    assert payload["demo_data"]["enabled"] is False
    assert payload["registry_version"] == 5
    assert payload["counts"]["missing"] == 0
    assert payload["counts"]["partial"] > 0
    osv = next(
        item
        for item in payload["features"]
        if item["id"] == "live_osv_vulnerability_intelligence"
    )
    assert osv["evidence_kind"] == "observed"
    assert osv["availability"] == "provider_dependent"
    ai = next(item for item in payload["features"] if item["id"] == "ai_code_review")
    assert ai["status"] == "working"
    assert ai["configured"] is False


@pytest.mark.anyio
async def test_attack_scenarios_are_labeled_as_catalog_only() -> None:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/api/v1/attack-scenarios")
    assert response.status_code == 200
    payload = response.json()
    assert payload["evidence_kind"] == "simulated"
    assert payload["execution"] == "catalog_only"
    assert "dependency_confusion" in payload["scenarios"]


@pytest.mark.anyio
async def test_attack_lab_fails_safe_without_isolated_provider() -> None:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/api/v1/attack-lab/run",
            json={"organization_id": "default", "scenario": "typosquatting"},
        )
    assert response.status_code == 200
    assert response.json()["status"] == "not_executed"
    assert response.json()["isolated"] is False


@pytest.mark.anyio
async def test_scan_rejects_cross_organization_request() -> None:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/api/v1/scans",
            headers={"X-Organization-ID": "tenant-a"},
            json={"repository_path": ".", "organization_id": "tenant-b"},
        )
    assert response.status_code == 403


@pytest.mark.anyio
async def test_otlp_json_endpoint_rejects_invalid_shape() -> None:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/api/v1/telemetry/otlp/v1/metrics",
            json={"notResourceMetrics": []},
        )
    assert response.status_code == 400
    assert "resourceMetrics" in response.json()["detail"]
