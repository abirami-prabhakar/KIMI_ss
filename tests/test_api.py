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
    assert "mcp_supply_chain_watch" in capabilities.json()["implemented"]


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
