import hashlib
import hmac
import json

import httpx
import pytest

import kimi.mock_deployment_gateway as gateway_module
from kimi.mock_deployment_gateway import app


def _sign(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


@pytest.fixture(autouse=True)
def _configured_secret(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(gateway_module, "SECRET", "test-secret")
    gateway_module._deployments.clear()
    yield


@pytest.mark.anyio
async def test_health_reports_configured_state() -> None:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/health")
    assert response.status_code == 200
    assert response.json()["configured"] is True


@pytest.mark.anyio
async def test_deploy_rejects_missing_signature() -> None:
    transport = httpx.ASGITransport(app=app)
    body = json.dumps({"deployment_id": "d1"}).encode()
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post("/deploy", content=body)
    assert response.status_code == 403


@pytest.mark.anyio
async def test_deploy_rejects_wrong_signature() -> None:
    transport = httpx.ASGITransport(app=app)
    body = json.dumps({"deployment_id": "d1"}).encode()
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/deploy", content=body, headers={"X-KIMI-Signature-256": "sha256=" + "0" * 64}
        )
    assert response.status_code == 403


@pytest.mark.anyio
async def test_deploy_accepts_valid_signature_and_returns_revision() -> None:
    transport = httpx.ASGITransport(app=app)
    payload = {
        "deployment_id": "deploy-1",
        "release_id": "release-1",
        "repository": "acme/checkout",
        "environment": "production",
        "artifact_ref": "abc123",
        "commit_sha": "abc123",
        "strategy": "canary",
    }
    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    signature = _sign("test-secret", body)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/deploy", content=body, headers={"X-KIMI-Signature-256": signature}
        )
    assert response.status_code == 200
    result = response.json()
    assert result["deployment_id"] == "deploy-1"
    assert result["status"] == "canary_started"
    assert result["revision"].startswith("rev-")


@pytest.mark.anyio
async def test_rollback_marks_prior_deployment_rolled_back() -> None:
    transport = httpx.ASGITransport(app=app)
    deploy_payload = {"deployment_id": "deploy-2", "repository": "acme/checkout"}
    deploy_body = json.dumps(deploy_payload, sort_keys=True, separators=(",", ":")).encode()
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        await client.post(
            "/deploy",
            content=deploy_body,
            headers={"X-KIMI-Signature-256": _sign("test-secret", deploy_body)},
        )
        rollback_payload = {"deployment_id": "deploy-2", "reason": "unhealthy canary"}
        rollback_body = json.dumps(
            rollback_payload, sort_keys=True, separators=(",", ":")
        ).encode()
        response = await client.post(
            "/rollback",
            content=rollback_body,
            headers={"X-KIMI-Signature-256": _sign("test-secret", rollback_body)},
        )
    assert response.status_code == 200
    result = response.json()
    assert result["rolled_back"] is True
    assert gateway_module._deployments["deploy-2"]["status"] == "rolled_back"
