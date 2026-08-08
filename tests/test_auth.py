import hashlib
import json

import httpx
import pytest
from fastapi import FastAPI

from kimi.services.auth import AuthenticationMiddleware, Authenticator, required_role


def api_key_config(token: str) -> str:
    digest = hashlib.sha256(token.encode()).hexdigest()
    return json.dumps(
        {
            f"sha256:{digest}": {
                "subject": "analyst@example.test",
                "organizations": ["tenant-a"],
                "roles": ["analyst"],
            }
        }
    )


@pytest.mark.anyio
async def test_hashed_api_key_authentication_and_tenant_rbac() -> None:
    app = FastAPI()
    app.add_middleware(
        AuthenticationMiddleware,
        authenticator=Authenticator(mode="api_key", api_keys_json=api_key_config("secret")),
    )

    @app.get("/api/v1/private")
    def private() -> dict:
        return {"ok": True}

    @app.post("/api/v1/scans")
    def scan() -> dict:
        return {"ok": True}

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        missing = await client.get("/api/v1/private")
        forbidden_org = await client.get(
            "/api/v1/private",
            headers={"Authorization": "Bearer secret", "X-Organization-ID": "tenant-b"},
        )
        allowed = await client.post(
            "/api/v1/scans",
            headers={"Authorization": "Bearer secret", "X-Organization-ID": "tenant-a"},
        )

    assert missing.status_code == 401
    assert forbidden_org.status_code == 403
    assert allowed.status_code == 200


@pytest.mark.anyio
async def test_oidc_userinfo_claims_are_validated() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "Bearer oidc-token"
        return httpx.Response(
            200,
            json={
                "sub": "user-123",
                "roles": ["approver"],
                "organization_ids": ["tenant-a"],
            },
        )

    principal = await Authenticator(
        mode="oidc_userinfo",
        oidc_userinfo_url="https://identity.test/userinfo",
        transport=httpx.MockTransport(handler),
    ).authenticate("Bearer oidc-token")

    assert principal.subject == "user-123"
    assert principal.permits("approver") is True
    assert principal.permits("release_manager") is False
    assert principal.organizations == frozenset({"tenant-a"})


def test_release_routes_require_release_manager() -> None:
    assert required_role("POST", "/api/v1/releases/pr") == "release_manager"
    assert required_role("POST", "/api/v1/scans/scan/decisions") == "approver"
    assert required_role("GET", "/api/v1/scans") == "viewer"
