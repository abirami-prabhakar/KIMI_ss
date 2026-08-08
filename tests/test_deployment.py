import hashlib
import hmac

import httpx
import pytest

from kimi.services.deployment import SignedWebhookDeploymentProvider


@pytest.mark.anyio
async def test_deployment_and_rollback_requests_are_signed_and_idempotent() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        expected = hmac.new(b"webhook-secret", request.content, hashlib.sha256).hexdigest()
        assert request.headers["X-KIMI-Signature-256"] == f"sha256={expected}"
        if request.url.path == "/deploy":
            assert request.headers["Idempotency-Key"] == "deploy-1"
            return httpx.Response(
                202,
                json={
                    "deployment_id": "provider-1",
                    "revision": "revision-2",
                    "status": "canary_started",
                },
            )
        assert request.url.path == "/rollback"
        assert request.headers["Idempotency-Key"] == "rollback:deploy-1:revision-2"
        return httpx.Response(200, json={"rolled_back": True})

    provider = SignedWebhookDeploymentProvider(
        deploy_url="https://deploy.test/deploy",
        rollback_url="https://deploy.test/rollback",
        secret="webhook-secret",
        enabled=True,
        transport=httpx.MockTransport(handler),
    )
    deployed = await provider.deploy(
        {"deployment_id": "deploy-1", "artifact_ref": "image@sha256:abc"},
        "deploy-1",
    )
    rolled_back = await provider.rollback(
        {"deployment_id": "deploy-1", "revision": "revision-2"},
        "rollback:deploy-1:revision-2",
    )

    assert deployed["status"] == "canary_started"
    assert rolled_back["rolled_back"] is True
    assert len(requests) == 2
