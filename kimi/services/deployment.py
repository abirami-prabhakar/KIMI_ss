from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

import httpx


class SignedWebhookDeploymentProvider:
    """A narrow deployment boundary for Kubernetes/CI deployment gateways."""

    def __init__(
        self,
        *,
        deploy_url: str,
        rollback_url: str,
        secret: str,
        enabled: bool,
        timeout_seconds: float = 30.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.deploy_url = deploy_url
        self.rollback_url = rollback_url
        self.secret = secret
        self.enabled = enabled
        self.timeout_seconds = timeout_seconds
        self.transport = transport

    @property
    def configured(self) -> bool:
        return self.enabled and bool(self.deploy_url and self.rollback_url and self.secret)

    def health(self) -> dict[str, Any]:
        return {
            "provider": "signed-deployment-webhook",
            "enabled": self.enabled,
            "configured": self.configured,
            "supports": ["deploy", "canary_evidence", "rollback"],
        }

    async def deploy(self, payload: dict[str, Any], idempotency_key: str) -> dict[str, Any]:
        return await self._post(self.deploy_url, payload, idempotency_key)

    async def rollback(self, payload: dict[str, Any], idempotency_key: str) -> dict[str, Any]:
        return await self._post(self.rollback_url, payload, idempotency_key)

    async def _post(
        self, url: str, payload: dict[str, Any], idempotency_key: str
    ) -> dict[str, Any]:
        if not self.configured:
            raise RuntimeError("Deployment provider is not configured")
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        signature = hmac.new(self.secret.encode(), body, hashlib.sha256).hexdigest()
        headers = {
            "Content-Type": "application/json",
            "X-KIMI-Signature-256": f"sha256={signature}",
            "Idempotency-Key": idempotency_key,
        }
        async with httpx.AsyncClient(
            timeout=self.timeout_seconds,
            transport=self.transport,
            follow_redirects=False,
        ) as client:
            response = await client.post(url, content=body, headers=headers)
            response.raise_for_status()
        result = response.json()
        if not isinstance(result, dict):
            raise ValueError("Deployment provider returned a non-object response")
        return result
