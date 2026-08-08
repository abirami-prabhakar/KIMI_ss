"""A local test double for a deployment gateway.

This service exists only to let KIMI's HMAC-signed deployment/rollback contract be
exercised end-to-end in development. It does not deploy to any real infrastructure --
it simulates a canary rollout in memory and reports a synthetic revision. Operators
pointing KIMI_DEPLOYMENT_WEBHOOK_URL/KIMI_ROLLBACK_WEBHOOK_URL at a real environment
(Kubernetes, ECS, etc.) should implement the same signed contract against real
infrastructure instead of running this service.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import uuid
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request

SECRET = os.getenv("KIMI_DEPLOYMENT_WEBHOOK_SECRET", "")

app = FastAPI(
    title="KIMI Mock Deployment Gateway (local test double, not production infrastructure)",
    docs_url=None,
    redoc_url=None,
)

_deployments: dict[str, dict[str, Any]] = {}


def _verify_signature(body: bytes, signature_header: str) -> None:
    if not SECRET:
        raise HTTPException(503, "Mock deployment gateway has no configured secret")
    if not signature_header.startswith("sha256="):
        raise HTTPException(403, "Missing or malformed signature header")
    expected = hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
    provided = signature_header.removeprefix("sha256=")
    if not hmac.compare_digest(expected, provided):
        raise HTTPException(403, "Signature verification failed")


@app.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "kimi-mock-deployment-gateway",
        "warning": "This is a local test double. It does not control real infrastructure.",
        "configured": bool(SECRET),
    }


@app.post("/deploy")
async def deploy(
    request: Request,
    x_kimi_signature_256: str = Header(default=""),
) -> dict[str, Any]:
    body = await request.body()
    _verify_signature(body, x_kimi_signature_256)
    payload = await request.json()
    deployment_id = str(payload.get("deployment_id") or "")
    if not deployment_id:
        raise HTTPException(400, "deployment_id is required")
    revision = f"rev-{uuid.uuid4().hex[:12]}"
    record = {
        "deployment_id": deployment_id,
        "revision": revision,
        "status": "canary_started",
        "repository": payload.get("repository"),
        "environment": payload.get("environment"),
        "artifact_ref": payload.get("artifact_ref"),
        "commit_sha": payload.get("commit_sha"),
        "strategy": payload.get("strategy", "canary"),
    }
    _deployments[deployment_id] = record
    return {
        "deployment_id": deployment_id,
        "revision": revision,
        "status": "canary_started",
        "provider": "kimi-mock-deployment-gateway",
        "note": "Simulated canary rollout; no real infrastructure was changed.",
    }


@app.post("/rollback")
async def rollback(
    request: Request,
    x_kimi_signature_256: str = Header(default=""),
) -> dict[str, Any]:
    body = await request.body()
    _verify_signature(body, x_kimi_signature_256)
    payload = await request.json()
    deployment_id = str(payload.get("deployment_id") or "")
    record = _deployments.get(deployment_id)
    if record is not None:
        record["status"] = "rolled_back"
    return {
        "rolled_back": True,
        "deployment_id": deployment_id,
        "reason": payload.get("reason"),
        "provider": "kimi-mock-deployment-gateway",
        "note": "Simulated rollback; no real infrastructure was changed.",
    }
