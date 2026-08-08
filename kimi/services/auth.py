from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any

import httpx
from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import JSONResponse, Response

ROLE_LEVEL = {
    "viewer": 10,
    "analyst": 20,
    "approver": 30,
    "release_manager": 40,
    "admin": 100,
}
PUBLIC_PATHS = {"/", "/api/v1/health", "/api/v1/digital-twin/health"}


@dataclass(frozen=True, slots=True)
class Principal:
    subject: str
    organizations: frozenset[str]
    roles: frozenset[str]
    authentication_method: str

    def permits(self, required_role: str) -> bool:
        required = ROLE_LEVEL[required_role]
        return any(ROLE_LEVEL.get(role, 0) >= required for role in self.roles)


class Authenticator:
    def __init__(
        self,
        *,
        mode: str,
        api_keys_json: str = "{}",
        oidc_userinfo_url: str = "",
        oidc_roles_claim: str = "roles",
        oidc_organizations_claim: str = "organization_ids",
        timeout_seconds: float = 5.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if mode not in {"disabled", "api_key", "oidc_userinfo"}:
            raise ValueError("KIMI_AUTH_MODE must be disabled, api_key, or oidc_userinfo")
        self.mode = mode
        self.oidc_userinfo_url = oidc_userinfo_url
        self.oidc_roles_claim = oidc_roles_claim
        self.oidc_organizations_claim = oidc_organizations_claim
        self.timeout_seconds = timeout_seconds
        self.transport = transport
        self.api_keys = self._api_keys(api_keys_json)

    @property
    def configured(self) -> bool:
        if self.mode == "disabled":
            return False
        if self.mode == "api_key":
            return bool(self.api_keys)
        return bool(self.oidc_userinfo_url)

    def health(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "configured": self.configured,
            "rbac": self.mode != "disabled",
            "roles": sorted(ROLE_LEVEL),
        }

    async def authenticate(self, authorization: str) -> Principal:
        scheme, separator, token = authorization.partition(" ")
        if not separator or scheme.lower() != "bearer" or not token:
            raise PermissionError("A Bearer credential is required")
        if self.mode == "api_key":
            return self._authenticate_api_key(token)
        if self.mode == "oidc_userinfo":
            return await self._authenticate_userinfo(token)
        raise PermissionError("Authentication is disabled")

    def _authenticate_api_key(self, token: str) -> Principal:
        digest = hashlib.sha256(token.encode()).hexdigest()
        record = next(
            (
                value
                for configured_digest, value in self.api_keys.items()
                if hmac.compare_digest(configured_digest, digest)
            ),
            None,
        )
        if record is None:
            raise PermissionError("Bearer credential is invalid")
        return self._principal(record, "api_key")

    async def _authenticate_userinfo(self, token: str) -> Principal:
        try:
            async with httpx.AsyncClient(
                timeout=self.timeout_seconds,
                transport=self.transport,
                follow_redirects=False,
            ) as client:
                response = await client.get(
                    self.oidc_userinfo_url,
                    headers={"Authorization": f"Bearer {token}"},
                )
                response.raise_for_status()
            payload = response.json()
        except (httpx.HTTPError, ValueError, TypeError) as exc:
            raise PermissionError("OIDC credential validation failed") from exc
        return self._principal(
            {
                "subject": payload.get("sub"),
                "roles": payload.get(self.oidc_roles_claim),
                "organizations": payload.get(self.oidc_organizations_claim),
            },
            "oidc_userinfo",
        )

    @staticmethod
    def _principal(record: dict[str, Any], method: str) -> Principal:
        subject = record.get("subject")
        roles = record.get("roles")
        organizations = record.get("organizations")
        if not isinstance(subject, str) or not subject:
            raise PermissionError("Authenticated identity has no subject")
        if not isinstance(roles, list) or not roles:
            raise PermissionError("Authenticated identity has no roles")
        if not isinstance(organizations, list) or not organizations:
            raise PermissionError("Authenticated identity has no organizations")
        normalized_roles = frozenset(str(item) for item in roles if str(item) in ROLE_LEVEL)
        if not normalized_roles:
            raise PermissionError("Authenticated identity has no recognized role")
        return Principal(
            subject=subject,
            organizations=frozenset(str(item) for item in organizations),
            roles=normalized_roles,
            authentication_method=method,
        )

    @staticmethod
    def _api_keys(raw: str) -> dict[str, dict[str, Any]]:
        try:
            payload = json.loads(raw or "{}")
        except json.JSONDecodeError as exc:
            raise ValueError("KIMI_API_KEYS_JSON must be valid JSON") from exc
        if not isinstance(payload, dict):
            raise ValueError("KIMI_API_KEYS_JSON must be an object")
        result: dict[str, dict[str, Any]] = {}
        for digest, record in payload.items():
            normalized = str(digest).removeprefix("sha256:").lower()
            if len(normalized) != 64 or any(
                character not in "0123456789abcdef" for character in normalized
            ):
                raise ValueError("API-key identifiers must be SHA-256 digests")
            if not isinstance(record, dict):
                raise ValueError("Each API-key record must be an object")
            result[normalized] = record
        return result


class AuthenticationMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, authenticator: Authenticator) -> None:
        super().__init__(app)
        self.authenticator = authenticator

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        if self.authenticator.mode == "disabled" or request.url.path in PUBLIC_PATHS:
            request.state.principal = None
            return await call_next(request)
        if not self.authenticator.configured:
            return JSONResponse({"detail": "Authentication is not configured"}, status_code=503)
        try:
            principal = await self.authenticator.authenticate(
                request.headers.get("Authorization", "")
            )
        except PermissionError as exc:
            return JSONResponse({"detail": str(exc)}, status_code=401)
        organization = request.headers.get("X-Organization-ID", "default")
        if organization not in principal.organizations and "*" not in principal.organizations:
            return JSONResponse({"detail": "Organization access is forbidden"}, status_code=403)
        required = required_role(request.method, request.url.path)
        if not principal.permits(required):
            return JSONResponse(
                {"detail": f"The {required} role is required"}, status_code=403
            )
        request.state.principal = principal
        return await call_next(request)


def required_role(method: str, path: str) -> str:
    if path.endswith("/decisions"):
        return "approver"
    if path.startswith("/api/v1/releases") or path.startswith("/api/v1/deployments"):
        return "release_manager"
    if method.upper() in {"POST", "PUT", "PATCH", "DELETE"}:
        return "analyst"
    return "viewer"
