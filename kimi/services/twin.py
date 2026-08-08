from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

import httpx

from kimi.domain import AttackLabRequest, CandidateStatus, PatchCandidate, ValidationResult


class ExecutionProvider(ABC):
    name = "unknown"

    @abstractmethod
    async def validate(self, root: Path, candidate: PatchCandidate) -> ValidationResult:
        raise NotImplementedError

    async def health(self) -> dict[str, str | bool]:
        return {"provider": self.name, "available": True, "isolation": "unknown"}

    @abstractmethod
    async def run_attack_lab(self, request: AttackLabRequest) -> dict:
        raise NotImplementedError


class DisabledExecutionProvider(ExecutionProvider):
    """Safe default: records why untrusted code was not executed."""

    name = "disabled-safe-default"

    async def validate(self, root: Path, candidate: PatchCandidate) -> ValidationResult:
        manifest_present = all((root / item).is_file() for item in candidate.changed_files)
        return ValidationResult(
            candidate_id=candidate.id,
            provider="disabled-safe-default",
            isolated=False,
            status="not_executed",
            checks={
                "manifest_present": manifest_present,
                "candidate_intent_present": bool(candidate.patch),
                "isolated_execution_available": False,
            },
            logs=[
                "Static candidate checks completed.",
                "Execution skipped: no approved isolated execution provider is configured.",
            ],
        )

    async def health(self) -> dict[str, str | bool]:
        return {
            "provider": self.name,
            "available": False,
            "isolation": "disabled",
            "detail": "Configure KIMI_TWIN_URL to enable Docker-isolated validation.",
        }

    async def run_attack_lab(self, request: AttackLabRequest) -> dict:
        return {
            "scenario": request.scenario,
            "status": "not_executed",
            "provider": self.name,
            "isolated": False,
            "evidence_kind": "none",
            "warnings": ["Configure KIMI_TWIN_URL to run synthetic attack probes."],
        }


class RemoteDockerExecutionProvider(ExecutionProvider):
    """Delegates untrusted validation to the locked-down Docker twin worker."""

    name = "docker-isolated-twin"

    def __init__(self, base_url: str, *, timeout_seconds: float = 45.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds

    async def validate(self, root: Path, candidate: PatchCandidate) -> ValidationResult:
        try:
            async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                response = await client.post(
                    f"{self.base_url}/validate",
                    json={
                        "repository_path": str(root),
                        "candidate": candidate.model_dump(mode="json"),
                    },
                )
                response.raise_for_status()
                return ValidationResult.model_validate(response.json())
        except (httpx.HTTPError, ValueError) as exc:
            return ValidationResult(
                candidate_id=candidate.id,
                provider=self.name,
                isolated=True,
                status="error",
                checks={"worker_reachable": False},
                logs=[f"Docker twin validation unavailable: {type(exc).__name__}"],
            )

    async def health(self) -> dict[str, str | bool]:
        try:
            async with httpx.AsyncClient(timeout=3.0) as client:
                response = await client.get(f"{self.base_url}/health")
                response.raise_for_status()
            payload = response.json()
            return {
                "provider": self.name,
                "available": payload.get("status") == "ok",
                "isolation": "docker",
                "detail": (
                    "Ephemeral execution workspace, internal-only test network, "
                    "separate controlled resolver"
                ),
                "resolver_available": bool(payload.get("resolver_available")),
                "execution_network": str(
                    payload.get("execution_network", "internal-only")
                ),
            }
        except (httpx.HTTPError, ValueError):
            return {
                "provider": self.name,
                "available": False,
                "isolation": "docker",
                "detail": "Docker twin worker is not reachable",
            }

    async def run_attack_lab(self, request: AttackLabRequest) -> dict:
        try:
            async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                response = await client.post(
                    f"{self.base_url}/attack-lab",
                    json=request.model_dump(mode="json"),
                )
                response.raise_for_status()
                payload = response.json()
                if payload.get("provider") != "docker-isolated-synthetic-attack-lab":
                    raise ValueError("Attack-lab worker returned an unexpected provider")
                return payload
        except (httpx.HTTPError, ValueError) as exc:
            return {
                "scenario": request.scenario,
                "status": "unavailable",
                "provider": self.name,
                "isolated": True,
                "evidence_kind": "none",
                "warnings": [f"Synthetic attack lab unavailable: {type(exc).__name__}"],
            }


class DigitalTwinService:
    def __init__(self, provider: ExecutionProvider) -> None:
        self.provider = provider

    async def health(self) -> dict[str, str | bool]:
        return await self.provider.health()

    async def run_attack_lab(self, request: AttackLabRequest) -> dict:
        return await self.provider.run_attack_lab(request)

    async def validate_all(
        self, root: Path, candidates: list[PatchCandidate]
    ) -> list[ValidationResult]:
        results: list[ValidationResult] = []
        for candidate in candidates:
            result = await self.provider.validate(root, candidate)
            candidate.validation_id = result.id
            if (
                result.status == "passed"
                and result.isolated
                and result.checks.get("dependency_resolution") is True
            ):
                candidate.status = CandidateStatus.VALIDATED
                candidate.compatibility_score = min(100, candidate.compatibility_score + 5)
            elif result.status == "failed":
                candidate.status = CandidateStatus.REJECTED
                candidate.compatibility_score = 0
            candidate.overall_score = round(
                candidate.security_score * 0.5
                + candidate.compatibility_score * 0.3
                + candidate.operational_score * 0.2,
                1,
            )
            results.append(result)
        return results
