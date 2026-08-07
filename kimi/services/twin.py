from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from kimi.domain import CandidateStatus, PatchCandidate, ValidationResult


class ExecutionProvider(ABC):
    @abstractmethod
    async def validate(self, root: Path, candidate: PatchCandidate) -> ValidationResult:
        raise NotImplementedError


class DisabledExecutionProvider(ExecutionProvider):
    """Safe default: records why untrusted code was not executed."""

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


class DigitalTwinService:
    def __init__(self, provider: ExecutionProvider) -> None:
        self.provider = provider

    async def validate_all(
        self, root: Path, candidates: list[PatchCandidate]
    ) -> list[ValidationResult]:
        results: list[ValidationResult] = []
        for candidate in candidates:
            result = await self.provider.validate(root, candidate)
            candidate.validation_id = result.id
            if result.status == "passed" and result.isolated:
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
