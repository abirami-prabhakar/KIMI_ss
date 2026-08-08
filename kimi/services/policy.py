from __future__ import annotations

from dataclasses import dataclass

from kimi.domain import PatchCandidate, ScanReport, Severity


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    action: str
    allowed: bool
    requires_human: bool
    reasons: tuple[str, ...]


class PolicyViolation(ValueError):
    pass


def require_human_approval_evidence(
    report: ScanReport, candidate: PatchCandidate
) -> None:
    validation = next(
        (item for item in report.validations if item.id == candidate.validation_id), None
    )
    if (
        validation is None
        or not validation.isolated
        or validation.status != "passed"
        or validation.checks.get("dependency_resolution") is not True
    ):
        raise PolicyViolation(
            "Approval blocked: the candidate does not have passing isolated tests "
            "and verified dependency resolution."
        )
    registry_status = candidate.registry_evidence.get("status")
    if registry_status not in {"verified", "not_applicable"}:
        raise PolicyViolation(
            "Approval blocked: the target package/version lacks authoritative "
            "registry verification."
        )


class ReleasePolicyEngine:
    def evaluate(self, report: ScanReport, candidate: PatchCandidate) -> PolicyDecision:
        validation = next(
            (item for item in report.validations if item.id == candidate.validation_id), None
        )
        related = next((item for item in report.findings if item.id == candidate.finding_id), None)
        reasons: list[str] = []
        if (
            validation is None
            or not validation.isolated
            or validation.status != "passed"
            or validation.checks.get("dependency_resolution") is not True
        ):
            reasons.append("Candidate lacks a passing isolated validation result.")
        if candidate.registry_evidence.get("status") not in {
            "verified",
            "not_applicable",
        }:
            reasons.append("Candidate target lacks authoritative registry verification.")
        if related and related.severity in {Severity.CRITICAL, Severity.HIGH}:
            reasons.append("High-impact security changes require human approval.")
        if candidate.strategy in {"dependency_replacement", "quarantine_remove"}:
            reasons.append("Dependency removal or replacement requires owner review.")
        if reasons:
            return PolicyDecision("open_pull_request", False, True, tuple(reasons))
        return PolicyDecision(
            "open_pull_request",
            True,
            False,
            ("All mandatory evidence and isolated validation gates passed.",),
        )
