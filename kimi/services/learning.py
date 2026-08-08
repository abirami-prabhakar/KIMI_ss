from __future__ import annotations

from collections import defaultdict
from typing import Any

from kimi.domain import Finding, LearningOutcome, PatchCandidate, ScanReport
from kimi.storage import SQLiteStore

POSITIVE_RESULTS = {"success", "approved", "healthy"}
NEGATIVE_RESULTS = {"failure", "rejected", "critical"}


class OrganizationalLearningService:
    """Explainable outcome-based candidate ranking with bounded influence."""

    minimum_observations = 3
    maximum_score_adjustment = 12.0

    def __init__(self, store: SQLiteStore) -> None:
        self.store = store

    def record(self, outcome: LearningOutcome) -> LearningOutcome:
        return self.store.save_learning_outcome(outcome)

    def record_candidate(
        self,
        report: ScanReport,
        candidate: PatchCandidate,
        outcome_type: str,
        result: str,
        source: str,
        *,
        weight: float = 1.0,
        details: dict[str, Any] | None = None,
    ) -> LearningOutcome | None:
        finding = next(
            (item for item in report.findings if item.id == candidate.finding_id), None
        )
        if finding is None or not finding.component_purl:
            return None
        return self.record(
            LearningOutcome(
                organization_id=report.organization_id,
                repository_name=report.repository_name,
                scan_id=report.id,
                candidate_id=candidate.id,
                component_purl=finding.component_purl,
                strategy=candidate.strategy,
                target_version=candidate.target_version,
                outcome_type=outcome_type,
                result=result,
                weight=weight,
                source=source,
                details=details or {},
            )
        )

    def rerank(
        self,
        organization_id: str,
        candidates: list[PatchCandidate],
        findings: list[Finding],
    ) -> dict[str, Any]:
        finding_purls = {
            finding.id: finding.component_purl
            for finding in findings
            if finding.component_purl
        }
        adjusted = 0
        evidence_count = 0
        for candidate in candidates:
            purl = finding_purls.get(candidate.finding_id)
            if not purl:
                continue
            score = self.strategy_score(organization_id, purl, candidate.strategy)
            evidence_count += score["observations"]
            if score["observations"] < self.minimum_observations:
                candidate.rationale.append(
                    "Organizational outcome history is below the three-observation "
                    "threshold; no learning adjustment was applied."
                )
                continue
            adjustment = max(
                -self.maximum_score_adjustment,
                min(
                    self.maximum_score_adjustment,
                    (score["posterior_success_probability"] - 0.5) * 24,
                ),
            )
            candidate.operational_score = max(
                0.0, min(100.0, candidate.operational_score + adjustment)
            )
            candidate.overall_score = round(
                candidate.security_score * 0.5
                + candidate.compatibility_score * 0.3
                + candidate.operational_score * 0.2,
                1,
            )
            candidate.rationale.append(
                "Organizational outcomes adjusted operational score by "
                f"{adjustment:+.1f}; posterior success "
                f"{score['posterior_success_probability']:.3f} from "
                f"{score['observations']} observations."
            )
            adjusted += 1
        candidates.sort(key=lambda item: item.overall_score, reverse=True)
        return {
            "provider": "beta-binomial-outcome-ranker",
            "status": "applied" if adjusted else "insufficient_history",
            "candidates": len(candidates),
            "adjusted_candidates": adjusted,
            "historical_observations_considered": evidence_count,
            "minimum_observations": self.minimum_observations,
            "maximum_score_adjustment": self.maximum_score_adjustment,
            "model": "explainable_statistical_not_ai",
        }

    def strategy_score(
        self, organization_id: str, component_purl: str, strategy: str
    ) -> dict[str, Any]:
        outcomes = [
            item
            for item in self.store.list_learning_outcomes(
                organization_id, component_purl, 5000
            )
            if item.strategy == strategy
        ]
        successes = sum(
            item.weight for item in outcomes if item.result in POSITIVE_RESULTS
        )
        failures = sum(
            item.weight for item in outcomes if item.result in NEGATIVE_RESULTS
        )
        posterior = (1.0 + successes) / (2.0 + successes + failures)
        return {
            "organization_id": organization_id,
            "component_purl": component_purl,
            "strategy": strategy,
            "observations": len(outcomes),
            "weighted_successes": successes,
            "weighted_failures": failures,
            "posterior_success_probability": round(posterior, 6),
            "prior": "Beta(1,1)",
            "eligible_for_reranking": len(outcomes) >= self.minimum_observations,
        }

    def organization_summary(self, organization_id: str) -> dict[str, Any]:
        outcomes = self.store.list_learning_outcomes(organization_id, limit=5000)
        grouped: dict[tuple[str, str], list[LearningOutcome]] = defaultdict(list)
        for outcome in outcomes:
            grouped[(outcome.component_purl, outcome.strategy)].append(outcome)
        scores = [
            self.strategy_score(organization_id, component_purl, strategy)
            for component_purl, strategy in sorted(grouped)
        ]
        return {
            "organization_id": organization_id,
            "outcomes": len(outcomes),
            "strategy_scores": scores,
            "model": "bounded_beta_binomial",
            "trained_neural_model": False,
            "limitations": [
                "Correlation does not prove candidate causality.",
                "At least three observations are required before reranking.",
                "Score influence is capped at twelve operational-score points.",
            ],
        }
