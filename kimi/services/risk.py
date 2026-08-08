from __future__ import annotations

from kimi.domain import Finding, Reachability, Severity

SEVERITY_BASE = {
    Severity.CRITICAL: 95.0,
    Severity.HIGH: 78.0,
    Severity.MEDIUM: 52.0,
    Severity.LOW: 25.0,
    Severity.INFO: 5.0,
}

REACHABILITY_FACTOR = {
    Reachability.REACHABLE: 1.0,
    Reachability.CONDITIONALLY_REACHABLE: 0.9,
    Reachability.UNKNOWN: 0.75,
    Reachability.UNSUPPORTED: 0.75,
    Reachability.UNREACHABLE: 0.35,
}


class RiskAssessmentEngine:
    def score(
        self,
        findings: list[Finding],
        *,
        internet_exposed: bool,
        business_criticality: float,
        prior_outcomes: dict[str, list[dict]],
    ) -> list[Finding]:
        for finding in findings:
            base = SEVERITY_BASE[finding.severity]
            reachable = REACHABILITY_FACTOR[finding.reachability]
            exposure = 1.12 if internet_exposed else 0.92
            criticality = 0.75 + business_criticality * 0.5
            malicious = 1.2 if finding.factors.get("known_malicious") else 1.0
            development = 0.7 if finding.factors.get("development_dependency") else 1.0
            kev = 1.15 if finding.factors.get("cisa_kev") else 1.0
            epss_score = float(finding.factors.get("epss_score", 0.0))
            epss = 1.0 + min(1.0, max(0.0, epss_score)) * 0.15
            score = min(
                100.0,
                base
                * reachable
                * exposure
                * criticality
                * malicious
                * development
                * kev
                * epss,
            )
            history = prior_outcomes.get(finding.component_purl or "", [])
            rejected = sum(item.get("status") == "rejected" for item in history)
            finding.risk_score = round(score, 1)
            finding.factors.update(
                {
                    "severity_base": base,
                    "reachability_factor": reachable,
                    "internet_exposure_factor": exposure,
                    "business_criticality_factor": round(criticality, 2),
                    "cisa_kev_factor": kev,
                    "epss_factor": round(epss, 4),
                    "prior_candidate_outcomes": len(history),
                    "prior_rejected_candidates": rejected,
                }
            )
        return sorted(findings, key=lambda item: item.risk_score, reverse=True)
