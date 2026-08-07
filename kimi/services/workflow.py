from __future__ import annotations

import os
from datetime import UTC, datetime

from kimi.config import Settings
from kimi.domain import (
    ApprovalRecord,
    ApprovalRequest,
    AuditEvent,
    CandidateStatus,
    CodeReviewRequest,
    ObservationResult,
    RuntimeEvent,
    ScanReport,
    ScanRequest,
    ScanStatus,
)
from kimi.services.code_review import AICodeReviewer
from kimi.services.intelligence import VulnerabilityIntelligence
from kimi.services.knowledge import OrganizationalKnowledgeService
from kimi.services.mcp_watch import MCPWatch
from kimi.services.policy import PolicyDecision, ReleasePolicyEngine
from kimi.services.reachability import ReachabilityAnalyzer
from kimi.services.remediation import PatchGenerator
from kimi.services.repository import DependencyAnalyzer, RepositoryScanner
from kimi.services.risk import RiskAssessmentEngine
from kimi.services.runtime import RuntimeObservationService
from kimi.services.sbom import SBOMGenerator
from kimi.services.simulation import AttackGraphBuilder, MonteCarloAttackSimulator
from kimi.services.twin import DigitalTwinService, DisabledExecutionProvider
from kimi.storage import SQLiteStore


class ScanWorkflow:
    def __init__(self, settings: Settings, store: SQLiteStore) -> None:
        self.settings = settings
        self.store = store
        self.repositories = RepositoryScanner(settings.workspace_root)
        self.dependencies = DependencyAnalyzer()
        self.sbom = SBOMGenerator()
        self.intelligence = VulnerabilityIntelligence(
            settings.osv_api_url,
            enable_external=os.getenv("KIMI_ENABLE_EXTERNAL_INTEL", "false").lower() == "true",
        )
        self.code_review = AICodeReviewer()
        self.mcp_watch = MCPWatch()
        self.reachability = ReachabilityAnalyzer()
        self.risk = RiskAssessmentEngine()
        self.patches = PatchGenerator()
        self.twins = DigitalTwinService(DisabledExecutionProvider())
        self.graph_builder = AttackGraphBuilder()
        self.simulator = MonteCarloAttackSimulator(settings.monte_carlo_runs)
        self.policy = ReleasePolicyEngine()
        self.knowledge = OrganizationalKnowledgeService(store)
        self.runtime = RuntimeObservationService(store)

    async def run(self, request: ScanRequest) -> ScanReport:
        root = self.repositories.resolve(request.repository_path)
        report = ScanReport(
            organization_id=request.organization_id,
            repository_name=request.repository_name or root.name,
            repository_path=str(root),
            commit_sha=request.commit_sha or self.repositories.commit_sha(root),
            status=ScanStatus.RUNNING,
        )
        self.store.save_scan(report)
        self._audit(report, "scan.started", "success")
        try:
            report.languages, report.manifests = self.repositories.inventory(root)
            report.components = self.dependencies.analyze(root, report.manifests)
            report.sbom = self.sbom.generate(
                report.repository_name, report.commit_sha, report.components
            )

            dependency_findings = await self.intelligence.findings(report.components)
            dependency_findings = self.reachability.analyze(
                root, report.components, dependency_findings
            )
            report.findings = dependency_findings
            report.findings.extend(self.code_review.review(root))
            report.findings.extend(self.mcp_watch.scan(root))

            prior_outcomes = {
                component.purl: self.store.prior_candidate_outcomes(
                    report.organization_id, component.purl
                )
                for component in report.components
            }
            report.findings = self.risk.score(
                report.findings,
                internet_exposed=request.internet_exposed,
                business_criticality=request.business_criticality,
                prior_outcomes=prior_outcomes,
            )
            if request.generate_candidates:
                report.candidates = self.patches.generate(report.findings, report.components)
                report.validations = await self.twins.validate_all(root, report.candidates)
                report.candidates.sort(key=lambda item: item.overall_score, reverse=True)
            if request.run_simulation:
                paths = self.graph_builder.from_findings(report.findings, request.internet_exposed)
                report.simulation = self.simulator.simulate(paths)
            report.summary = self._summary(report)
            report.status = ScanStatus.COMPLETED
            report.completed_at = datetime.now(UTC)
            self.store.save_scan(report)
            self._audit(report, "scan.completed", "success", report.summary)
            return report
        except Exception as exc:
            report.status = ScanStatus.FAILED
            report.completed_at = datetime.now(UTC)
            report.errors.append(f"{type(exc).__name__}: {exc}")
            self.store.save_scan(report)
            self._audit(report, "scan.failed", "failure", {"error_type": type(exc).__name__})
            return report

    def review(self, request: CodeReviewRequest) -> list:
        root = self.repositories.resolve(request.repository_path)
        return self.code_review.review(root, request.changed_files)

    def approve(
        self, scan_id: str, organization_id: str, request: ApprovalRequest
    ) -> tuple[ApprovalRecord, PolicyDecision]:
        report = self.store.get_scan(scan_id, organization_id)
        if report is None:
            raise LookupError("Scan not found")
        candidate = next(
            (item for item in report.candidates if item.id == request.candidate_id), None
        )
        if candidate is None:
            raise LookupError("Candidate not found")
        policy = self.policy.evaluate(report, candidate)
        approval = ApprovalRecord(
            scan_id=scan_id,
            candidate_id=candidate.id,
            organization_id=organization_id,
            decision=request.decision,
            actor=request.actor,
            reason=request.reason,
        )
        if request.decision == "approve":
            candidate.status = CandidateStatus.APPROVED
        elif request.decision == "reject":
            candidate.status = CandidateStatus.REJECTED
        self.store.save_approval(approval)
        self.store.save_scan(report)
        self._audit(
            report,
            "candidate.decision",
            "success",
            {
                "candidate_id": candidate.id,
                "decision": request.decision,
                "policy_allows_automation": policy.allowed,
            },
            actor=request.actor,
        )
        return approval, policy

    def observe_runtime(self, event: RuntimeEvent) -> ObservationResult:
        result = self.runtime.observe(event)
        self.store.audit(
            AuditEvent(
                organization_id=event.organization_id,
                action="runtime.observed",
                actor="runtime-observer",
                resource_type="runtime_event",
                resource_id=event.id,
                outcome=result.health,
                details={
                    "repository": event.repository_name,
                    "scan_id": event.scan_id,
                    "candidate_id": event.candidate_id,
                    "recommended_action": result.recommended_action,
                },
            )
        )
        return result

    @staticmethod
    def _summary(report: ScanReport) -> dict:
        counts: dict[str, int] = {item: 0 for item in ("critical", "high", "medium", "low", "info")}
        for finding in report.findings:
            counts[finding.severity.value] += 1
        return {
            "components": len(report.components),
            "findings": len(report.findings),
            "severity": counts,
            "reachable_findings": sum(
                item.reachability.value in {"reachable", "conditionally_reachable"}
                for item in report.findings
            ),
            "candidate_count": len(report.candidates),
            "validated_candidate_count": sum(
                item.status.value == "validated" for item in report.candidates
            ),
            "maximum_risk": max((item.risk_score for item in report.findings), default=0),
            "modeled_attack_success_rate": (
                report.simulation.modeled_success_rate if report.simulation else None
            ),
        }

    def _audit(
        self,
        report: ScanReport,
        action: str,
        outcome: str,
        details: dict | None = None,
        actor: str = "system",
    ) -> None:
        self.store.audit(
            AuditEvent(
                organization_id=report.organization_id,
                action=action,
                actor=actor,
                resource_type="scan",
                resource_id=report.id,
                outcome=outcome,
                details=details or {},
            )
        )
