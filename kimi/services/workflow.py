from __future__ import annotations

from datetime import UTC, datetime

from kimi.config import Settings
from kimi.domain import (
    ApprovalRecord,
    ApprovalRequest,
    AuditEvent,
    CandidateStatus,
    CodeReviewRequest,
    DeploymentCreateRequest,
    DeploymentObservationRequest,
    DeploymentRecord,
    MergeReleaseRequest,
    ObservationResult,
    OutcomeFeedbackRequest,
    PullRequestReleaseRequest,
    ReleaseRecord,
    RollbackRequest,
    RuntimeEvent,
    ScanReport,
    ScanRequest,
    ScanStatus,
    new_id,
)
from kimi.services.agent_orchestration import DurableAgentOrchestrator
from kimi.services.ai_review import OpenAIResponsesReviewer
from kimi.services.artifacts import ArtifactPublisher, Ed25519DSSESigner
from kimi.services.code_review import StaticCodeSecurityReviewer
from kimi.services.compliance import ComplianceReporter
from kimi.services.deep_sast import PythonProjectAnalyzer
from kimi.services.deployment import SignedWebhookDeploymentProvider
from kimi.services.exploit_intelligence import ExploitIntelligence
from kimi.services.intelligence import VulnerabilityIntelligence
from kimi.services.knowledge import OrganizationalKnowledgeService
from kimi.services.learning import OrganizationalLearningService
from kimi.services.mcp_watch import MCPWatch
from kimi.services.policy import (
    PolicyDecision,
    PolicyViolation,
    ReleasePolicyEngine,
    require_human_approval_evidence,
)
from kimi.services.reachability import ReachabilityAnalyzer
from kimi.services.registry import PackageRegistryVerifier
from kimi.services.release import GitHubReleaseProvider, new_release_record
from kimi.services.remediation import PatchGenerator
from kimi.services.repository import DependencyAnalyzer, RepositoryScanner
from kimi.services.risk import RiskAssessmentEngine
from kimi.services.runtime import RuntimeObservationService
from kimi.services.sbom import SBOMGenerator
from kimi.services.simulation import AttackGraphBuilder, MonteCarloAttackSimulator
from kimi.services.telemetry import OTLPMetricsConnector
from kimi.services.threat_graph import ThreatIntelligenceGraph
from kimi.services.twin import (
    DigitalTwinService,
    DisabledExecutionProvider,
    RemoteDockerExecutionProvider,
)
from kimi.storage import SQLiteStore


class ScanWorkflow:
    def __init__(self, settings: Settings, store: SQLiteStore) -> None:
        self.settings = settings
        self.store = store
        sync_roots = [settings.github_sync_root] if settings.github_sync_root else []
        self.repositories = RepositoryScanner(settings.workspace_root, sync_roots)
        self.dependencies = DependencyAnalyzer()
        self.sbom = SBOMGenerator()
        self.artifact_signer = Ed25519DSSESigner(settings.signing_private_key_pem_b64)
        self.artifacts = ArtifactPublisher(store, self.artifact_signer)
        self.compliance = ComplianceReporter()
        self.intelligence = VulnerabilityIntelligence(
            settings.osv_api_url,
            enable_external=settings.enable_external_intel,
            enable_demo=settings.enable_demo_intel,
        )
        self.code_review = StaticCodeSecurityReviewer()
        self.deep_sast = PythonProjectAnalyzer()
        self.ai_review = OpenAIResponsesReviewer(
            api_key=settings.ai_api_key,
            model=settings.ai_model,
            api_url=settings.ai_api_url,
            enabled=settings.enable_ai_review,
            timeout_seconds=settings.ai_timeout_seconds,
            max_files=settings.ai_max_files,
            max_characters=settings.ai_max_characters,
        )
        self.exploit_intelligence = ExploitIntelligence(
            settings.cisa_kev_url,
            settings.epss_api_url,
            nvd_url=settings.nvd_api_url,
            nvd_api_key=settings.nvd_api_key,
            enabled=settings.enable_exploit_intel,
        )
        self.mcp_watch = MCPWatch()
        self.reachability = ReachabilityAnalyzer()
        self.risk = RiskAssessmentEngine()
        self.patches = PatchGenerator()
        self.registry = PackageRegistryVerifier(
            settings.enable_registry_intel,
            scorecard_url=(
                settings.scorecard_api_url if settings.enable_scorecard_intel else None
            ),
            socket_url=(settings.socket_api_url if settings.enable_socket_intel else None),
            socket_api_key=settings.socket_api_key or None,
        )
        execution_provider = (
            RemoteDockerExecutionProvider(
                settings.twin_url, timeout_seconds=settings.twin_timeout_seconds
            )
            if settings.twin_url
            else DisabledExecutionProvider()
        )
        self.twins = DigitalTwinService(execution_provider)
        self.graph_builder = AttackGraphBuilder()
        self.simulator = MonteCarloAttackSimulator(settings.monte_carlo_runs)
        self.policy = ReleasePolicyEngine()
        self.agent_orchestrator = DurableAgentOrchestrator(store, self.policy)
        self.knowledge = OrganizationalKnowledgeService(store)
        self.threat_graph = ThreatIntelligenceGraph(store)
        self.learning = OrganizationalLearningService(store)
        self.runtime = RuntimeObservationService(store)
        self.telemetry = OTLPMetricsConnector(self.runtime)
        self.releases = GitHubReleaseProvider(
            api_url=settings.github_api_url,
            token=settings.github_write_token,
            enabled=settings.enable_github_writes,
        )
        self.deployments = SignedWebhookDeploymentProvider(
            deploy_url=settings.deployment_webhook_url,
            rollback_url=settings.rollback_webhook_url,
            secret=settings.deployment_webhook_secret,
            enabled=settings.enable_deployments,
        )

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
            sbom_validation = self.sbom.validate(report.sbom)
            report.providers["sbom_validation"] = sbom_validation
            if sbom_validation["status"] != "valid":
                raise ValueError(
                    "Generated SBOM failed CycloneDX 1.7 schema validation: "
                    f"{sbom_validation['errors'][0]}"
                )
            report.spdx = self.sbom.generate_spdx(
                report.repository_name, report.commit_sha, report.components
            )
            spdx_validation = self.sbom.validate_spdx(report.spdx)
            report.providers["spdx_validation"] = spdx_validation
            if spdx_validation["status"] != "valid":
                raise ValueError(
                    "Generated SPDX 2.3 document failed validation: "
                    f"{spdx_validation['errors'][0]}"
                )
            for kind, payload in (("cyclonedx", report.sbom), ("spdx", report.spdx)):
                artifact = self.artifacts.publish(report, kind, payload)
                report.artifact_ids.append(artifact.id)
            report.providers["artifact_publication"] = {
                "provider": "immutable-sqlite-artifact-registry",
                "status": "published",
                "artifacts": len(report.artifact_ids),
                "signed": self.artifact_signer.configured,
                "signature_format": "DSSE-Ed25519"
                if self.artifact_signer.configured
                else "unsigned",
                "evidence_kind": "observed",
            }

            dependency_findings, intelligence_status = await self.intelligence.analyze(
                report.components
            )
            report.providers["vulnerability_intelligence"] = intelligence_status
            if intelligence_status["status"] == "unavailable":
                report.warnings.append(
                    "Live OSV intelligence was unavailable; findings may only include "
                    "the offline baseline."
                )
            elif intelligence_status["status"] == "disabled":
                report.warnings.append(
                    "Live OSV intelligence is disabled; vulnerability results only use "
                    "the explicitly labeled offline advisory snapshot."
                )
            elif intelligence_status["status"] == "partial":
                report.warnings.append(
                    "Live OSV intelligence completed partially; invalid or rejected package "
                    f"queries: {intelligence_status['failed_queries']}."
                )
            dependency_findings = self.reachability.analyze(
                root, report.components, dependency_findings
            )
            report.findings = dependency_findings
            report.findings.extend(self.code_review.review(root))
            deep_analysis = self.deep_sast.analyze(root)
            report.findings.extend(deep_analysis.findings)
            report.providers["deep_sast"] = {
                "provider": "python-project-call-graph",
                "status": "completed",
                "language": "python",
                "functions": len(deep_analysis.nodes),
                "resolved_edges": sum(item["resolved"] for item in deep_analysis.edges),
                "edges": len(deep_analysis.edges),
                "entrypoints": len(deep_analysis.entrypoints),
                "findings": len(deep_analysis.findings),
                "warnings": deep_analysis.warnings,
                "evidence_kind": "inferred",
            }
            report.findings.extend(self.mcp_watch.scan(root))
            exploit_status = await self.exploit_intelligence.enrich(report.findings)
            report.providers["exploit_intelligence"] = exploit_status
            if exploit_status["status"] in {"partial", "unavailable"}:
                report.warnings.append(
                    "NVD, CISA KEV, or FIRST EPSS enrichment was not fully available; "
                    "exploit-prioritization evidence may be incomplete."
                )

            prior_outcomes = self.store.prior_candidate_outcomes_bulk(
                report.organization_id,
                {component.purl for component in report.components},
            )
            report.findings = self.risk.score(
                report.findings,
                internet_exposed=request.internet_exposed,
                business_criticality=request.business_criticality,
                prior_outcomes=prior_outcomes,
            )
            if request.generate_candidates:
                report.candidates = self.patches.generate(report.findings, report.components)
                report.providers["organizational_learning"] = self.learning.rerank(
                    report.organization_id, report.candidates, report.findings
                )
                registry_status = await self.registry.verify_all(report.candidates)
                report.providers["package_registry"] = registry_status
                if registry_status["not_found"]:
                    report.warnings.append(
                        f"{registry_status['not_found']} remediation target(s) were not found "
                        "in an authoritative package registry."
                    )
                if registry_status["unavailable"]:
                    report.warnings.append(
                        f"Registry verification was unavailable for "
                        f"{registry_status['unavailable']} remediation target(s)."
                    )
                report.validations = await self.twins.validate_all(root, report.candidates)
                for candidate in report.candidates:
                    validation = next(
                        (
                            item
                            for item in report.validations
                            if item.id == candidate.validation_id
                        ),
                        None,
                    )
                    if validation and validation.status in {"passed", "failed"}:
                        self.learning.record_candidate(
                            report,
                            candidate,
                            "validation",
                            "success" if validation.status == "passed" else "failure",
                            validation.provider,
                            details={"validation_id": validation.id},
                        )
                report.candidates.sort(key=lambda item: item.overall_score, reverse=True)
            if request.run_simulation:
                paths = self.graph_builder.from_findings(report.findings, request.internet_exposed)
                report.simulation = self.simulator.simulate(paths)
            report.summary = self._summary(report)
            report.providers["threat_intelligence_graph"] = self.threat_graph.ingest(
                report
            )
            evidence_artifacts = self.store.list_artifacts(
                report.organization_id, report.id, 20
            )
            compliance, executive = self.compliance.generate(
                report, evidence_artifacts
            )
            for kind, payload in (
                ("compliance", compliance),
                ("executive_report", executive),
            ):
                artifact = self.artifacts.publish(report, kind, payload)
                report.artifact_ids.append(artifact.id)
            report.providers["compliance_reporting"] = {
                "provider": "kimi-evidence-mapper",
                "status": "completed",
                "frameworks": ["NIST SSDF 1.1", "OWASP SCVS 1.0"],
                "controls": len(compliance["controls"]),
                "disclaimer": "evidence_assessment_not_certification",
                "evidence_kind": "inferred",
            }
            report.status = ScanStatus.COMPLETED
            report.completed_at = datetime.now(UTC)
            self.store.save_scan(report)
            agent_run = self.agent_orchestrator.create(report)
            report.providers["multi_agent_orchestration"] = {
                "provider": "kimi-durable-bounded-agent-state-machine",
                "status": agent_run.status,
                "run_id": agent_run.id,
                "agents": len(agent_run.steps),
                "final_decision": agent_run.final_decision,
                "tool_permissions": "per-agent-allowlist",
                "reasoning": "deterministic_evidence_agents",
                "evidence_kind": "inferred",
            }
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

    def deep_analysis(self, request: CodeReviewRequest) -> dict:
        root = self.repositories.resolve(request.repository_path)
        return self.deep_sast.analyze(root).as_dict()

    async def review_with_ai(self, request: CodeReviewRequest) -> dict:
        root = self.repositories.resolve(request.repository_path)
        static_findings = self.code_review.review(root, request.changed_files)
        deep = self.deep_sast.analyze(root)
        ai = await self.ai_review.review(
            root,
            request.changed_files,
            organization_id=request.organization_id,
        )
        return {
            "status": ai["status"],
            "provider": {
                key: ai[key]
                for key in ("provider", "enabled", "configured", "model", "response_id")
                if key in ai
            },
            "static_findings": static_findings,
            "deep_sast_findings": deep.findings,
            "ai_findings": ai["findings"],
            "call_graph": {
                "nodes": deep.nodes,
                "edges": deep.edges,
                "entrypoints": deep.entrypoints,
                "analysis": "bounded_interprocedural",
            },
            "warnings": [*deep.warnings, *ai["warnings"]],
            "authority": "advisory_only",
        }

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
        if request.decision == "approve":
            require_human_approval_evidence(report, candidate)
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
        self.learning.record_candidate(
            report,
            candidate,
            "human_decision",
            "approved" if request.decision == "approve" else "rejected",
            f"human:{request.actor}",
            weight=1.5,
            details={"reason": request.reason},
        )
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
        if event.scan_id and event.candidate_id and result.health in {"healthy", "critical"}:
            report = self.store.get_scan(event.scan_id, event.organization_id)
            candidate = next(
                (
                    item
                    for item in report.candidates
                    if item.id == event.candidate_id
                ),
                None,
            ) if report else None
            if report and candidate:
                self.learning.record_candidate(
                    report,
                    candidate,
                    "runtime",
                    result.health,
                    "runtime-observer",
                    weight=2.0,
                    details={"event_id": event.id, "environment": event.environment},
                )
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

    def record_outcome_feedback(
        self, request: OutcomeFeedbackRequest
    ):
        report = self.store.get_scan(request.scan_id, request.organization_id)
        if report is None:
            raise LookupError("Scan not found")
        candidate = next(
            (item for item in report.candidates if item.id == request.candidate_id), None
        )
        if candidate is None:
            raise LookupError("Candidate not found")
        outcome = self.learning.record_candidate(
            report,
            candidate,
            "runtime",
            request.result,
            f"human-feedback:{request.actor}",
            weight=2.0,
            details={"reason": request.reason},
        )
        if outcome is None:
            raise ValueError("Candidate is not linked to a dependency component")
        return outcome

    def ingest_otlp(self, payload: dict, organization_id: str) -> dict:
        result = self.telemetry.ingest(payload, organization_id)
        self.store.audit(
            AuditEvent(
                organization_id=organization_id,
                action="telemetry.otlp.ingested",
                actor="otlp-connector",
                resource_type="telemetry_batch",
                resource_id=new_id("otlp"),
                outcome="success",
                details={
                    "resource_metrics": result["resource_metrics"],
                    "events_created": result["events_created"],
                },
            )
        )
        return result

    async def create_pull_request_release(
        self, request: PullRequestReleaseRequest
    ) -> ReleaseRecord:
        report = self.store.get_scan(request.scan_id, request.organization_id)
        if report is None:
            raise LookupError("Scan not found")
        candidate = next(
            (item for item in report.candidates if item.id == request.candidate_id), None
        )
        if candidate is None:
            raise LookupError("Candidate not found")
        policy = self.policy.evaluate(report, candidate)
        if policy.requires_human and candidate.status != CandidateStatus.APPROVED:
            raise PolicyViolation("A recorded human approval is required before PR creation")
        validation = next(
            (item for item in report.validations if item.id == candidate.validation_id), None
        )
        if (
            validation is None
            or validation.status != "passed"
            or not validation.isolated
            or validation.checks.get("dependency_resolution") is not True
            or not validation.artifacts
        ):
            raise PolicyViolation(
                "Release requires passing isolated validation and materialized artifacts"
            )
        branch = f"kimi/{candidate.id}"
        result = await self.releases.create_pull_request(
            repository=request.repository_full_name,
            base_branch=request.base_branch,
            head_branch=branch,
            artifacts=validation.artifacts,
            title=candidate.title,
            body=self._release_body(report, candidate, policy.reasons),
        )
        release = new_release_record(
            organization_id=request.organization_id,
            scan_id=report.id,
            candidate_id=candidate.id,
            repository=request.repository_full_name,
            base_branch=request.base_branch,
            head_branch=branch,
            requires_human=policy.requires_human,
            provider_result=result,
        )
        if policy.allowed and self.settings.auto_merge_low_risk:
            merge = await self.releases.merge(release, release.head_sha)
            release.details["merge"] = merge
            release.status = "merged" if merge["merged"] else "merge_failed"
            release.updated_at = datetime.now(UTC)
        self.store.save_release(release)
        self.store.audit(
            AuditEvent(
                organization_id=request.organization_id,
                action="release.pull_request.created",
                actor="release-manager",
                resource_type="release",
                resource_id=release.id,
                outcome=release.status,
                details={
                    "repository": release.repository_full_name,
                    "pull_request": release.pull_request_number,
                    "auto_merge_policy": policy.allowed,
                },
            )
        )
        return release

    async def merge_release(
        self, release_id: str, request: MergeReleaseRequest
    ) -> ReleaseRecord:
        release = self.store.get_release(release_id, request.organization_id)
        if release is None:
            raise LookupError("Release not found")
        if release.status != "pull_request_open":
            raise ValueError("Only an open pull request can be merged")
        result = await self.releases.merge(release, request.expected_head_sha or release.head_sha)
        release.details["merge"] = result
        release.status = "merged" if result["merged"] else "merge_failed"
        release.updated_at = datetime.now(UTC)
        self.store.save_release(release)
        return release

    async def create_deployment(
        self, request: DeploymentCreateRequest
    ) -> DeploymentRecord:
        release = self.store.get_release(request.release_id, request.organization_id)
        if release is None:
            raise LookupError("Release not found")
        if release.status != "merged":
            raise PolicyViolation("Only a successfully merged release can be deployed")
        deployment = DeploymentRecord(
            organization_id=request.organization_id,
            release_id=release.id,
            repository_name=release.repository_full_name,
            environment=request.environment,
            artifact_ref=request.artifact_ref,
            status="deploying",
        )
        result = await self.deployments.deploy(
            {
                "deployment_id": deployment.id,
                "release_id": release.id,
                "repository": release.repository_full_name,
                "environment": request.environment,
                "artifact_ref": request.artifact_ref,
                "commit_sha": release.details.get("merge", {}).get("sha"),
                "strategy": "canary",
            },
            deployment.id,
        )
        deployment.provider_deployment_id = str(result.get("deployment_id", "")) or None
        deployment.revision = str(result.get("revision", "")) or None
        deployment.status = str(result.get("status", "canary_started"))
        deployment.details["deploy"] = result
        deployment.updated_at = datetime.now(UTC)
        self.store.save_deployment(deployment)
        return deployment

    async def observe_deployment(
        self,
        deployment_id: str,
        request: DeploymentObservationRequest,
    ) -> DeploymentRecord:
        deployment = self.store.get_deployment(deployment_id, request.organization_id)
        if deployment is None:
            raise LookupError("Deployment not found")
        release = self.store.get_release(deployment.release_id, request.organization_id)
        event = RuntimeEvent(
            organization_id=request.organization_id,
            repository_name=deployment.repository_name,
            scan_id=release.scan_id if release else None,
            candidate_id=release.candidate_id if release else None,
            environment=deployment.environment,
            event_type="deployment_canary",
            signals=request.signals,
        )
        observation = self.observe_runtime(event)
        deployment.health = observation.health
        deployment.details["last_observation"] = observation.model_dump(mode="json")
        deployment.status = (
            "healthy" if observation.health == "healthy" else "canary_failed"
        )
        deployment.updated_at = datetime.now(UTC)
        if (
            observation.health == "critical"
            and self.settings.auto_rollback_unhealthy_canary
        ):
            await self._rollback(deployment, observation.anomalies[0])
        self.store.save_deployment(deployment)
        return deployment

    async def rollback_deployment(
        self, deployment_id: str, request: RollbackRequest
    ) -> DeploymentRecord:
        deployment = self.store.get_deployment(deployment_id, request.organization_id)
        if deployment is None:
            raise LookupError("Deployment not found")
        await self._rollback(deployment, request.reason)
        self.store.save_deployment(deployment)
        return deployment

    async def _rollback(self, deployment: DeploymentRecord, reason: str) -> None:
        result = await self.deployments.rollback(
            {
                "deployment_id": deployment.id,
                "provider_deployment_id": deployment.provider_deployment_id,
                "revision": deployment.revision,
                "repository": deployment.repository_name,
                "environment": deployment.environment,
                "reason": reason,
            },
            f"rollback:{deployment.id}:{deployment.revision or 'unknown'}",
        )
        deployment.details["rollback"] = result
        deployment.status = "rolled_back" if result.get("rolled_back") else "rollback_failed"
        deployment.updated_at = datetime.now(UTC)

    @staticmethod
    def _release_body(report: ScanReport, candidate, reasons: tuple[str, ...]) -> str:
        return "\n".join(
            [
                "## KIMI validated security remediation",
                "",
                f"Scan: `{report.id}`",
                f"Candidate: `{candidate.id}`",
                f"Strategy: `{candidate.strategy}`",
                f"Security score: {candidate.security_score}",
                f"Compatibility score: {candidate.compatibility_score}",
                "",
                "### Evidence gate",
                "- Authoritative registry target verified",
                "- Dependency resolution passed in the isolated twin",
                "- Discovered tests passed in the isolated twin",
                *[f"- {reason}" for reason in reasons],
                "",
                "Generated from validated artifacts; model output cannot authorize release.",
            ]
        )

    @staticmethod
    def _summary(report: ScanReport) -> dict:
        counts: dict[str, int] = {item: 0 for item in ("critical", "high", "medium", "low", "info")}
        evidence_counts: dict[str, int] = {}
        for finding in report.findings:
            counts[finding.severity.value] += 1
            for evidence in finding.evidence:
                evidence_counts[evidence.kind.value] = (
                    evidence_counts.get(evidence.kind.value, 0) + 1
                )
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
            "evidence": evidence_counts,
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
