from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

from kimi.domain import AgentRun, AgentStepRecord, ScanReport
from kimi.services.policy import ReleasePolicyEngine
from kimi.storage import SQLiteStore


@dataclass(frozen=True, slots=True)
class AgentContext:
    report: ScanReport
    store: SQLiteStore
    policy: ReleasePolicyEngine
    allowed_tools: frozenset[str]

    def use(self, tool: str) -> None:
        if tool not in self.allowed_tools:
            raise PermissionError(f"Agent is not permitted to use tool: {tool}")

    def artifacts(self):
        self.use("artifacts.read")
        return self.store.list_artifacts(
            self.report.organization_id, self.report.id, 20
        )

    def threat_graph(self):
        self.use("threat_graph.read")
        return self.store.threat_graph(self.report.organization_id, limit=10_000)


class BoundedAgent(Protocol):
    name: str
    allowed_tools: frozenset[str]

    def execute(self, context: AgentContext) -> dict[str, Any]: ...


class RepositoryEvidenceAgent:
    name = "repository_scanner_agent"
    allowed_tools = frozenset({"scan.inventory.read"})

    def execute(self, context: AgentContext) -> dict[str, Any]:
        context.use("scan.inventory.read")
        complete = sum(
            component.dependency_graph_complete
            for component in context.report.components
        )
        return {
            "repository": context.report.repository_name,
            "languages": context.report.languages,
            "manifests": len(context.report.manifests),
            "components": len(context.report.components),
            "complete_component_graphs": complete,
            "evidence": "observed_repository_files",
            "block_workflow": context.report.status.value != "completed",
        }


class ThreatCorrelationAgent:
    name = "vulnerability_intelligence_agent"
    allowed_tools = frozenset({"scan.findings.read", "threat_graph.read"})

    def execute(self, context: AgentContext) -> dict[str, Any]:
        context.use("scan.findings.read")
        graph = context.threat_graph()
        provider = context.report.providers.get("vulnerability_intelligence", {})
        return {
            "findings": len(context.report.findings),
            "critical": sum(
                finding.severity.value == "critical"
                for finding in context.report.findings
            ),
            "provider_status": provider.get("status", "unknown"),
            "graph_nodes": len(graph["nodes"]),
            "graph_edges": len(graph["edges"]),
            "evidence": "provider_and_persisted_graph",
            "block_workflow": False,
        }


class RemediationSelectionAgent:
    name = "patch_generator_agent"
    allowed_tools = frozenset({"scan.candidates.read"})

    def execute(self, context: AgentContext) -> dict[str, Any]:
        context.use("scan.candidates.read")
        ordered = sorted(
            context.report.candidates,
            key=lambda candidate: candidate.overall_score,
            reverse=True,
        )
        return {
            "candidates": len(ordered),
            "ranked_candidate_ids": [candidate.id for candidate in ordered[:20]],
            "selection_basis": "explicit_weighted_scores_plus_bounded_outcome_history",
            "evidence": "recommended",
            "block_workflow": False,
        }


class TwinValidationAgent:
    name = "digital_twin_qa_agent"
    allowed_tools = frozenset({"scan.validations.read"})

    def execute(self, context: AgentContext) -> dict[str, Any]:
        context.use("scan.validations.read")
        eligible = [
            validation
            for validation in context.report.validations
            if validation.status == "passed"
            and validation.isolated
            and validation.checks.get("dependency_resolution") is True
        ]
        return {
            "validations": len(context.report.validations),
            "eligible_validations": len(eligible),
            "eligible_candidate_ids": [item.candidate_id for item in eligible],
            "evidence": "observed_isolated_execution",
            "block_workflow": False,
        }


class SecurityAuditorAgent:
    name = "security_auditor_agent"
    allowed_tools = frozenset({"artifacts.read"})

    def execute(self, context: AgentContext) -> dict[str, Any]:
        artifacts = context.artifacts()
        kinds = {artifact.kind for artifact in artifacts}
        return {
            "artifact_kinds": sorted(kinds),
            "signed_artifacts": sum(
                artifact.signature_status == "signed" for artifact in artifacts
            ),
            "compliance_report_present": "compliance" in kinds,
            "executive_report_present": "executive_report" in kinds,
            "evidence": "immutable_artifact_registry",
            "block_workflow": not {
                "cyclonedx",
                "spdx",
                "compliance",
                "executive_report",
            }.issubset(kinds),
        }


class ReleaseManagerAgent:
    name = "release_manager_agent"
    allowed_tools = frozenset(
        {"scan.candidates.read", "scan.validations.read", "policy.evaluate"}
    )

    def execute(self, context: AgentContext) -> dict[str, Any]:
        context.use("scan.candidates.read")
        context.use("scan.validations.read")
        context.use("policy.evaluate")
        passing_ids = {
            validation.candidate_id
            for validation in context.report.validations
            if validation.status == "passed"
            and validation.isolated
            and validation.checks.get("dependency_resolution") is True
        }
        candidates = sorted(
            (
                candidate
                for candidate in context.report.candidates
                if candidate.id in passing_ids
            ),
            key=lambda candidate: candidate.overall_score,
            reverse=True,
        )
        if not candidates:
            return {
                "decision": "blocked_no_validated_candidate",
                "candidate_id": None,
                "evidence": "policy_evaluation",
                "block_workflow": False,
            }
        selected = candidates[0]
        policy = context.policy.evaluate(context.report, selected)
        decision = (
            "ready_for_automated_release"
            if policy.allowed and not policy.requires_human
            else "human_approval_required"
        )
        return {
            "decision": decision,
            "candidate_id": selected.id,
            "policy_allowed": policy.allowed,
            "requires_human": policy.requires_human,
            "reasons": list(policy.reasons),
            "evidence": "policy_evaluation",
            "block_workflow": False,
        }


class DurableAgentOrchestrator:
    max_steps = 10

    def __init__(self, store: SQLiteStore, policy: ReleasePolicyEngine) -> None:
        self.store = store
        self.policy = policy
        self.agents: tuple[BoundedAgent, ...] = (
            RepositoryEvidenceAgent(),
            ThreatCorrelationAgent(),
            RemediationSelectionAgent(),
            TwinValidationAgent(),
            SecurityAuditorAgent(),
            ReleaseManagerAgent(),
        )
        if len(self.agents) > self.max_steps:
            raise ValueError("Agent workflow exceeds the bounded step limit")

    def create(self, report: ScanReport) -> AgentRun:
        run = AgentRun(
            organization_id=report.organization_id,
            scan_id=report.id,
            steps=[
                AgentStepRecord(
                    agent=agent.name,
                    allowed_tools=sorted(agent.allowed_tools),
                )
                for agent in self.agents
            ],
        )
        self.store.save_agent_run(run)
        return self.execute(run, report)

    def resume(self, run: AgentRun, report: ScanReport) -> AgentRun:
        if run.status not in {"blocked", "failed", "running", "queued"}:
            return run
        if run.current_step < len(run.steps):
            step = run.steps[run.current_step]
            if step.status in {"blocked", "failed", "running"}:
                step.status = "pending"
                step.error = None
        return self.execute(run, report)

    def execute(self, run: AgentRun, report: ScanReport) -> AgentRun:
        run.status = "running"
        run.updated_at = datetime.now(UTC)
        self.store.save_agent_run(run)
        for index in range(run.current_step, len(self.agents)):
            agent = self.agents[index]
            step = run.steps[index]
            if step.status == "completed":
                run.current_step = index + 1
                continue
            step.status = "running"
            step.started_at = datetime.now(UTC)
            run.current_step = index
            run.updated_at = datetime.now(UTC)
            self.store.save_agent_run(run)
            try:
                context = AgentContext(
                    report=report,
                    store=self.store,
                    policy=self.policy,
                    allowed_tools=agent.allowed_tools,
                )
                output = agent.execute(context)
                step.output = output
                step.evaluation = self._evaluate(agent.name, output)
                step.completed_at = datetime.now(UTC)
                if output.get("block_workflow"):
                    step.status = "blocked"
                    run.status = "blocked"
                    run.updated_at = datetime.now(UTC)
                    self.store.save_agent_run(run)
                    return run
                step.status = "completed"
                run.current_step = index + 1
                self.store.save_agent_run(run)
            except Exception as exc:
                step.status = "failed"
                step.error = f"{type(exc).__name__}: {exc}"[:500]
                step.completed_at = datetime.now(UTC)
                run.status = "failed"
                run.updated_at = datetime.now(UTC)
                self.store.save_agent_run(run)
                return run
        run.status = "completed"
        run.final_decision = str(run.steps[-1].output.get("decision", "unknown"))
        run.updated_at = datetime.now(UTC)
        self.store.save_agent_run(run)
        return run

    @staticmethod
    def _evaluate(agent_name: str, output: dict[str, Any]) -> dict[str, Any]:
        return {
            "agent": agent_name,
            "output_is_object": isinstance(output, dict),
            "declares_evidence": bool(output.get("evidence")),
            "decision_is_advisory": True,
            "passed": isinstance(output, dict) and bool(output.get("evidence")),
        }
