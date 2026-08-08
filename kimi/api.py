from __future__ import annotations

import json

import httpx
from fastapi import APIRouter, Header, HTTPException, Query, Request, Response

from kimi.capabilities import capability_report
from kimi.domain import (
    ApprovalRequest,
    AttackLabRequest,
    CodeReviewRequest,
    DeploymentCreateRequest,
    DeploymentObservationRequest,
    GitHubRepositoryScanRequest,
    GitHubSyncRequest,
    MergeReleaseRequest,
    OutcomeFeedbackRequest,
    PullRequestReleaseRequest,
    RollbackRequest,
    RuntimeEvent,
    ScanRequest,
)
from kimi.services.artifacts import Ed25519DSSESigner
from kimi.services.automation import GitHubAutomationService, verify_github_signature
from kimi.services.github import GitHubProviderError
from kimi.services.metrics import render_prometheus_text
from kimi.services.policy import PolicyViolation
from kimi.services.simulation import SupplyChainScenarioCatalog
from kimi.services.workflow import ScanWorkflow
from kimi.storage import SQLiteStore


def create_router(
    workflow: ScanWorkflow,
    store: SQLiteStore,
    automation: GitHubAutomationService | None = None,
) -> APIRouter:
    router = APIRouter(prefix="/api/v1")

    def require_org(requested: str, header: str) -> str:
        if requested != header:
            raise HTTPException(403, "Organization scope does not match request header")
        return header

    @router.get("/health")
    async def health() -> dict:
        twin = await workflow.twins.health()
        return {
            "status": "ok",
            "service": "kimi",
            "execution_provider": twin["provider"],
            "digital_twin": twin,
            "vulnerability_intelligence": {
                "provider": "OSV.dev",
                "enabled": workflow.settings.enable_external_intel,
                "demo_intelligence_enabled": workflow.settings.enable_demo_intel,
            },
            "package_registry_intelligence": {
                "enabled": workflow.settings.enable_registry_intel,
                "mode": "authoritative_public_registries",
                "openssf_scorecard_enabled": workflow.settings.enable_scorecard_intel,
                "socket_dev_enabled": workflow.settings.enable_socket_intel,
                "socket_dev_configured": workflow.settings.socket_intel_configured,
            },
            "exploit_intelligence": {
                "enabled": workflow.settings.enable_exploit_intel,
                "providers": ["NVD", "CISA KEV", "FIRST EPSS"],
            },
            "ai_code_review": workflow.ai_review.health(),
            "authentication": {
                "mode": workflow.settings.auth_mode,
                "configured": workflow.settings.authentication_configured,
                "rbac": workflow.settings.auth_mode != "disabled",
            },
            "release_automation": workflow.releases.health(),
            "deployment": workflow.deployments.health(),
            "artifact_signing": {
                "configured": workflow.artifact_signer.configured,
                "algorithm": "Ed25519",
                "envelope": "DSSE 1.0.2",
                "key_id": workflow.artifact_signer.key_id,
            },
        }

    @router.get("/digital-twin/health")
    async def digital_twin_health() -> dict:
        return await workflow.twins.health()

    @router.get("/capabilities")
    def capabilities() -> dict:
        return capability_report(workflow.settings)

    @router.get("/metrics")
    def prometheus_metrics(
        x_organization_id: str = Header(default="default"),
    ) -> Response:
        body = render_prometheus_text(store, x_organization_id)
        return Response(content=body, media_type="text/plain; version=0.0.4; charset=utf-8")

    @router.post("/scans")
    async def create_scan(
        request: ScanRequest,
        x_organization_id: str = Header(default="default"),
    ):
        require_org(request.organization_id, x_organization_id)
        try:
            return await workflow.run(request)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    @router.get("/scans")
    def list_scans(
        limit: int = Query(default=100, ge=1, le=500),
        x_organization_id: str = Header(default="default"),
    ):
        return store.list_scans(x_organization_id, limit)

    @router.get("/scans/{scan_id}")
    def get_scan(scan_id: str, x_organization_id: str = Header(default="default")):
        report = store.get_scan(scan_id, x_organization_id)
        if report is None:
            raise HTTPException(404, "Scan not found")
        return report

    @router.post("/scans/{scan_id}/decisions")
    def decide_candidate(
        scan_id: str,
        request: ApprovalRequest,
        x_organization_id: str = Header(default="default"),
    ):
        try:
            approval, policy = workflow.approve(scan_id, x_organization_id, request)
        except LookupError as exc:
            raise HTTPException(404, str(exc)) from exc
        except PolicyViolation as exc:
            raise HTTPException(409, str(exc)) from exc
        return {"approval": approval, "automation_policy": policy}

    @router.post("/code-reviews")
    def review_code(
        request: CodeReviewRequest,
        x_organization_id: str = Header(default="default"),
    ):
        require_org(request.organization_id, x_organization_id)
        try:
            return workflow.review(request)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    @router.post("/code-reviews/deep")
    def deep_code_analysis(
        request: CodeReviewRequest,
        x_organization_id: str = Header(default="default"),
    ):
        require_org(request.organization_id, x_organization_id)
        try:
            return workflow.deep_analysis(request)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    @router.post("/code-reviews/ai")
    async def ai_code_review(
        request: CodeReviewRequest,
        x_organization_id: str = Header(default="default"),
    ):
        require_org(request.organization_id, x_organization_id)
        try:
            return await workflow.review_with_ai(request)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    @router.get("/organization/graph")
    def organization_graph(x_organization_id: str = Header(default="default")):
        return workflow.knowledge.graph(x_organization_id)

    @router.get("/organization/blast-radius")
    def blast_radius(x_organization_id: str = Header(default="default")):
        return workflow.knowledge.blast_radius(x_organization_id)

    @router.get("/organization/threat-graph")
    def threat_graph(
        node_type: str | None = Query(default=None, max_length=80),
        limit: int = Query(default=5000, ge=1, le=10_000),
        x_organization_id: str = Header(default="default"),
    ):
        return workflow.threat_graph.graph(x_organization_id, node_type, limit)

    @router.get("/organization/learning")
    def organizational_learning(
        x_organization_id: str = Header(default="default"),
    ):
        return workflow.learning.organization_summary(x_organization_id)

    @router.post("/organization/learning/outcomes")
    def record_learning_outcome(
        request: OutcomeFeedbackRequest,
        x_organization_id: str = Header(default="default"),
    ):
        require_org(request.organization_id, x_organization_id)
        try:
            return workflow.record_outcome_feedback(request)
        except LookupError as exc:
            raise HTTPException(404, str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc

    @router.get("/organization/repositories")
    def repositories(x_organization_id: str = Header(default="default")):
        return [
            workflow.knowledge.repository_summary(report)
            for report in store.list_scans(x_organization_id, 500)
        ]

    @router.get("/artifacts")
    def list_artifacts(
        scan_id: str | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=500),
        x_organization_id: str = Header(default="default"),
    ):
        return store.list_artifacts(x_organization_id, scan_id, limit)

    @router.get("/artifacts/{artifact_id}")
    def get_artifact(
        artifact_id: str, x_organization_id: str = Header(default="default")
    ):
        artifact = store.get_artifact(artifact_id, x_organization_id)
        if artifact is None:
            raise HTTPException(404, "Artifact not found")
        return artifact

    @router.post("/artifacts/{artifact_id}/verify")
    def verify_artifact(
        artifact_id: str, x_organization_id: str = Header(default="default")
    ):
        artifact = store.get_artifact(artifact_id, x_organization_id)
        if artifact is None:
            raise HTTPException(404, "Artifact not found")
        if artifact.dsse_envelope is None:
            return {
                "valid": False,
                "status": "unsigned",
                "sha256": artifact.sha256,
                "detail": "Artifact was published without a configured signing identity.",
            }
        return Ed25519DSSESigner.verify(artifact.dsse_envelope, artifact.sha256)

    @router.get("/reports/{scan_id}")
    def scan_reports(
        scan_id: str, x_organization_id: str = Header(default="default")
    ):
        report = store.get_scan(scan_id, x_organization_id)
        if report is None:
            raise HTTPException(404, "Scan not found")
        artifacts = store.list_artifacts(x_organization_id, scan_id, 20)
        return {
            "scan_id": scan_id,
            "compliance": next(
                (item for item in artifacts if item.kind == "compliance"), None
            ),
            "executive": next(
                (item for item in artifacts if item.kind == "executive_report"), None
            ),
        }

    @router.post("/github/sync")
    async def github_sync(
        request: GitHubSyncRequest,
        x_organization_id: str = Header(default="default"),
    ):
        require_org(request.organization_id, x_organization_id)
        if automation is None:
            raise HTTPException(503, "GitHub automation service is unavailable")
        try:
            return await automation.synchronize(request)
        except (GitHubProviderError, ValueError) as exc:
            raise HTTPException(502, str(exc)) from exc

    @router.post("/github/repository-scans")
    async def github_repository_scan(
        request: GitHubRepositoryScanRequest,
        x_organization_id: str = Header(default="default"),
    ):
        require_org(request.organization_id, x_organization_id)
        if automation is None:
            raise HTTPException(503, "GitHub automation service is unavailable")
        try:
            return await automation.scan_repository_url(request)
        except GitHubProviderError as exc:
            raise HTTPException(400, str(exc)) from exc

    @router.post("/github/webhooks")
    async def github_webhook(
        request: Request,
        x_hub_signature_256: str = Header(default=""),
        x_github_event: str = Header(default=""),
        x_github_delivery: str = Header(default=""),
    ):
        if automation is None:
            raise HTTPException(503, "GitHub automation service is unavailable")
        if not workflow.settings.github_webhook_secret:
            raise HTTPException(503, "GitHub webhook secret is not configured")
        body = await request.body()
        if len(body) > 2 * 1024 * 1024:
            raise HTTPException(413, "GitHub webhook payload exceeds the byte limit")
        if not verify_github_signature(
            workflow.settings.github_webhook_secret, body, x_hub_signature_256
        ):
            raise HTTPException(403, "GitHub webhook signature is invalid")
        if not x_github_event or not x_github_delivery:
            raise HTTPException(400, "GitHub webhook event headers are incomplete")
        try:
            payload = json.loads(body)
            if not isinstance(payload, dict):
                raise ValueError("Webhook payload must be an object")
            organization_id, job, duplicate = automation.enqueue_webhook(
                x_github_event, x_github_delivery, payload
            )
        except (json.JSONDecodeError, ValueError) as exc:
            raise HTTPException(400, str(exc)) from exc
        return {
            "accepted": True,
            "organization_id": organization_id,
            "duplicate": duplicate,
            "job": job,
        }

    @router.get("/automation/jobs")
    def automation_jobs(
        limit: int = Query(default=100, ge=1, le=500),
        x_organization_id: str = Header(default="default"),
    ):
        return store.list_jobs(x_organization_id, limit)

    @router.post("/scans/{scan_id}/agent-runs")
    def create_agent_run(
        scan_id: str, x_organization_id: str = Header(default="default")
    ):
        report = store.get_scan(scan_id, x_organization_id)
        if report is None:
            raise HTTPException(404, "Scan not found")
        if report.status.value != "completed":
            raise HTTPException(409, "Only completed scans can be orchestrated")
        return workflow.agent_orchestrator.create(report)

    @router.get("/agent-runs")
    def list_agent_runs(
        limit: int = Query(default=100, ge=1, le=500),
        x_organization_id: str = Header(default="default"),
    ):
        return store.list_agent_runs(x_organization_id, limit)

    @router.get("/agent-runs/{run_id}")
    def get_agent_run(
        run_id: str, x_organization_id: str = Header(default="default")
    ):
        run = store.get_agent_run(run_id, x_organization_id)
        if run is None:
            raise HTTPException(404, "Agent run not found")
        return run

    @router.post("/agent-runs/{run_id}/resume")
    def resume_agent_run(
        run_id: str, x_organization_id: str = Header(default="default")
    ):
        run = store.get_agent_run(run_id, x_organization_id)
        if run is None:
            raise HTTPException(404, "Agent run not found")
        report = store.get_scan(run.scan_id, x_organization_id)
        if report is None:
            raise HTTPException(404, "Scan not found")
        return workflow.agent_orchestrator.resume(run, report)

    @router.post("/automation/jobs/run")
    async def run_automation_jobs(
        limit: int = Query(default=1, ge=1, le=100),
        x_organization_id: str = Header(default="default"),
    ):
        if automation is None:
            raise HTTPException(503, "GitHub automation service is unavailable")
        return await automation.process_pending(limit, x_organization_id)

    @router.post("/automation/jobs/{job_id}/retry")
    def retry_automation_job(
        job_id: str, x_organization_id: str = Header(default="default")
    ):
        if automation is None:
            raise HTTPException(503, "GitHub automation service is unavailable")
        try:
            return automation.retry_failed(job_id, x_organization_id)
        except LookupError as exc:
            raise HTTPException(404, str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc

    @router.get("/automation/jobs/{job_id}")
    def automation_job(
        job_id: str, x_organization_id: str = Header(default="default")
    ):
        job = store.get_job(job_id, x_organization_id)
        if job is None:
            raise HTTPException(404, "Automation job not found")
        return job

    @router.get("/automation/repositories")
    def automation_repositories(
        limit: int = Query(default=500, ge=1, le=500),
        x_organization_id: str = Header(default="default"),
    ):
        return store.list_registrations(x_organization_id, limit)

    @router.get("/attack-scenarios")
    def attack_scenarios() -> dict:
        return {
            "evidence_kind": "simulated",
            "execution": "catalog_only",
            "scenarios": SupplyChainScenarioCatalog().catalog(),
        }

    @router.post("/attack-lab/run")
    async def run_attack_lab(
        request: AttackLabRequest,
        x_organization_id: str = Header(default="default"),
    ):
        require_org(request.organization_id, x_organization_id)
        return await workflow.twins.run_attack_lab(request)

    @router.get("/audit")
    def audit(
        limit: int = Query(default=100, ge=1, le=500),
        x_organization_id: str = Header(default="default"),
    ):
        return store.list_audit(x_organization_id, limit)

    @router.post("/runtime/events")
    def observe_runtime(
        event: RuntimeEvent,
        x_organization_id: str = Header(default="default"),
    ):
        require_org(event.organization_id, x_organization_id)
        return workflow.observe_runtime(event)

    @router.get("/runtime/events")
    def runtime_events(
        limit: int = Query(default=100, ge=1, le=500),
        x_organization_id: str = Header(default="default"),
    ):
        return store.list_runtime_events(x_organization_id, limit)

    @router.post("/releases/github/pull-requests")
    async def create_pull_request_release(
        request: PullRequestReleaseRequest,
        x_organization_id: str = Header(default="default"),
    ):
        require_org(request.organization_id, x_organization_id)
        try:
            return await workflow.create_pull_request_release(request)
        except LookupError as exc:
            raise HTTPException(404, str(exc)) from exc
        except PolicyViolation as exc:
            raise HTTPException(409, str(exc)) from exc
        except (ValueError, RuntimeError, httpx.HTTPError) as exc:
            raise HTTPException(502, str(exc)) from exc

    @router.post("/releases/{release_id}/merge")
    async def merge_release(
        release_id: str,
        request: MergeReleaseRequest,
        x_organization_id: str = Header(default="default"),
    ):
        require_org(request.organization_id, x_organization_id)
        try:
            return await workflow.merge_release(release_id, request)
        except LookupError as exc:
            raise HTTPException(404, str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc
        except (RuntimeError, httpx.HTTPError) as exc:
            raise HTTPException(502, str(exc)) from exc

    @router.get("/releases")
    def list_releases(
        limit: int = Query(default=100, ge=1, le=500),
        x_organization_id: str = Header(default="default"),
    ):
        return store.list_releases(x_organization_id, limit)

    @router.post("/deployments")
    async def create_deployment(
        request: DeploymentCreateRequest,
        x_organization_id: str = Header(default="default"),
    ):
        require_org(request.organization_id, x_organization_id)
        try:
            return await workflow.create_deployment(request)
        except LookupError as exc:
            raise HTTPException(404, str(exc)) from exc
        except PolicyViolation as exc:
            raise HTTPException(409, str(exc)) from exc
        except (RuntimeError, httpx.HTTPError, ValueError) as exc:
            raise HTTPException(502, str(exc)) from exc

    @router.post("/deployments/{deployment_id}/observe")
    async def observe_deployment(
        deployment_id: str,
        request: DeploymentObservationRequest,
        x_organization_id: str = Header(default="default"),
    ):
        require_org(request.organization_id, x_organization_id)
        try:
            return await workflow.observe_deployment(deployment_id, request)
        except LookupError as exc:
            raise HTTPException(404, str(exc)) from exc
        except (RuntimeError, httpx.HTTPError, ValueError) as exc:
            raise HTTPException(502, str(exc)) from exc

    @router.post("/deployments/{deployment_id}/rollback")
    async def rollback_deployment(
        deployment_id: str,
        request: RollbackRequest,
        x_organization_id: str = Header(default="default"),
    ):
        require_org(request.organization_id, x_organization_id)
        try:
            return await workflow.rollback_deployment(deployment_id, request)
        except LookupError as exc:
            raise HTTPException(404, str(exc)) from exc
        except (RuntimeError, httpx.HTTPError, ValueError) as exc:
            raise HTTPException(502, str(exc)) from exc

    @router.get("/deployments")
    def list_deployments(
        limit: int = Query(default=100, ge=1, le=500),
        x_organization_id: str = Header(default="default"),
    ):
        return store.list_deployments(x_organization_id, limit)

    @router.post("/telemetry/otlp/v1/metrics")
    async def ingest_otlp_metrics(
        request: Request,
        x_organization_id: str = Header(default="default"),
    ):
        body = await request.body()
        if len(body) > 2 * 1024 * 1024:
            raise HTTPException(413, "OTLP JSON payload exceeds the byte limit")
        try:
            payload = json.loads(body)
            if not isinstance(payload, dict):
                raise ValueError("OTLP JSON payload must be an object")
            return workflow.ingest_otlp(payload, x_organization_id)
        except (json.JSONDecodeError, ValueError) as exc:
            raise HTTPException(400, str(exc)) from exc

    return router
