from __future__ import annotations

from fastapi import APIRouter, Header, HTTPException, Query

from kimi.domain import ApprovalRequest, CodeReviewRequest, RuntimeEvent, ScanRequest
from kimi.services.simulation import SupplyChainAttackSimulator
from kimi.services.workflow import ScanWorkflow
from kimi.storage import SQLiteStore


def create_router(workflow: ScanWorkflow, store: SQLiteStore) -> APIRouter:
    router = APIRouter(prefix="/api/v1")

    def require_org(requested: str, header: str) -> str:
        if requested != header:
            raise HTTPException(403, "Organization scope does not match request header")
        return header

    @router.get("/health")
    def health() -> dict:
        return {
            "status": "ok",
            "service": "kimi",
            "execution_provider": "disabled-safe-default",
        }

    @router.get("/capabilities")
    def capabilities() -> dict:
        return {
            "implemented": [
                "repository_inventory",
                "multi_ecosystem_dependency_analysis",
                "cyclonedx_sbom",
                "vulnerability_intelligence",
                "malicious_package_intelligence",
                "conservative_reachability",
                "explainable_risk",
                "ai_code_review_foundation",
                "mcp_supply_chain_watch",
                "multi_candidate_remediation",
                "secure_dependency_recommendations",
                "digital_twin_provider_interface",
                "monte_carlo_attack_model",
                "supply_chain_scenario_catalog",
                "organization_memory",
                "blast_radius",
                "human_approval_policy",
                "audit_log",
            ],
            "provider_dependent": [
                "isolated_candidate_execution",
                "git_pull_request_creation",
                "autonomous_merge",
                "deployment_and_rollback",
                "runtime_telemetry_ingestion",
                "commercial_threat_feeds",
            ],
        }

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

    @router.get("/organization/graph")
    def organization_graph(x_organization_id: str = Header(default="default")):
        return workflow.knowledge.graph(x_organization_id)

    @router.get("/organization/blast-radius")
    def blast_radius(x_organization_id: str = Header(default="default")):
        return workflow.knowledge.blast_radius(x_organization_id)

    @router.get("/organization/repositories")
    def repositories(x_organization_id: str = Header(default="default")):
        return [
            workflow.knowledge.repository_summary(report)
            for report in store.list_scans(x_organization_id, 500)
        ]

    @router.get("/attack-scenarios")
    def attack_scenarios() -> dict:
        return SupplyChainAttackSimulator().catalog()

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

    return router
