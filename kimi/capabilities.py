from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from kimi.config import Settings


class CapabilityStatus(StrEnum):
    WORKING = "working"
    PARTIAL = "partial"
    MODELED = "modeled_or_simulated"
    MISSING = "missing"


class CapabilityEvidence(StrEnum):
    OBSERVED = "observed"
    INFERRED = "inferred"
    MODELED = "modeled"
    SIMULATED = "simulated"
    RECOMMENDED = "recommended"
    NONE = "none"


class CapabilityAvailability(StrEnum):
    BUILT_IN = "built_in"
    PROVIDER_DEPENDENT = "provider_dependent"
    NOT_AVAILABLE = "not_available"


@dataclass(frozen=True, slots=True)
class Capability:
    id: str
    title: str
    status: CapabilityStatus
    evidence: CapabilityEvidence
    availability: CapabilityAvailability
    summary: str
    limitation: str
    provider_setting: str | None = None

    def as_dict(self, settings: Settings) -> dict[str, str | bool | None]:
        configured: bool | None
        if self.availability == CapabilityAvailability.NOT_AVAILABLE:
            configured = False
        elif self.provider_setting:
            configured = bool(getattr(settings, self.provider_setting))
        else:
            configured = None
        return {
            "id": self.id,
            "title": self.title,
            "status": self.status.value,
            "evidence_kind": self.evidence.value,
            "availability": self.availability.value,
            "configured": configured,
            "summary": self.summary,
            "limitation": self.limitation,
        }


CAPABILITIES = (
    Capability(
        "repository_inventory",
        "Local and synchronized repository inventory",
        CapabilityStatus.WORKING,
        CapabilityEvidence.OBSERVED,
        CapabilityAvailability.BUILT_IN,
        "Reads real workspace files or immutable GitHub archive copies and identifies "
        "languages and manifests.",
        "GitHub discovery is organization-scoped; GitLab and other providers are not connected.",
    ),
    Capability(
        "dependency_analysis",
        "Dependency analysis",
        CapabilityStatus.PARTIAL,
        CapabilityEvidence.OBSERVED,
        CapabilityAvailability.BUILT_IN,
        "Parses common manifests and preserves proven npm, pnpm, Cargo, Poetry/uv, "
        "Yarn, and Bundler lockfile edges; also reads go.sum and Gradle dependency "
        "lockfiles for accurate resolved versions.",
        "go.sum and Gradle lockfiles are flat resolved-version records, not dependency "
        "graphs -- neither ecosystem exposes edges in a static file without executing a "
        "build tool, which this project's static-only security model does not do. "
        "Pipfile and unlocked Maven/Gradle manifests still lack graph evidence entirely.",
    ),
    Capability(
        "cyclonedx_sbom_generation",
        "CycloneDX SBOM generation",
        CapabilityStatus.PARTIAL,
        CapabilityEvidence.OBSERVED,
        CapabilityAvailability.BUILT_IN,
        "Generates strict schema-validated CycloneDX 1.7 JSON with proven graph edges and "
        "explicit incomplete compositions.",
        "Signing, publication, and resolver-backed edges for every ecosystem remain missing.",
    ),
    Capability(
        "live_osv_vulnerability_intelligence",
        "Live OSV vulnerability intelligence",
        CapabilityStatus.WORKING,
        CapabilityEvidence.OBSERVED,
        CapabilityAvailability.PROVIDER_DEPENDENT,
        "Queries OSV for exact discovered package versions and records provider status.",
        "Requires network access; broader NVD, OpenSSF, and commercial feeds are not "
        "integrated.",
        "enable_external_intel",
    ),
    Capability(
        "offline_advisory_snapshot",
        "Offline advisory snapshot",
        CapabilityStatus.PARTIAL,
        CapabilityEvidence.INFERRED,
        CapabilityAvailability.BUILT_IN,
        "Matches packages against a small stored snapshot of real advisories when live "
        "intelligence providers are unavailable, keeping offline scans deterministic.",
        "This is intentionally a small fallback fixture, not a growing local database -- "
        "the correct way to get comprehensive, current coverage is the already-working "
        "live_osv_vulnerability_intelligence and live_kev_epss_exploit_intelligence "
        "capabilities, not a larger hardcoded list here.",
    ),
    Capability(
        "live_kev_epss_exploit_intelligence",
        "Live NVD, KEV, and EPSS exploit intelligence",
        CapabilityStatus.WORKING,
        CapabilityEvidence.OBSERVED,
        CapabilityAvailability.PROVIDER_DEPENDENT,
        "Enriches explicit CVE aliases with NVD metadata, CISA known-exploited status, "
        "and FIRST EPSS score evidence.",
        "Requires network access and only applies when an advisory exposes a CVE identifier.",
        "enable_exploit_intel",
    ),
    Capability(
        "static_code_security_rules",
        "Static code security rules",
        CapabilityStatus.WORKING,
        CapabilityEvidence.OBSERVED,
        CapabilityAvailability.BUILT_IN,
        "Runs deterministic source patterns plus Python AST sink and bounded "
        "intraprocedural taint checks on real files.",
        "Multi-language whole-program semantics still require dedicated scanner adapters.",
    ),
    Capability(
        "static_mcp_configuration_watch",
        "Static MCP configuration watch",
        CapabilityStatus.WORKING,
        CapabilityEvidence.OBSERVED,
        CapabilityAvailability.BUILT_IN,
        "Checks known MCP configuration files at rest for unpinned dynamic execution, "
        "exposed credentials, and insecure remote transport.",
        "This audits committed configuration, not live behavior; see "
        "runtime_mcp_tool_call_observation for the runtime counterpart.",
    ),
    Capability(
        "runtime_mcp_tool_call_observation",
        "Runtime MCP tool-call observation",
        CapabilityStatus.PARTIAL,
        CapabilityEvidence.OBSERVED,
        CapabilityAvailability.BUILT_IN,
        "A stdio proxy (kimi/services/mcp_proxy.py) wraps a real MCP server process, "
        "inspects every tools/call message as it crosses the wire using the same "
        "unpinned-execution, sensitive-credential, and insecure-transport heuristics as "
        "the static watch, and persists flagged calls as runtime events.",
        "Prototype scope: proxies one stdio server per invocation, does not intercept "
        "HTTP/SSE transport MCP servers, and does not yet inspect prompts or permission "
        "grants beyond tool-call arguments.",
    ),
    Capability(
        "conservative_reachability",
        "Conservative reachability",
        CapabilityStatus.PARTIAL,
        CapabilityEvidence.INFERRED,
        CapabilityAvailability.BUILT_IN,
        "Uses Python AST import and bounded project call-graph evidence, plus conservative "
        "source patterns for other ecosystems.",
        "Vulnerable-function metadata and complete multi-language control flow remain missing.",
    ),
    Capability(
        "explainable_risk_score",
        "Explainable risk scoring",
        CapabilityStatus.MODELED,
        CapabilityEvidence.MODELED,
        CapabilityAvailability.BUILT_IN,
        "Applies visible deterministic multipliers informed by observed KEV and EPSS evidence.",
        "The combined score remains an internal model, not an EPSS probability or breach forecast.",
    ),
    Capability(
        "remediation_candidate_generation",
        "Remediation candidate generation",
        CapabilityStatus.PARTIAL,
        CapabilityEvidence.RECOMMENDED,
        CapabilityAvailability.BUILT_IN,
        "Creates structured upgrade, removal, and limited replacement intentions enriched "
        "with registry metadata and available OpenSSF Scorecard signals.",
        "It does not yet compare complete CVE history or source/API compatibility across "
        "alternative packages.",
    ),
    Capability(
        "package_registry_verification",
        "Package registry verification",
        CapabilityStatus.WORKING,
        CapabilityEvidence.OBSERVED,
        CapabilityAvailability.PROVIDER_DEPENDENT,
        "Checks targets and collects available license, artifact, repository, publisher, and "
        "release metadata from authoritative public registries, enriched with unauthenticated "
        "OpenSSF Scorecard signals and, when an API key is configured, Socket.dev npm "
        "package-health signals.",
        "Registry availability and metadata completeness vary by ecosystem; Socket.dev enrichment "
        "requires KIMI_SOCKET_API_KEY, is currently npm-only, and both signals are consumed as "
        "external inputs, not recomputed.",
        "enable_registry_intel",
    ),
    Capability(
        "docker_candidate_validation",
        "Docker candidate validation",
        CapabilityStatus.PARTIAL,
        CapabilityEvidence.OBSERVED,
        CapabilityAvailability.PROVIDER_DEPENDENT,
        "Uses separate restricted resolver and execution workers for controlled npm or "
        "requirements.txt installation, explicit builds, and bounded Python/JavaScript tests.",
        "Other ecosystems, install-script-dependent packages, and broad integration or "
        "security test orchestration remain unsupported.",
        "twin_url",
    ),
    Capability(
        "sqlite_scan_and_decision_memory",
        "Scan and decision memory",
        CapabilityStatus.WORKING,
        CapabilityEvidence.OBSERVED,
        CapabilityAvailability.BUILT_IN,
        "Persists scans, decisions, runtime events, repository registrations, durable jobs, "
        "webhook deliveries, and audit records in SQLite.",
        "It is storage, not outcome-trained organizational learning.",
    ),
    Capability(
        "organization_component_graph",
        "Organization component graph",
        CapabilityStatus.WORKING,
        CapabilityEvidence.INFERRED,
        CapabilityAvailability.BUILT_IN,
        "Builds shared component and blast-radius views from automatically synchronized or "
        "manual scans, with a tested 120-repository registration path.",
        "The bounded SQLite implementation has not been load-tested for enterprise concurrency.",
    ),
    Capability(
        "human_decision_audit",
        "Human decision and audit records",
        CapabilityStatus.WORKING,
        CapabilityEvidence.OBSERVED,
        CapabilityAvailability.BUILT_IN,
        "Persists approvals, rejections, and organization-scoped audit events.",
        "OIDC, RBAC, and immutable enterprise audit storage are missing.",
    ),
    Capability(
        "approval_evidence_gate",
        "Approval evidence gate",
        CapabilityStatus.WORKING,
        CapabilityEvidence.OBSERVED,
        CapabilityAvailability.BUILT_IN,
        "Blocks approval unless registry, isolation, dependency, and test evidence pass.",
        "Release execution additionally requires separately configured GitHub and deployment "
        "credentials.",
    ),
    Capability(
        "manual_runtime_event_assessment",
        "Manual runtime event assessment",
        CapabilityStatus.PARTIAL,
        CapabilityEvidence.OBSERVED,
        CapabilityAvailability.BUILT_IN,
        "Evaluates explicitly posted telemetry-shaped events using deterministic rules.",
        "No OpenTelemetry, Kubernetes, Sentry, or Datadog ingestion exists.",
    ),
    Capability(
        "monte_carlo_attack_model",
        "Monte Carlo attack model",
        CapabilityStatus.MODELED,
        CapabilityEvidence.SIMULATED,
        CapabilityAvailability.BUILT_IN,
        "Executes deterministic simulations of modeled supply-chain paths.",
        "Assumptions are heuristic and no real attack is executed.",
    ),
    Capability(
        "supply_chain_scenario_catalog",
        "Supply-chain scenario catalog",
        CapabilityStatus.MODELED,
        CapabilityEvidence.SIMULATED,
        CapabilityAvailability.BUILT_IN,
        "Describes five supply-chain and MCP threat scenarios.",
        "The catalog is not an active attack harness.",
    ),
    Capability(
        "ai_code_review",
        "AI code review",
        CapabilityStatus.WORKING,
        CapabilityEvidence.INFERRED,
        CapabilityAvailability.PROVIDER_DEPENDENT,
        "Submits bounded, redacted, line-numbered source evidence to an OpenAI-compatible "
        "Responses provider and validates strict structured findings.",
        "Requires explicit provider configuration; model findings remain advisory and do "
        "not replace deterministic analysis or authorize changes.",
        "ai_review_configured",
    ),
    Capability(
        "deep_sast_and_call_graphs",
        "Deep SAST and call graphs",
        CapabilityStatus.PARTIAL,
        CapabilityEvidence.INFERRED,
        CapabilityAvailability.BUILT_IN,
        "Builds a bounded multi-file Python call graph and propagates entrypoint taint "
        "through resolved local calls into security-sensitive sinks.",
        "Dynamic dispatch and complete multi-language control/data-flow analysis still "
        "require dedicated SAST providers.",
    ),
    Capability(
        "active_supply_chain_attack_harness",
        "Active supply-chain attack harness",
        CapabilityStatus.PARTIAL,
        CapabilityEvidence.OBSERVED,
        CapabilityAvailability.PROVIDER_DEPENDENT,
        "Runs fixed synthetic package, dependency-confusion, typosquat, maintainer, and "
        "MCP probes inside the isolated twin without accepting executable user payloads.",
        "It uses safe canaries rather than real malware and does not yet capture kernel-level "
        "behavioral telemetry.",
        "twin_url",
    ),
    Capability(
        "git_organization_sync",
        "Read-only GitHub organization synchronization",
        CapabilityStatus.WORKING,
        CapabilityEvidence.OBSERVED,
        CapabilityAvailability.PROVIDER_DEPENDENT,
        "Discovers GitHub organization repositories, safely downloads immutable archives, "
        "verifies signed webhooks, and runs durable scheduled scan jobs with retries.",
        "GitLab is not connected, and private repository visibility requires a scoped "
        "GitHub token.",
        "github_api_url",
    ),
    Capability(
        "git_pull_request_creation",
        "Pull request creation and merge",
        CapabilityStatus.WORKING,
        CapabilityEvidence.OBSERVED,
        CapabilityAvailability.PROVIDER_DEPENDENT,
        "Creates Git blobs, trees, commits, branches, and pull requests from passing twin "
        "artifacts, and performs SHA-guarded squash merges through a separate write token.",
        "Disabled by default; production requires a GitHub App or least-privilege token and "
        "repository branch protections.",
        "github_writes_configured",
    ),
    Capability(
        "deployment_and_rollback",
        "Deployment and rollback",
        CapabilityStatus.PARTIAL,
        CapabilityEvidence.OBSERVED,
        CapabilityAvailability.PROVIDER_DEPENDENT,
        "Calls separately configured HMAC-signed deployment and rollback gateways, persists "
        "canary state, and evaluates runtime health before optional rollback. A local mock "
        "gateway (kimi/mock_deployment_gateway.py, compose service mock-deployment-gateway) "
        "exercises the full signed deploy/observe/rollback contract for development.",
        "The mock gateway simulates a canary rollout in memory; it does not control real "
        "infrastructure. A platform-specific Kubernetes implementation and real production "
        "verification are still required.",
        "deployment_configured",
    ),
    Capability(
        "authentication_and_rbac",
        "Authentication and RBAC",
        CapabilityStatus.WORKING,
        CapabilityEvidence.OBSERVED,
        CapabilityAvailability.PROVIDER_DEPENDENT,
        "Enforces bearer authentication, organization membership, and hierarchical RBAC "
        "through hashed API-key or OIDC UserInfo modes.",
        "Authentication is disabled for local development by default; production still "
        "requires provider configuration, TLS, key rotation, and immutable audit storage.",
        "authentication_configured",
    ),
    Capability(
        "runtime_telemetry_connectors",
        "Runtime telemetry connectors",
        CapabilityStatus.PARTIAL,
        CapabilityEvidence.OBSERVED,
        CapabilityAvailability.BUILT_IN,
        "Accepts bounded OTLP HTTP/JSON metric batches, converts recognized KIMI policy signals "
        "into persisted runtime observations, and exposes a Prometheus text-exposition scrape "
        "endpoint at GET /api/v1/metrics derived from stored scan, job, deployment, and runtime "
        "evidence.",
        "OTLP protobuf, traces/logs, Kubernetes, Sentry, and Datadog connectors remain missing; "
        "the Prometheus endpoint is scrape-only and does not run its own alerting or dashboards.",
    ),
    Capability(
        "extended_threat_feeds",
        "Extended threat feeds",
        CapabilityStatus.PARTIAL,
        CapabilityEvidence.OBSERVED,
        CapabilityAvailability.PROVIDER_DEPENDENT,
        "Queries NVD API 2.0 and OpenSSF Scorecard alongside OSV, CISA KEV, EPSS, and "
        "authoritative registries.",
        "Publisher/maintainer correlation, typosquat feeds, and commercial malware feeds "
        "remain missing.",
        "enable_exploit_intel",
    ),
    Capability(
        "autonomous_multi_agent_orchestration",
        "Autonomous multi-agent orchestration",
        CapabilityStatus.PARTIAL,
        CapabilityEvidence.INFERRED,
        CapabilityAvailability.BUILT_IN,
        "Runs six independently permissioned evidence agents through a durable, resumable "
        "state machine with per-step evaluations and persisted decisions.",
        "Agents use deterministic evidence reasoning rather than independent LLM planning; "
        "mutating release and deployment actions remain behind separate policy gates.",
    ),
    Capability(
        "persistent_threat_intelligence_graph",
        "Persistent threat-intelligence graph",
        CapabilityStatus.WORKING,
        CapabilityEvidence.OBSERVED,
        CapabilityAvailability.BUILT_IN,
        "Persists tenant-scoped repository, package, version, advisory, CVE, KEV, dependency, "
        "and recommendation nodes and temporal edges with provenance and observation counts.",
        "The SQLite graph is bounded and does not yet normalize all maintainer, publisher, "
        "contributor, container, or commercial-feed identities.",
    ),
    Capability(
        "outcome_trained_organizational_learning",
        "Outcome-trained organizational learning",
        CapabilityStatus.PARTIAL,
        CapabilityEvidence.INFERRED,
        CapabilityAvailability.BUILT_IN,
        "Records tenant-scoped validation, human, and runtime outcomes and applies a bounded "
        "Beta-Binomial strategy adjustment after a minimum evidence threshold.",
        "This is explainable statistical reranking, not a trained neural model; causal validity, "
        "longitudinal evaluation, and advanced drift monitoring remain limited.",
    ),
    Capability(
        "spdx_signing_and_publication",
        "SPDX, SBOM signing, and publication",
        CapabilityStatus.PARTIAL,
        CapabilityEvidence.OBSERVED,
        CapabilityAvailability.PROVIDER_DEPENDENT,
        "Generates SPDX 2.3 alongside CycloneDX, publishes content-addressed immutable artifacts, "
        "and signs and verifies DSSE envelopes with Ed25519 when configured.",
        "Signing is intentionally disabled without an organization key; external OCI/Rekor "
        "publication and managed KMS identities remain unimplemented.",
        "artifact_signing_configured",
    ),
    Capability(
        "compliance_reporting",
        "Compliance and executive reporting",
        CapabilityStatus.WORKING,
        CapabilityEvidence.INFERRED,
        CapabilityAvailability.BUILT_IN,
        "Publishes immutable technical and executive reports mapping observed evidence to "
        "selected NIST SSDF 1.1 and OWASP SCVS 1.0 controls with license coverage.",
        "Reports are evidence assessments, not certification; organization-specific policy, "
        "PDF rendering, and complete framework coverage remain outside the current boundary.",
    ),
)


STATUS_DEFINITIONS = {
    "working": "Executes its stated bounded behavior on real input with traceable evidence.",
    "partial": "Executes real behavior but lacks important production depth or coverage.",
    "modeled_or_simulated": "Runs a declared model or simulation; it is not observed reality.",
    "missing": "No end-to-end implementation exists.",
}


EVIDENCE_DEFINITIONS = {
    "observed": "Collected directly from repository files, a provider response, or execution.",
    "inferred": "Derived from observed inputs using explicit rules or correlation.",
    "modeled": "Calculated from documented assumptions and internal weights.",
    "simulated": "Produced by executing a mathematical or scenario model.",
    "recommended": "A proposed action that still requires validation.",
    "none": "No implementation evidence exists.",
    "demonstration": "Fictional test evidence; disabled by default and labeled when enabled.",
}


def capability_report(settings: Settings) -> dict:
    features = [capability.as_dict(settings) for capability in CAPABILITIES]
    grouped = {
        status.value: [item.id for item in CAPABILITIES if item.status == status]
        for status in CapabilityStatus
    }
    return {
        "registry_version": 5,
        "status_definitions": STATUS_DEFINITIONS,
        "evidence_definitions": EVIDENCE_DEFINITIONS,
        "features": features,
        "counts": {key: len(value) for key, value in grouped.items()},
        # Keep the original fields for API compatibility while deriving them here.
        "implemented": grouped[CapabilityStatus.WORKING.value],
        "partial": grouped[CapabilityStatus.PARTIAL.value],
        "modeled_or_simulated": grouped[CapabilityStatus.MODELED.value],
        "missing": grouped[CapabilityStatus.MISSING.value],
        "provider_dependent": [
            item.id
            for item in CAPABILITIES
            if item.availability == CapabilityAvailability.PROVIDER_DEPENDENT
        ],
        "demo_data": {
            "enabled": settings.enable_demo_intel,
            "default": False,
            "evidence_kind": "demonstration",
        },
    }
