export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface Finding {
  id: string;
  category: string;
  title: string;
  description: string;
  severity: Severity;
  confidence: string;
  component_purl?: string;
  advisory_id?: string;
  file_path?: string;
  line?: number;
  reachability: string;
  risk_score: number;
  remediation?: string;
  factors: Record<string, string | number | boolean>;
}

export interface Candidate {
  id: string;
  finding_id: string;
  strategy: string;
  title: string;
  description: string;
  status: string;
  security_score: number;
  compatibility_score: number;
  operational_score: number;
  overall_score: number;
  replacement_package?: string;
  registry_evidence: Record<string, string | number | boolean | null | Record<string, unknown>>;
  rationale: string[];
}

export interface Validation {
  id: string;
  candidate_id: string;
  provider: string;
  isolated: boolean;
  status: string;
  checks: Record<string, boolean | string | number>;
  logs: string[];
}

export interface HealthStatus {
  status: string;
  service: string;
  execution_provider: string;
  digital_twin: {
    provider: string;
    available: boolean;
    isolation: string;
    detail?: string;
    resolver_available?: boolean;
    execution_network?: string;
  };
  vulnerability_intelligence: {
    provider: string;
    enabled: boolean;
    demo_intelligence_enabled: boolean;
  };
  package_registry_intelligence: {
    enabled: boolean;
    mode: string;
    openssf_scorecard_enabled?: boolean;
    socket_dev_enabled?: boolean;
    socket_dev_configured?: boolean;
  };
  ai_code_review: { provider: string; enabled: boolean; configured: boolean; model?: string };
  authentication: { mode: string; configured: boolean; rbac: boolean };
  release_automation: { provider: string; enabled: boolean; configured: boolean };
  deployment: { provider: string; enabled: boolean; configured: boolean; supports: string[] };
  artifact_signing: { configured: boolean; algorithm: string; envelope: string; key_id?: string };
}

export interface ReleaseRecord {
  id: string;
  repository_full_name: string;
  head_branch: string;
  pull_request_number?: number;
  pull_request_url?: string;
  head_sha?: string;
  status: string;
  requires_human: boolean;
  updated_at: string;
}

export interface DeploymentRecord {
  id: string;
  repository_name: string;
  environment: string;
  artifact_ref: string;
  revision?: string;
  status: string;
  health: string;
  updated_at: string;
}

export interface RuntimeEvent {
  id: string;
  repository_name: string;
  environment: string;
  event_type: string;
  signals: Record<string, string | number | boolean>;
  observed_at: string;
}

export interface ArtifactRecord {
  id: string;
  scan_id: string;
  repository_name: string;
  kind: "cyclonedx" | "spdx" | "compliance" | "executive_report";
  media_type: string;
  sha256: string;
  signature_status: "signed" | "unsigned";
  signer_key_id?: string;
  created_at: string;
}

export interface AgentRun {
  id: string;
  scan_id: string;
  status: string;
  final_decision?: string;
  current_step: number;
  steps: Array<{ agent: string; status: string; allowed_tools: string[] }>;
  updated_at: string;
}

export interface ThreatGraphNode {
  key: string;
  type: string;
  label: string;
  properties: Record<string, unknown>;
  provenance: Array<Record<string, unknown>>;
  first_seen: string;
  last_seen: string;
  observation_count: number;
}

export interface ThreatGraphEdgeRecord {
  source: string;
  target: string;
  relationship: string;
  properties: Record<string, unknown>;
  provenance: Array<Record<string, unknown>>;
  first_seen: string;
  last_seen: string;
  observation_count: number;
}

export interface ThreatGraphSummary {
  nodes: ThreatGraphNode[];
  edges: ThreatGraphEdgeRecord[];
  temporal: boolean;
  persistent: boolean;
}

export interface LearningSummary {
  outcomes: number;
  model: string;
  trained_neural_model: boolean;
  strategy_scores: Array<{
    component_purl: string;
    strategy: string;
    observations: number;
    posterior_success_probability: number;
    eligible_for_reranking: boolean;
  }>;
  limitations: string[];
}

export interface CapabilityFeature {
  id: string;
  title: string;
  status: "working" | "partial" | "modeled_or_simulated" | "missing";
  evidence_kind: "observed" | "inferred" | "modeled" | "simulated" | "recommended" | "none";
  availability: "built_in" | "provider_dependent" | "not_available";
  configured: boolean | null;
  summary: string;
  limitation: string;
}

export interface CapabilitiesResponse {
  registry_version: number;
  features: CapabilityFeature[];
  counts: {
    working: number;
    partial: number;
    modeled_or_simulated: number;
    missing: number;
  };
  demo_data: {
    enabled: boolean;
    default: boolean;
    evidence_kind: "demonstration";
  };
}

export interface DecisionResponse {
  approval: { decision: string; candidate_id: string };
  automation_policy: { allowed: boolean; reasons: string[] };
}

export interface RepositoryRegistration {
  id: string;
  full_name: string;
  default_branch: string;
  private: boolean;
  archived: boolean;
  last_commit_sha?: string;
  last_scan_id?: string;
  next_scan_at: string;
}

export interface ScanJob {
  id: string;
  remote_full_name: string;
  ref: string;
  commit_sha?: string;
  trigger: string;
  status: "queued" | "running" | "completed" | "failed";
  attempts: number;
  max_attempts: number;
  scan_id?: string;
  error?: string;
  created_at: string;
}

export interface GitHubSyncResponse {
  provider: {
    provider: string;
    authenticated: boolean;
    visibility: string;
    repositories: number;
    rate_limit_remaining?: number;
  };
  registrations: number;
  jobs: ScanJob[];
}

export interface GitHubRepositoryScanResponse {
  provider: {
    provider: string;
    authenticated: boolean;
    visibility: string;
    repository: string;
    rate_limit_remaining?: number;
  };
  registration: RepositoryRegistration;
  job: ScanJob;
  scan?: ScanReport | null;
}

export interface Simulation {
  runs: number;
  successful_runs: number;
  modeled_success_rate: number;
  confidence_interval: [number, number];
  paths: Array<{
    name: string;
    steps: string[];
    modeled_success_rate: number;
    impact: number;
  }>;
  assumptions: string[];
}

export interface ScanReport {
  id: string;
  repository_name: string;
  repository_path: string;
  commit_sha?: string;
  status: string;
  started_at: string;
  completed_at?: string;
  languages: string[];
  manifests: string[];
  components: Array<{
    id: string;
    name: string;
    version: string;
    ecosystem: string;
    purl: string;
    direct: boolean;
    dependencies: string[];
    dependency_graph_complete: boolean;
    dependency_graph_source?: string;
  }>;
  findings: Finding[];
  candidates: Candidate[];
  validations: Validation[];
  providers: Record<string, {
    provider?: string;
    enabled?: boolean;
    status?: string;
    queried_components?: number;
    returned_findings?: number;
    demo_intelligence_enabled?: boolean;
    detail?: string;
    schema_version?: string;
    errors?: string[];
  }>;
  simulation?: Simulation;
  artifact_ids?: string[];
  summary: {
    components?: number;
    findings?: number;
    maximum_risk?: number;
    reachable_findings?: number;
    candidate_count?: number;
    modeled_attack_success_rate?: number;
    severity?: Record<Severity, number>;
    evidence?: Record<string, number>;
  };
  warnings: string[];
  errors: string[];
}
