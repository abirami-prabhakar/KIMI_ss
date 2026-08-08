import type { AgentRun, ArtifactRecord, CapabilitiesResponse, DecisionResponse, DeploymentRecord, GitHubRepositoryScanResponse, GitHubSyncResponse, HealthStatus, LearningSummary, ReleaseRecord, RepositoryRegistration, RuntimeEvent, ScanJob, ScanReport, ThreatGraphSummary } from "./types";

const headers = {
  "Content-Type": "application/json",
  "X-Organization-ID": "default",
};

async function parse<T>(response: Response): Promise<T> {
  if (!response.ok) {
    const body = await response.text();
    throw new Error(body || `Request failed: ${response.status}`);
  }
  return response.json() as Promise<T>;
}

export async function listScans(): Promise<ScanReport[]> {
  return parse(await fetch("/api/v1/scans", { headers }));
}

export async function getHealth(): Promise<HealthStatus> {
  return parse(await fetch("/api/v1/health", { headers }));
}

export async function getCapabilities(): Promise<CapabilitiesResponse> {
  return parse(await fetch("/api/v1/capabilities", { headers }));
}

export async function listAutomationJobs(): Promise<ScanJob[]> {
  return parse(await fetch("/api/v1/automation/jobs?limit=200", { headers }));
}

export async function listAutomationRepositories(): Promise<RepositoryRegistration[]> {
  return parse(await fetch("/api/v1/automation/repositories?limit=500", { headers }));
}

export async function listReleases(): Promise<ReleaseRecord[]> {
  return parse(await fetch("/api/v1/releases?limit=200", { headers }));
}

export async function listDeployments(): Promise<DeploymentRecord[]> {
  return parse(await fetch("/api/v1/deployments?limit=200", { headers }));
}

export async function listRuntimeEvents(): Promise<RuntimeEvent[]> {
  return parse(await fetch("/api/v1/runtime/events?limit=200", { headers }));
}

export async function listArtifacts(): Promise<ArtifactRecord[]> {
  return parse(await fetch("/api/v1/artifacts?limit=500", { headers }));
}

export async function listAgentRuns(): Promise<AgentRun[]> {
  return parse(await fetch("/api/v1/agent-runs?limit=200", { headers }));
}

export async function getThreatGraph(): Promise<ThreatGraphSummary> {
  return parse(await fetch("/api/v1/organization/threat-graph?limit=10000", { headers }));
}

export async function getLearningSummary(): Promise<LearningSummary> {
  return parse(await fetch("/api/v1/organization/learning", { headers }));
}

export async function synchronizeGitHub(owner: string, repositories: string[]): Promise<GitHubSyncResponse> {
  return parse(
    await fetch("/api/v1/github/sync", {
      method: "POST",
      headers,
      body: JSON.stringify({
        organization_id: "default",
        github_owner: owner,
        repositories,
        max_repositories: 500,
        generate_candidates: true,
        run_simulation: false,
      }),
    }),
  );
}

export async function scanGitHubRepository(repositoryUrl: string): Promise<GitHubRepositoryScanResponse> {
  return parse(
    await fetch("/api/v1/github/repository-scans", {
      method: "POST",
      headers,
      body: JSON.stringify({
        organization_id: "default",
        repository_url: repositoryUrl,
        generate_candidates: true,
        run_simulation: false,
      }),
    }),
  );
}

export async function runAutomationJobs(limit = 10): Promise<ScanJob[]> {
  return parse(await fetch(`/api/v1/automation/jobs/run?limit=${limit}`, { method: "POST", headers }));
}

export async function retryAutomationJob(jobId: string): Promise<ScanJob> {
  return parse(await fetch(`/api/v1/automation/jobs/${jobId}/retry`, { method: "POST", headers }));
}

export async function startScan(repositoryPath: string): Promise<ScanReport> {
  return parse(
    await fetch("/api/v1/scans", {
      method: "POST",
      headers,
      body: JSON.stringify({
        repository_path: repositoryPath,
        organization_id: "default",
        internet_exposed: true,
        business_criticality: 0.75,
        generate_candidates: true,
        run_simulation: true,
      }),
    }),
  );
}

export async function decideCandidate(
  scanId: string,
  candidateId: string,
  decision: "approve" | "reject",
): Promise<DecisionResponse> {
  return parse(
    await fetch(`/api/v1/scans/${scanId}/decisions`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        candidate_id: candidateId,
        decision,
        actor: "dashboard-operator",
        reason: `${decision} decision submitted from security command dashboard`,
      }),
    }),
  );
}

export async function createPullRequestRelease(
  scanId: string,
  candidateId: string,
  repositoryFullName: string,
  baseBranch: string,
): Promise<ReleaseRecord> {
  return parse(
    await fetch("/api/v1/releases/github/pull-requests", {
      method: "POST",
      headers,
      body: JSON.stringify({
        organization_id: "default",
        scan_id: scanId,
        candidate_id: candidateId,
        repository_full_name: repositoryFullName,
        base_branch: baseBranch,
      }),
    }),
  );
}

export async function mergeRelease(releaseId: string): Promise<ReleaseRecord> {
  return parse(
    await fetch(`/api/v1/releases/${releaseId}/merge`, {
      method: "POST",
      headers,
      body: JSON.stringify({ organization_id: "default" }),
    }),
  );
}

export async function createDeployment(
  releaseId: string,
  environment: string,
  artifactRef: string,
): Promise<DeploymentRecord> {
  return parse(
    await fetch("/api/v1/deployments", {
      method: "POST",
      headers,
      body: JSON.stringify({
        organization_id: "default",
        release_id: releaseId,
        environment,
        artifact_ref: artifactRef,
      }),
    }),
  );
}

export async function rollbackDeployment(deploymentId: string, reason: string): Promise<DeploymentRecord> {
  return parse(
    await fetch(`/api/v1/deployments/${deploymentId}/rollback`, {
      method: "POST",
      headers,
      body: JSON.stringify({ organization_id: "default", reason }),
    }),
  );
}

export interface ObservationResult {
  event_id: string;
  health: string;
  anomalies: string[];
  recommended_action: string;
  requires_human: boolean;
}

export async function sendTestRuntimeEvent(repositoryName: string): Promise<ObservationResult> {
  return parse(
    await fetch("/api/v1/runtime/events", {
      method: "POST",
      headers,
      body: JSON.stringify({
        organization_id: "default",
        repository_name: repositoryName,
        environment: "dashboard-test",
        event_type: "manual_dashboard_probe",
        signals: { error_rate: 0, health_check_failures: 0, latency_ratio: 1 },
      }),
    }),
  );
}
