import { useEffect, useState } from "react";
import { createDeployment, createPullRequestRelease, decideCandidate, getCapabilities, getHealth, getLearningSummary, getThreatGraph, listAgentRuns, listArtifacts, listAutomationJobs, listAutomationRepositories, listDeployments, listReleases, listRuntimeEvents, listScans, mergeRelease, retryAutomationJob, rollbackDeployment, runAutomationJobs, scanGitHubRepository, sendTestRuntimeEvent, startScan, synchronizeGitHub } from "./api";
import type { AgentRun, ArtifactRecord, Candidate, CapabilitiesResponse, DeploymentRecord, Finding, HealthStatus, LearningSummary, ReleaseRecord, RepositoryRegistration, RuntimeEvent, ScanJob, ScanReport, Severity, ThreatGraphNode, ThreatGraphSummary, Validation } from "./types";
import TwinScene from "./TwinScene";
import type { TwinNodeInfo } from "./TwinScene";

type Page = "overview" | "automation" | "findings" | "candidates" | "simulation" | "inventory" | "releases" | "runtime" | "evidence";
type Toast = { kind: "success" | "error"; message: string };

const severityOrder: Severity[] = ["critical", "high", "medium", "low", "info"];
const navigation: Array<{ id: Page; label: string; icon: string; group: string }> = [
  { id: "overview", label: "Digital twin", icon: "orbit", group: "Overview" },
  { id: "automation", label: "Repository automation", icon: "scan", group: "Overview" },
  { id: "findings", label: "Risk findings", icon: "diamond", group: "Analyze" },
  { id: "candidates", label: "Repair candidates", icon: "repair", group: "Analyze" },
  { id: "simulation", label: "Attack model", icon: "target", group: "Analyze" },
  { id: "inventory", label: "SBOM inventory", icon: "inventory", group: "Analyze" },
  { id: "releases", label: "Release control", icon: "shield", group: "Ship" },
  { id: "runtime", label: "Runtime evidence", icon: "pulse", group: "Ship" },
  { id: "evidence", label: "Trust & learning", icon: "shield", group: "Ship" },
];
const navGroups = Array.from(new Set(navigation.map((item) => item.group)));

function App() {
  const [scans, setScans] = useState<ScanReport[]>([]);
  const [selectedId, setSelectedId] = useState<string>();
  const [repositoryPath, setRepositoryPath] = useState(".");
  const [activePage, setActivePage] = useState<Page>("overview");
  const [scanning, setScanning] = useState(false);
  const [loading, setLoading] = useState(true);
  const [processingCandidate, setProcessingCandidate] = useState<string>();
  const [toast, setToast] = useState<Toast>();
  const [health, setHealth] = useState<HealthStatus>();
  const [capabilities, setCapabilities] = useState<CapabilitiesResponse>();
  const [jobs, setJobs] = useState<ScanJob[]>([]);
  const [registrations, setRegistrations] = useState<RepositoryRegistration[]>([]);
  const [githubOwner, setGithubOwner] = useState("dependabot");
  const [githubRepositories, setGithubRepositories] = useState("dependabot-core");
  const [githubRepositoryUrl, setGithubRepositoryUrl] = useState("https://github.com/dependabot/dependabot-core");
  const [automating, setAutomating] = useState(false);
  const [releases, setReleases] = useState<ReleaseRecord[]>([]);
  const [deployments, setDeployments] = useState<DeploymentRecord[]>([]);
  const [runtimeEvents, setRuntimeEvents] = useState<RuntimeEvent[]>([]);
  const [artifacts, setArtifacts] = useState<ArtifactRecord[]>([]);
  const [agentRuns, setAgentRuns] = useState<AgentRun[]>([]);
  const [threatGraph, setThreatGraph] = useState<ThreatGraphSummary>();
  const [learning, setLearning] = useState<LearningSummary>();

  const selected = scans.find((scan) => scan.id === selectedId) ?? scans[0];
  async function refresh(preferredId?: string) {
    const result = await listScans();
    setScans(result);
    setSelectedId((current) => {
      const target = preferredId ?? current;
      return result.some((item) => item.id === target) ? target : result[0]?.id;
    });
  }

  useEffect(() => {
    Promise.all([
      refresh(),
      getHealth().then(setHealth),
      getCapabilities().then(setCapabilities),
      listAutomationJobs().then(setJobs),
      listAutomationRepositories().then(setRegistrations),
      listReleases().then(setReleases),
      listDeployments().then(setDeployments),
      listRuntimeEvents().then(setRuntimeEvents),
      listArtifacts().then(setArtifacts),
      listAgentRuns().then(setAgentRuns),
      getThreatGraph().then(setThreatGraph),
      getLearningSummary().then(setLearning),
    ])
      .catch((caught) => showToast("error", messageFrom(caught, "Unable to connect to KIMI")))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    if (!toast) return;
    const timer = window.setTimeout(() => setToast(undefined), 4200);
    return () => window.clearTimeout(timer);
  }, [toast]);

  function showToast(kind: Toast["kind"], message: string) {
    setToast({ kind, message });
  }

  async function scan() {
    if (!repositoryPath.trim()) return;
    setScanning(true);
    try {
      const result = await startScan(repositoryPath.trim());
      setScans((current) => [result, ...current.filter((item) => item.id !== result.id)]);
      setSelectedId(result.id);
      setActivePage("overview");
      showToast(
        result.status === "completed" ? "success" : "error",
        result.status === "completed"
          ? `Analysis complete: ${result.findings.length} findings, ${result.candidates.length} repairs.`
          : result.errors[0] ?? "Analysis did not complete.",
      );
      setHealth(await getHealth());
    } catch (caught) {
      showToast("error", messageFrom(caught, "Scan failed"));
    } finally {
      setScanning(false);
    }
  }

  async function decide(candidate: Candidate, decision: "approve" | "reject") {
    if (!selected) return;
    setProcessingCandidate(candidate.id);
    try {
      const response = await decideCandidate(selected.id, candidate.id, decision);
      await refresh(selected.id);
      const policy = response.automation_policy.allowed ? "Automation gate passed." : response.automation_policy.reasons[0] ?? "Human gate retained.";
      showToast("success", `${candidate.title} ${decision === "approve" ? "approved" : "rejected"}. ${policy}`);
    } catch (caught) {
      showToast("error", messageFrom(caught, "Decision failed"));
    } finally {
      setProcessingCandidate(undefined);
    }
  }

  async function refreshAutomation() {
    const [nextJobs, nextRegistrations] = await Promise.all([
      listAutomationJobs(),
      listAutomationRepositories(),
    ]);
    setJobs(nextJobs);
    setRegistrations(nextRegistrations);
  }

  async function syncGitHub() {
    if (!githubOwner.trim()) return;
    setAutomating(true);
    try {
      const selectedRepositories = githubRepositories.split(",").map((item) => item.trim()).filter(Boolean);
      const result = await synchronizeGitHub(githubOwner.trim(), selectedRepositories);
      await refreshAutomation();
      showToast("success", `Discovered ${result.registrations} repositories and queued ${result.jobs.length} scan jobs.`);
    } catch (caught) {
      showToast("error", messageFrom(caught, "GitHub synchronization failed"));
    } finally {
      setAutomating(false);
    }
  }

  async function scanRepositoryUrl() {
    if (!githubRepositoryUrl.trim()) return;
    setAutomating(true);
    try {
      const result = await scanGitHubRepository(githubRepositoryUrl.trim());
      await refreshAutomation();
      if (result.scan) {
        setScans((current) => [result.scan!, ...current.filter((item) => item.id !== result.scan!.id)]);
        setSelectedId(result.scan.id);
        setActivePage("overview");
      }
      if (result.job.status === "completed") {
        showToast("success", `${result.registration.full_name} imported and scanned at ${result.job.commit_sha?.slice(0, 10) ?? result.job.ref}.`);
      } else if (result.job.status === "failed") {
        showToast("error", result.job.error ?? "Repository import failed.");
      } else {
        showToast("success", `${result.registration.full_name} is ${result.job.status}; the durable worker will continue it.`);
      }
    } catch (caught) {
      showToast("error", messageFrom(caught, "Repository import failed"));
    } finally {
      setAutomating(false);
    }
  }

  async function processJobs() {
    setAutomating(true);
    try {
      const processed = await runAutomationJobs(10);
      await Promise.all([refreshAutomation(), refresh()]);
      showToast("success", `Processed ${processed.length} queued jobs.`);
    } catch (caught) {
      showToast("error", messageFrom(caught, "Job processing failed"));
    } finally {
      setAutomating(false);
    }
  }

  async function retryJob(jobId: string) {
    setAutomating(true);
    try {
      await retryAutomationJob(jobId);
      await refreshAutomation();
      showToast("success", "Failed job returned to the durable queue with a fresh retry budget.");
    } catch (caught) {
      showToast("error", messageFrom(caught, "Job retry failed"));
    } finally {
      setAutomating(false);
    }
  }

  async function openPullRequest(scanId: string, candidateId: string, repositoryFullName: string, baseBranch: string) {
    try {
      const release = await createPullRequestRelease(scanId, candidateId, repositoryFullName, baseBranch);
      setReleases((current) => [release, ...current.filter((item) => item.id !== release.id)]);
      showToast("success", `Pull request opened for ${repositoryFullName}.`);
    } catch (caught) {
      showToast("error", messageFrom(caught, "Pull request creation failed"));
    }
  }

  async function mergeOpenRelease(releaseId: string) {
    try {
      const release = await mergeRelease(releaseId);
      setReleases((current) => current.map((item) => (item.id === release.id ? release : item)));
      showToast(release.status === "merged" ? "success" : "error", `Release ${release.status.replaceAll("_", " ")}.`);
    } catch (caught) {
      showToast("error", messageFrom(caught, "Merge failed"));
    }
  }

  async function deployRelease(releaseId: string, environment: string, artifactRef: string) {
    try {
      const deployment = await createDeployment(releaseId, environment, artifactRef);
      setDeployments((current) => [deployment, ...current.filter((item) => item.id !== deployment.id)]);
      showToast("success", `Deployment to ${environment} ${deployment.status.replaceAll("_", " ")}.`);
    } catch (caught) {
      showToast("error", messageFrom(caught, "Deployment failed"));
    }
  }

  async function rollbackOpenDeployment(deploymentId: string, reason: string) {
    try {
      const deployment = await rollbackDeployment(deploymentId, reason);
      setDeployments((current) => current.map((item) => (item.id === deployment.id ? deployment : item)));
      showToast(deployment.status === "rolled_back" ? "success" : "error", `Deployment ${deployment.status.replaceAll("_", " ")}.`);
    } catch (caught) {
      showToast("error", messageFrom(caught, "Rollback failed"));
    }
  }

  async function sendTestEvent(repositoryName: string) {
    try {
      const result = await sendTestRuntimeEvent(repositoryName);
      setRuntimeEvents(await listRuntimeEvents());
      showToast("success", `Test runtime event recorded for ${repositoryName}: assessed as ${result.health}.`);
    } catch (caught) {
      showToast("error", messageFrom(caught, "Runtime event failed"));
    }
  }

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <span className="brandMark">K</span>
          <div><strong>KIMI</strong><small>Security command</small></div>
        </div>
        <nav aria-label="Dashboard pages">
          {navGroups.map((group) => (
            <div className="navGroup" key={group}>
              <span className="navGroupLabel">{group}</span>
              {navigation.filter((item) => item.group === group).map((item) => (
                <button
                  className={activePage === item.id ? "active" : ""}
                  key={item.id}
                  onClick={() => setActivePage(item.id)}
                  aria-current={activePage === item.id ? "page" : undefined}
                >
                  <Icon name={item.icon} /><span>{item.label}</span>
                  {item.id === "candidates" && selected?.candidates.length ? <b>{selected.candidates.length}</b> : null}
                </button>
              ))}
            </div>
          ))}
        </nav>
        <div className={`systemState ${health?.digital_twin.available ? "online" : "gated"}`}>
          <span className="pulse" />
          <div>
            <strong>{health?.digital_twin.available ? "Docker twin online" : "Control plane online"}</strong>
            <small>{health?.digital_twin.available ? "Isolated execution ready" : "Execution provider gated"}</small>
          </div>
        </div>
        {capabilities && <div className="capabilityTruth">
          <span>VERIFIED PRODUCT SCOPE</span>
          <div><b>{capabilities.counts.working} working</b><b>{capabilities.counts.partial} partial</b></div>
          <small>{capabilities.counts.modeled_or_simulated} modeled · {capabilities.counts.missing} missing</small>
          <small>Demonstration data: {capabilities.demo_data.enabled ? "enabled" : "off"}</small>
        </div>}
      </aside>

      <main>
        <header>
          <div><p className="eyebrow">ORGANIZATIONAL CYBER IMMUNE SYSTEM</p><h1>{navigation.find((item) => item.id === activePage)?.label}</h1></div>
          <div className="scanControl">
            <label><span>Local repository path</span><input value={repositoryPath} onChange={(event) => setRepositoryPath(event.target.value)} onKeyDown={(event) => event.key === "Enter" && void scan()} /></label>
            <button onClick={scan} disabled={scanning}><Icon name="scan" />{scanning ? "Building twin…" : "Run full scan"}</button>
          </div>
        </header>

        {toast && <div className={`toast ${toast.kind}`} role="status"><Icon name={toast.kind === "success" ? "check" : "warning"} /><span>{toast.message}</span><button onClick={() => setToast(undefined)} aria-label="Dismiss">×</button></div>}

        {loading ? <DashboardSkeleton /> : <div className="routeTransition" key={activePage}>{activePage === "automation" ? (
          <AutomationPage
            owner={githubOwner}
            setOwner={setGithubOwner}
            repositories={githubRepositories}
            setRepositories={setGithubRepositories}
            repositoryUrl={githubRepositoryUrl}
            setRepositoryUrl={setGithubRepositoryUrl}
            registrations={registrations}
            jobs={jobs}
            busy={automating}
            onSync={syncGitHub}
            onScanUrl={scanRepositoryUrl}
            onProcess={processJobs}
            onRefresh={refreshAutomation}
            onRetry={retryJob}
          />
        ) : activePage === "releases" ? (
          <ReleasePage
            releases={releases}
            deployments={deployments}
            health={health}
            scans={scans}
            onOpenPullRequest={openPullRequest}
            onMerge={mergeOpenRelease}
            onDeploy={deployRelease}
            onRollback={rollbackOpenDeployment}
          />
        ) : activePage === "runtime" ? (
          <RuntimePage events={runtimeEvents} health={health} scans={scans} onSendTestEvent={sendTestEvent} />
        ) : activePage === "evidence" ? (
          <EvidencePage artifacts={artifacts} agentRuns={agentRuns} threatGraph={threatGraph} learning={learning} health={health} />
        ) : activePage === "overview" ? (
          selected
            ? <TwinExperience report={selected} scans={scans} health={health} onSelectReport={setSelectedId} goTo={setActivePage} />
            : <div className="card heroEmpty"><Empty label="Run a scan to generate the digital twin" /></div>
        ) : <section className="workspace">
          <RepositoryRail scans={scans} selected={selected} onSelect={setSelectedId} />
          <div className="pageViewport" key={`${activePage}-${selected?.id ?? "empty"}`}>
            {!selected ? <div className="card heroEmpty"><Empty label="Run a scan to build organizational security memory" /></div> : <>
              {activePage === "findings" && <Findings report={selected} />}
              {activePage === "candidates" && <Candidates report={selected} onDecision={decide} processingId={processingCandidate} />}
              {activePage === "simulation" && <Simulation report={selected} />}
              {activePage === "inventory" && <Inventory report={selected} />}
            </>}
          </div>
        </section>}</div>}
      </main>
    </div>
  );
}

function ReleasePage({ releases, deployments, health, scans, onOpenPullRequest, onMerge, onDeploy, onRollback }: {
  releases: ReleaseRecord[];
  deployments: DeploymentRecord[];
  health?: HealthStatus;
  scans: ScanReport[];
  onOpenPullRequest: (scanId: string, candidateId: string, repositoryFullName: string, baseBranch: string) => Promise<void>;
  onMerge: (releaseId: string) => Promise<void>;
  onDeploy: (releaseId: string, environment: string, artifactRef: string) => Promise<void>;
  onRollback: (deploymentId: string, reason: string) => Promise<void>;
}) {
  const eligibleCandidates = scans.flatMap((scan) => scan.candidates
    .filter((candidate) => candidate.status === "approved")
    .map((candidate) => ({ scan, candidate })));
  const [selectedKey, setSelectedKey] = useState(eligibleCandidates[0] ? `${eligibleCandidates[0].scan.id}:${eligibleCandidates[0].candidate.id}` : "");
  const [repositoryFullName, setRepositoryFullName] = useState("");
  const [baseBranch, setBaseBranch] = useState("main");
  const [busyRelease, setBusyRelease] = useState<string>();
  const chosen = eligibleCandidates.find((item) => `${item.scan.id}:${item.candidate.id}` === selectedKey);

  async function submitPullRequest() {
    if (!chosen || !repositoryFullName.trim()) return;
    setBusyRelease("create");
    try {
      await onOpenPullRequest(chosen.scan.id, chosen.candidate.id, repositoryFullName.trim(), baseBranch.trim() || "main");
    } finally {
      setBusyRelease(undefined);
    }
  }

  return <section className="workspace singlePane"><div className="pageViewport"><section className="card pageCard pageEnter">
    <div className="sectionTitle"><div><p className="eyebrow">EVIDENCE-GATED DELIVERY</p><h2>Pull requests and deployments</h2><p className="sectionDescription">Only passing twin artifacts can enter the separately credentialed release boundary.</p></div><span>{releases.length} releases</span></div>
    <div className={`providerNotice ${health?.release_automation.configured ? "available" : ""}`}><strong>GitHub write provider</strong><span>{health?.release_automation.configured ? "Configured" : "Disabled until a separate write credential is configured"}</span></div>
    <div className={`providerNotice ${health?.deployment.configured ? "available" : ""}`}><strong>Deployment gateway</strong><span>{health?.deployment.configured ? "Signed deploy and rollback calls enabled" : "Deployment execution disabled"}</span></div>

    <h3>Open a pull request from an approved candidate</h3>
    {eligibleCandidates.length === 0 ? <Empty label="Approve a repair candidate on the Repair Candidates page first" /> : <div className="releaseCreateForm">
      <label><span>Approved candidate</span>
        <select value={selectedKey} onChange={(event) => setSelectedKey(event.target.value)}>
          {eligibleCandidates.map(({ scan, candidate }) => <option key={`${scan.id}:${candidate.id}`} value={`${scan.id}:${candidate.id}`}>{scan.repository_name} · {candidate.title}</option>)}
        </select>
      </label>
      <label><span>GitHub repository (owner/repo)</span><input value={repositoryFullName} onChange={(event) => setRepositoryFullName(event.target.value)} placeholder="owner/repository" /></label>
      <label><span>Base branch</span><input value={baseBranch} onChange={(event) => setBaseBranch(event.target.value)} /></label>
      <button disabled={busyRelease === "create" || !repositoryFullName.trim()} onClick={() => void submitPullRequest()}>{busyRelease === "create" ? "Opening…" : "Open pull request"}</button>
      <p className="formHint">Requires passing isolated twin validation and materialized artifacts on the chosen candidate; otherwise the evidence gate rejects the request.</p>
    </div>}

    <h3>Pull-request history</h3>
    <div className="inventoryTable"><div className="tableHead"><span>Repository</span><span>PR</span><span>Branch</span><span>Gate</span><span>Status</span><span>Actions</span></div>{releases.length === 0 ? <Empty label="No releases yet" /> : releases.map((release) => <div key={release.id} className="releaseRow"><strong>{release.repository_full_name}</strong><span>{release.pull_request_number ? `#${release.pull_request_number}` : "—"}</span><code>{release.head_branch}</code><span>{release.requires_human ? "Human" : "Low-risk"}</span><span className="scope direct">{release.status.replaceAll("_", " ")}</span><span>{release.status === "pull_request_open" && <button className="secondaryAutomation" onClick={() => void onMerge(release.id)}>Merge</button>}</span></div>)}</div>

    <h3>Deploy a merged release</h3>
    {releases.filter((release) => release.status === "merged").length === 0 && <Empty label="Merge a release to enable deployment" />}
    <div className="inventoryTable">
      <div className="tableHead"><span>Repository</span><span>Release</span><span>Environment</span><span>Artifact ref</span><span /><span>Actions</span></div>
      {releases.filter((release) => release.status === "merged").map((release) => <MergedReleaseRow key={release.id} release={release} onDeploy={onDeploy} />)}
    </div>

    <h3>Deployment history</h3>
    <div className="inventoryTable"><div className="tableHead"><span>Repository</span><span>Environment</span><span>Revision</span><span>Health</span><span>Status</span><span>Actions</span></div>{deployments.length === 0 ? <Empty label="No deployments yet" /> : deployments.map((deployment) => <div key={deployment.id} className="releaseRow"><strong>{deployment.repository_name}</strong><span>{deployment.environment}</span><code>{deployment.revision ?? "pending"}</code><span>{deployment.health}</span><span className="scope direct">{deployment.status.replaceAll("_", " ")}</span><span>{deployment.status === "deployed" && <button className="rejectAction" onClick={() => void onRollback(deployment.id, "Manual rollback requested from dashboard")}>Rollback</button>}</span></div>)}</div>
  </section></div></section>;
}

function MergedReleaseRow({ release, onDeploy }: { release: ReleaseRecord; onDeploy: (releaseId: string, environment: string, artifactRef: string) => Promise<void> }) {
  const [environment, setEnvironment] = useState("production");
  const [artifactRef, setArtifactRef] = useState(release.head_sha ?? "");
  const [busy, setBusy] = useState(false);
  async function submit() {
    if (!artifactRef.trim()) return;
    setBusy(true);
    try {
      await onDeploy(release.id, environment.trim() || "production", artifactRef.trim());
    } finally {
      setBusy(false);
    }
  }
  return <div className="releaseRow">
    <strong>{release.repository_full_name}</strong>
    <code>{release.head_branch}</code>
    <input value={environment} onChange={(event) => setEnvironment(event.target.value)} />
    <input value={artifactRef} onChange={(event) => setArtifactRef(event.target.value)} placeholder="artifact reference" />
    <span />
    <button className="secondaryAutomation" disabled={busy || !artifactRef.trim()} onClick={() => void submit()}>{busy ? "Deploying…" : "Deploy"}</button>
  </div>;
}

function RuntimePage({ events, health, scans, onSendTestEvent }: { events: RuntimeEvent[]; health?: HealthStatus; scans: ScanReport[]; onSendTestEvent: (repositoryName: string) => Promise<void> }) {
  const [repositoryName, setRepositoryName] = useState(scans[0]?.repository_name ?? "");
  const [busy, setBusy] = useState(false);
  async function submit() {
    if (!repositoryName.trim()) return;
    setBusy(true);
    try {
      await onSendTestEvent(repositoryName.trim());
    } finally {
      setBusy(false);
    }
  }
  return <section className="workspace singlePane"><div className="pageViewport"><section className="card pageCard pageEnter">
    <div className="sectionTitle"><div><p className="eyebrow">OBSERVED TELEMETRY</p><h2>Runtime evidence</h2><p className="sectionDescription">OTLP JSON signals are persisted and assessed against canary safety thresholds.</p></div><span>{events.length} events</span></div>
    <div className="providerNotice available"><strong>OTLP HTTP/JSON</strong><span>Metric ingestion endpoint active · authentication {health?.authentication.mode ?? "unknown"}</span></div>
    <div className="releaseCreateForm">
      <label><span>Repository name</span><input value={repositoryName} onChange={(event) => setRepositoryName(event.target.value)} placeholder="repository-name" list="scannedRepositoryNames" /></label>
      <datalist id="scannedRepositoryNames">{scans.map((scan) => <option value={scan.repository_name} key={scan.id} />)}</datalist>
      <button disabled={busy || !repositoryName.trim()} onClick={() => void submit()}>{busy ? "Sending…" : "Send test event"}</button>
      <p className="formHint">Posts a synthetic healthy-canary signal through the same ingestion path as a real OTLP producer, so this page has evidence to show without an external monitoring system connected.</p>
    </div>
    <div className="inventoryTable"><div className="tableHead"><span>Repository</span><span>Environment</span><span>Event</span><span>Signals</span><span>Observed</span></div>{events.length === 0 ? <Empty label="No runtime events yet" /> : events.map((event) => <div key={event.id}><strong>{event.repository_name}</strong><span>{event.environment}</span><code>{event.event_type}</code><span>{Object.keys(event.signals).length}</span><span>{new Date(event.observed_at).toLocaleString()}</span></div>)}</div>
  </section></div></section>;
}

const GRAPH_NODE_COLORS: Record<string, string> = {
  organization: "#8de2c7",
  repository: "#78c8f5",
  package: "#ffc978",
  component_version: "#c0d0ca",
  advisory: "#ff8c94",
  cve: "#ff6b7a",
  threat_source: "#ff4d5e",
};

function graphNodeColor(type: string): string {
  return GRAPH_NODE_COLORS[type] ?? "#9db1bc";
}

function formatGraphPropertyValue(value: unknown): string {
  if (value === null || value === undefined || value === "") return "—";
  if (Array.isArray(value)) return value.length ? value.map(String).join(", ") : "—";
  if (typeof value === "object") return Object.keys(value).length ? JSON.stringify(value) : "—";
  return String(value);
}

function GraphExplorer({ graph }: { graph?: ThreatGraphSummary }) {
  const [selected, setSelected] = useState<ThreatGraphNode>();
  const [typeFilter, setTypeFilter] = useState<string>("all");
  if (!graph || graph.nodes.length === 0) {
    return <div className="card graphExplorer"><Empty label="Run and approve scans to populate the organizational knowledge graph" /></div>;
  }
  const nodeTypes = Array.from(new Set(graph.nodes.map((node) => node.type))).sort();
  const visibleNodes = typeFilter === "all" ? graph.nodes : graph.nodes.filter((node) => node.type === typeFilter);
  const visibleKeys = new Set(visibleNodes.map((node) => node.key));
  const visibleEdges = graph.edges.filter((edge) => visibleKeys.has(edge.source) && visibleKeys.has(edge.target));
  const centerX = 260;
  const centerY = 200;
  const maxRadiusX = 230;
  const maxRadiusY = 170;
  const perRing = 14;
  const ringCount = Math.max(1, Math.ceil(visibleNodes.length / perRing));
  const positions = new Map(visibleNodes.map((node, index) => {
    const ring = Math.floor(index / perRing);
    const ringNodes = Math.min(perRing, visibleNodes.length - ring * perRing);
    const indexInRing = index % perRing;
    const angle = (indexInRing / ringNodes) * Math.PI * 2;
    const ringScale = ringCount === 1 ? 1 : (ring + 1) / ringCount;
    return [node.key, { x: centerX + maxRadiusX * ringScale * Math.cos(angle), y: centerY + maxRadiusY * ringScale * Math.sin(angle) }];
  }));
  const incidentEdges = selected ? graph.edges.filter((edge) => edge.source === selected.key || edge.target === selected.key) : [];

  return <div className="graphExplorer">
    <div className="graphExplorerControls">
      <label><span>Node type</span>
        <select value={typeFilter} onChange={(event) => setTypeFilter(event.target.value)}>
          <option value="all">All types ({graph.nodes.length})</option>
          {nodeTypes.map((type) => <option key={type} value={type}>{type.replaceAll("_", " ")} ({graph.nodes.filter((node) => node.type === type).length})</option>)}
        </select>
      </label>
      <div className="graphLegend">{nodeTypes.map((type) => <span key={type}><i style={{ background: graphNodeColor(type) }} />{type.replaceAll("_", " ")}</span>)}</div>
    </div>
    <div className="graphExplorerBody">
      <svg viewBox="0 0 520 400" className="graphCanvas" role="img" aria-label="Organizational knowledge graph">
        {visibleEdges.map((edge) => {
          const from = positions.get(edge.source);
          const to = positions.get(edge.target);
          if (!from || !to) return null;
          return <line key={`${edge.source}:${edge.target}:${edge.relationship}`} x1={from.x} y1={from.y} x2={to.x} y2={to.y} stroke={selected && (edge.source === selected.key || edge.target === selected.key) ? "#8de2c7" : "#2a3a42"} strokeWidth={selected && (edge.source === selected.key || edge.target === selected.key) ? 1.6 : 0.8} />;
        })}
        {visibleNodes.map((node) => {
          const position = positions.get(node.key);
          if (!position) return null;
          const isSelected = selected?.key === node.key;
          return <g key={node.key} className="graphNode" onClick={() => setSelected(node)} transform={`translate(${position.x} ${position.y})`}>
            <circle r={isSelected ? 9 : 6} fill={graphNodeColor(node.type)} stroke={isSelected ? "#fff" : "none"} strokeWidth={1.5} />
            <title>{node.label}</title>
          </g>;
        })}
      </svg>
      <aside className="graphInspector">
        {!selected ? <Empty label="Click a node to inspect its evidence and relationships" /> : <>
          <div className={`nodeGlyph ${selected.type}`}><Icon name="diamond" /></div>
          <p className="graphInspectorType">{selected.type.replaceAll("_", " ").toUpperCase()}</p>
          <h4>{selected.label}</h4>
          <div className="nodeStatus"><span>Observations</span><strong>{selected.observation_count}</strong></div>
          <div className="nodeStatus"><span>First seen</span><strong>{new Date(selected.first_seen).toLocaleString()}</strong></div>
          <div className="nodeStatus"><span>Last seen</span><strong>{new Date(selected.last_seen).toLocaleString()}</strong></div>
          {Object.keys(selected.properties).length > 0 && <div className="graphProperties">
            <p className="inspectorLabel">PROPERTIES</p>
            {Object.entries(selected.properties).map(([key, value]) => <EvidenceLine key={key} label={key} value={formatGraphPropertyValue(value)} />)}
          </div>}
          <div className="graphProperties">
            <p className="inspectorLabel">RELATIONSHIPS ({incidentEdges.length})</p>
            {incidentEdges.slice(0, 20).map((edge) => <p className="rationale" key={`${edge.source}:${edge.target}:${edge.relationship}`}><Icon name="chevron" />{edge.source === selected.key ? `${edge.relationship.replaceAll("_", " ")} → ${edge.target}` : `${edge.source} → ${edge.relationship.replaceAll("_", " ")}`}</p>)}
          </div>
        </>}
      </aside>
    </div>
  </div>;
}

function EvidencePage({ artifacts, agentRuns, threatGraph, learning, health }: {
  artifacts: ArtifactRecord[];
  agentRuns: AgentRun[];
  threatGraph?: ThreatGraphSummary;
  learning?: LearningSummary;
  health?: HealthStatus;
}) {
  return <section className="workspace singlePane"><div className="pageViewport"><section className="card pageCard pageEnter">
    <div className="sectionTitle"><div><p className="eyebrow">VERIFIABLE ORGANIZATIONAL MEMORY</p><h2>Trust, graph and learning evidence</h2><p className="sectionDescription">Immutable artifacts, durable agent decisions, temporal relationships and bounded outcome statistics.</p></div><span>{artifacts.length} artifacts</span></div>
    <div className={`providerNotice ${health?.artifact_signing.configured ? "available" : ""}`}><strong>DSSE artifact signing</strong><span>{health?.artifact_signing.configured ? `Ed25519 key ${health.artifact_signing.key_id?.slice(0, 12)}` : "Unsigned until an organization signing identity is configured"}</span></div>
    <div className="severityStrip">
      <div><i className="safe" /><span>GRAPH NODES</span><strong>{threatGraph?.nodes.length ?? 0}</strong></div>
      <div><i className="safe" /><span>TEMPORAL EDGES</span><strong>{threatGraph?.edges.length ?? 0}</strong></div>
      <div><i className="warning" /><span>OUTCOMES</span><strong>{learning?.outcomes ?? 0}</strong></div>
      <div><i className="safe" /><span>AGENT RUNS</span><strong>{agentRuns.length}</strong></div>
    </div>
    <h3>Knowledge graph explorer</h3>
    <GraphExplorer graph={threatGraph} />
    <h3>Published evidence</h3>
    <div className="inventoryTable"><div className="tableHead"><span>Repository</span><span>Kind</span><span>Digest</span><span>Signature</span><span>Created</span></div>{artifacts.map((artifact) => <div key={artifact.id}><strong>{artifact.repository_name}</strong><span>{artifact.kind.replaceAll("_", " ")}</span><code>{artifact.sha256.slice(0, 16)}</code><span className={`scope ${artifact.signature_status === "signed" ? "direct" : ""}`}>{artifact.signature_status}</span><span>{new Date(artifact.created_at).toLocaleString()}</span></div>)}</div>
    <h3>Durable agent decisions</h3>
    <div className="inventoryTable"><div className="tableHead"><span>Run</span><span>Steps</span><span>Current</span><span>Decision</span><span>Status</span></div>{agentRuns.map((run) => <div key={run.id}><strong>{run.id.slice(0, 18)}</strong><span>{run.steps.length}</span><code>{run.current_step}/{run.steps.length}</code><span>{run.final_decision?.replaceAll("_", " ") ?? "pending"}</span><span className="scope direct">{run.status}</span></div>)}</div>
    <h3>Outcome learner</h3>
    <div className="providerNotice available"><strong>{learning?.model ?? "bounded_beta_binomial"}</strong><span>{learning?.trained_neural_model ? "Trained model" : "Explainable statistics — not a neural model"}</span></div>
    <div className="inventoryTable"><div className="tableHead"><span>Component</span><span>Strategy</span><span>Observations</span><span>Posterior</span><span>Eligible</span></div>{learning?.strategy_scores.slice(0, 50).map((score) => <div key={`${score.component_purl}:${score.strategy}`}><strong>{score.component_purl}</strong><span>{score.strategy.replaceAll("_", " ")}</span><code>{score.observations}</code><span>{(score.posterior_success_probability * 100).toFixed(1)}%</span><span className={`scope ${score.eligible_for_reranking ? "direct" : ""}`}>{score.eligible_for_reranking ? "yes" : "needs 3"}</span></div>)}</div>
  </section></div></section>;
}

function AutomationPage({ owner, setOwner, repositories, setRepositories, repositoryUrl, setRepositoryUrl, registrations, jobs, busy, onSync, onScanUrl, onProcess, onRefresh, onRetry }: {
  owner: string;
  setOwner: (value: string) => void;
  repositories: string;
  setRepositories: (value: string) => void;
  repositoryUrl: string;
  setRepositoryUrl: (value: string) => void;
  registrations: RepositoryRegistration[];
  jobs: ScanJob[];
  busy: boolean;
  onSync: () => void;
  onScanUrl: () => void;
  onProcess: () => void;
  onRefresh: () => Promise<void>;
  onRetry: (jobId: string) => Promise<void>;
}) {
  const queued = jobs.filter((job) => job.status === "queued").length;
  const running = jobs.filter((job) => job.status === "running").length;
  const completed = jobs.filter((job) => job.status === "completed").length;
  const failed = jobs.filter((job) => job.status === "failed").length;
  return <section className="automationPage pageEnter">
    <div className="automationIntro card">
      <div><p className="eyebrow">READ-ONLY GITHUB INTEGRATION</p><h2>Import, test, monitor</h2><p>Paste one GitHub URL to import its immutable commit and run KIMI immediately. Isolated repository tests run when the Docker twin is configured; otherwise validation remains explicitly inconclusive.</p></div>
      <div className="automationControlStack">
        <div className="automationControls directRepositoryControl"><label><span>GitHub repository URL</span><input value={repositoryUrl} onChange={(event) => setRepositoryUrl(event.target.value)} onKeyDown={(event) => event.key === "Enter" && void onScanUrl()} placeholder="https://github.com/owner/repository" /></label><button disabled={busy || !repositoryUrl.trim()} onClick={onScanUrl}>{busy ? "Working…" : "Import & run KIMI"}</button></div>
        <div className="automationControls"><label><span>GitHub organization</span><input value={owner} onChange={(event) => setOwner(event.target.value)} placeholder="for example: dependabot" /></label><label><span>Repository names (optional)</span><input value={repositories} onChange={(event) => setRepositories(event.target.value)} placeholder="repo-one, repo-two" /></label><button className="secondaryAutomation" disabled={busy} onClick={onSync}>Discover & queue</button><button className="secondaryAutomation" disabled={busy || queued === 0} onClick={onProcess}>Process next 10</button></div>
      </div>
    </div>
    <div className="automationMetrics">
      <div><span>MONITORED</span><strong>{registrations.length}</strong><small>repositories</small></div>
      <div><span>QUEUED</span><strong>{queued}</strong><small>waiting</small></div>
      <div><span>RUNNING</span><strong>{running}</strong><small>active now</small></div>
      <div><span>COMPLETED</span><strong>{completed}</strong><small>real scans</small></div>
      <div><span>FAILED</span><strong className={failed ? "danger" : ""}>{failed}</strong><small>after retries</small></div>
    </div>
    <div className="automationGrid">
      <div className="card automationTable"><div className="sectionTitle"><div><p className="eyebrow">DURABLE QUEUE</p><h2>Latest jobs</h2></div><button onClick={() => void onRefresh()}>Refresh</button></div>{jobs.length === 0 ? <Empty label="No automation jobs queued" /> : jobs.slice(0, 100).map((job) => <div className="automationRow" key={job.id}><i className={job.status} /><span><strong>{job.remote_full_name}</strong><small>{job.trigger} · {job.commit_sha?.slice(0, 10) ?? job.ref}</small>{job.error && <em>{job.error}</em>}</span><b>{job.status}</b>{job.status === "failed" ? <button className="retryJob" disabled={busy} onClick={() => void onRetry(job.id)}>Retry</button> : <time>{job.attempts}/{job.max_attempts}</time>}</div>)}</div>
      <div className="card automationTable"><div className="sectionTitle"><div><p className="eyebrow">REPOSITORY INVENTORY</p><h2>Monitored sources</h2></div><span>{registrations.length}</span></div>{registrations.length === 0 ? <Empty label="Discover a GitHub organization to begin" /> : registrations.slice(0, 100).map((repository) => <div className="automationRow repositoryRegistration" key={repository.id}><i className={repository.last_scan_id ? "completed" : "queued"} /><span><strong>{repository.full_name}</strong><small>{repository.default_branch} · next {new Date(repository.next_scan_at).toLocaleString()}</small></span><b>{repository.last_scan_id ? "scanned" : "registered"}</b></div>)}</div>
    </div>
  </section>;
}

function RepositoryRail({ scans, selected, onSelect }: { scans: ScanReport[]; selected?: ScanReport; onSelect: (id: string) => void }) {
  return <aside className="scanList card">
    <div className="sectionTitle"><div><p className="eyebrow">REPOSITORIES</p><h2>Recent analyses</h2></div><span>{scans.length}</span></div>
    <div className="scanRows">{scans.length === 0 ? <Empty label="No scans yet" /> : scans.map((scan) => (
      <button className={`scanRow ${selected?.id === scan.id ? "selected" : ""}`} key={scan.id} onClick={() => onSelect(scan.id)}>
        <span className={`statusDot ${scan.status}`} />
        <span><strong>{scan.repository_name}</strong><small>{scan.languages.join(" · ") || "Unknown stack"}</small></span>
        <b>{Math.round(scan.summary.maximum_risk ?? 0)}</b>
      </button>
    ))}</div>
  </aside>;
}

function TwinExperience({ report, scans, health, onSelectReport, goTo }: { report: ScanReport; scans: ScanReport[]; health?: HealthStatus; onSelectReport: (id: string) => void; goTo: (page: Page) => void }) {
  const [mode, setMode] = useState<"current" | "remediated">("current");
  const [attackActive, setAttackActive] = useState(true);
  const [selectedNode, setSelectedNode] = useState<TwinNodeInfo>({
    id: `repository:${report.id}`,
    kind: "repository",
    label: report.repository_name,
    detail: `${report.components.length} components · ${report.findings.length} findings`,
    risk: report.summary.maximum_risk,
    status: report.status,
  });
  const validatedFindingIds = new Set(report.candidates.filter((candidate) => report.validations.some((validation) => validation.candidate_id === candidate.id && validation.isolated && validation.status === "passed" && validation.checks.dependency_resolution === true)).map((candidate) => candidate.finding_id));
  const currentRisk = Math.round(report.summary.maximum_risk ?? 0);
  const simulatedRisk = Math.round(Math.max(0, ...report.findings.map((finding) => validatedFindingIds.has(finding.id) ? finding.risk_score * .2 : finding.risk_score)));
  const visibleRisk = mode === "current" ? currentRisk : simulatedRisk;

  useEffect(() => {
    setSelectedNode({ id: `repository:${report.id}`, kind: "repository", label: report.repository_name, detail: `${report.components.length} components · ${report.findings.length} findings`, risk: report.summary.maximum_risk, status: report.status });
    setMode("current");
  }, [report.id]);

  return <section className="twinExperience pageEnter">
    <div className="twinCommandBar">
      <div className="repoSelector">
        <span className="liveDot" />
        <label><span>ACTIVE SYSTEM</span><select value={report.id} onChange={(event) => onSelectReport(event.target.value)}>{scans.map((scan) => <option value={scan.id} key={scan.id}>{scan.repository_name} · {Math.round(scan.summary.maximum_risk ?? 0)} risk</option>)}</select></label>
      </div>
      <div className="twinModes" aria-label="Twin scenario">
        <button className={mode === "current" ? "active" : ""} onClick={() => setMode("current")}><span>Current exposure</span><small>Observed topology</small></button>
        <button className={mode === "remediated" ? "active" : ""} onClick={() => setMode("remediated")}><span>Simulated repair</span><small>Validated candidates</small></button>
      </div>
      <button className={`attackToggle ${attackActive ? "active" : ""}`} onClick={() => setAttackActive((current) => !current)}><Icon name={attackActive ? "pause" : "play"} /><span>{attackActive ? "Pause modeled paths" : "Animate modeled paths"}</span></button>
    </div>

    <div className="twinMain">
      <div className="twinVisual">
        <TwinScene report={report} mode={mode} attackActive={attackActive} onSelect={setSelectedNode} />
        <div className="twinTitle"><p className="eyebrow">SCAN-DERIVED TOPOLOGY</p><h2>{report.repository_name}</h2><span>{mode === "current" ? "Stored analysis evidence" : "What-if scenario · not deployed"}</span></div>
        <div className="twinLegend"><span><i className="repo" />Repository</span><span><i className="dependency" />Dependency</span><span><i className="threat" />Threat</span><span><i className="control" />Control</span></div>
        <div className="twinTelemetry">
          <div><span>RISK</span><strong className={visibleRisk >= 80 ? "danger" : ""}>{visibleRisk}</strong><small>{mode === "remediated" && currentRisk > simulatedRisk ? `↓ ${currentRisk - simulatedRisk} pts` : "/100"}</small></div>
          <div><span>ASSETS</span><strong>{report.components.length + 1}</strong><small>mapped</small></div>
          <div><span>MODELED EDGES</span><strong>{report.findings.length}</strong><small>{attackActive ? "animated" : "paused"}</small></div>
          <div><span>TWIN</span><strong className="healthy">{health?.digital_twin.available ? "LIVE" : "GATED"}</strong><small>{health?.digital_twin.isolation ?? "static"}</small></div>
        </div>
      </div>

      <aside className="nodeInspectorPanel" key={selectedNode.id}>
        <div className="inspectorHeader"><div className={`nodeGlyph ${selectedNode.kind}`}><Icon name={iconForNode(selectedNode.kind)} /></div><div><p>{selectedNode.kind.toUpperCase()}</p><h2>{selectedNode.label}</h2></div><span className="inspectorLive">EVIDENCE</span></div>
        <p className="nodeDetail">{selectedNode.detail}</p>
        <div className="nodeStatus"><span>Status</span><strong className={selectedNode.mitigated ? "safe" : ""}>{selectedNode.status ?? "Observed"}</strong></div>
        {selectedNode.risk !== undefined && <div className="inspectorRisk"><div><span>RISK SCORE</span><strong>{Math.round(selectedNode.risk)}</strong></div><div className="riskTrack"><i style={{ width: `${selectedNode.risk}%` }} /></div></div>}
        <div className="inspectorEvidence">
          <p>CONTEXT</p>
          {selectedNode.kind === "repository" && <><EvidenceLine label="Commit" value={report.commit_sha?.slice(0, 10) ?? "working tree"} /><EvidenceLine label="Components" value={String(report.components.length)} /><EvidenceLine label="Findings" value={String(report.findings.length)} /></>}
          {selectedNode.kind === "component" && <><EvidenceLine label="Relationship" value="Dependency edge" /><EvidenceLine label="Source" value="CycloneDX SBOM" /></>}
          {selectedNode.kind === "finding" && <><EvidenceLine label="Evidence" value="Scanner + reachability" /><EvidenceLine label="Scenario" value={mode === "current" ? "Current" : "Remediated"} /></>}
          {selectedNode.kind === "control" && <><EvidenceLine label="Boundary" value="Reference design" /><EvidenceLine label="Telemetry" value="Not observed by this scan" /></>}
        </div>
        {selectedNode.kind === "finding" ? <button className="inspectAction" onClick={() => goTo("candidates")}><Icon name="repair" />Open repair workflow <span>→</span></button> : <button className="inspectAction secondaryAction" onClick={() => goTo(selectedNode.kind === "component" ? "inventory" : "findings")}><Icon name="diamond" />Explore evidence <span>→</span></button>}
        <div className="twinProvider"><span className={health?.digital_twin.available ? "online" : ""} /><div><strong>{health?.execution_provider ?? "static provider"}</strong><small>Evidence engine</small></div></div>
      </aside>
    </div>

    <div className="twinTimeline">
      <div className="timelineLabel"><span>SCAN PROCESS SUMMARY</span><b>STORED</b></div>
      <div className="timelineEvent"><time>01</time><i className="safe"/><span>Repository topology materialized</span></div>
      <div className="timelineEvent"><time>02</time><i className="warning"/><span>{report.findings.length} findings correlated into modeled edges</span></div>
      <div className="timelineEvent"><time>03</time><i className="safe"/><span>{report.validations.filter((item) => item.status === "passed" && item.isolated && item.checks.dependency_resolution === true).length} candidates have complete isolated evidence</span></div>
      <button onClick={() => goTo("simulation")}>Open model details <span>→</span></button>
    </div>
  </section>;
}

function EvidenceLine({ label, value }: { label: string; value: string }) { return <div><span>{label}</span><strong>{value}</strong></div>; }
function iconForNode(kind: TwinNodeInfo["kind"]) { return kind === "repository" ? "code" : kind === "component" ? "inventory" : kind === "finding" ? "warning" : "shield"; }

function Findings({ report }: { report: ScanReport }) {
  const intelligence = report.providers?.vulnerability_intelligence;
  return <section className="card pageCard pageEnter">
    <div className="sectionTitle"><div><p className="eyebrow">EVIDENCE</p><h2>Priority findings</h2><p className="sectionDescription">Observed and inferred risks, ordered by explainable risk score.</p></div><span>{report.findings.length} total</span></div>
    {intelligence && <div className={`providerNotice ${intelligence.status === "available" ? "available" : "degraded"}`}><strong>{intelligence.provider ?? "Vulnerability intelligence"}</strong><span>{intelligence.status === "available" ? `${intelligence.queried_components ?? 0} components queried · ${intelligence.returned_findings ?? 0} live matches` : `Provider status: ${intelligence.status ?? "unknown"}`}</span></div>}
    {report.warnings?.map((warning) => <div className="reportWarning" key={warning}><Icon name="warning" />{warning}</div>)}
    <div className="severityStrip">{severityOrder.map((severity) => <div key={severity}><i className={severity} /><span>{severity}</span><strong>{report.findings.filter((item) => item.severity === severity).length}</strong></div>)}</div>
    <div className="findingList">{report.findings.length === 0 ? <Empty label="No findings observed" /> : report.findings.map((finding) => <FindingRow key={finding.id} finding={finding} />)}</div>
  </section>;
}

function Candidates({ report, onDecision, processingId }: { report: ScanReport; onDecision: (candidate: Candidate, decision: "approve" | "reject") => void; processingId?: string }) {
  const [selectedId, setSelectedId] = useState(report.candidates[0]?.id);
  const validationByCandidate = new Map(report.validations.map((item) => [item.candidate_id, item]));
  const selected = report.candidates.find((candidate) => candidate.id === selectedId) ?? report.candidates[0];
  const validation = selected ? validationByCandidate.get(selected.id) : undefined;
  const finding = selected ? report.findings.find((item) => item.id === selected.finding_id) : undefined;
  const currentRisk = Math.round(finding?.risk_score ?? report.summary.maximum_risk ?? 0);
  const hasPassingEvidence = validation?.isolated === true && validation.status === "passed" && validation.checks.dependency_resolution === true;
  const decided = selected?.status === "approved" || selected?.status === "rejected";

  if (!selected) return <section className="card pageCard pageEnter"><Empty label="No dependency repair candidates required" /></section>;
  return <section className="repairFlow pageEnter">
    <div className="repairHeader">
      <div><p className="eyebrow">GUIDED REMEDIATION</p><h2>Repair decision workspace</h2><p>Compare projected impact with isolated execution evidence before making a decision.</p></div>
      <div className="repairSteps"><span className="done"><i>1</i>Review</span><b /><span className={validation ? "done" : "active"}><i>2</i>Twin evidence</span><b /><span className="active"><i>3</i>Decision</span></div>
    </div>
    <div className="repairWorkbench">
      <aside className="candidateQueue">
        <div className="queueTitle"><span>CANDIDATE QUEUE</span><b>{report.candidates.length}</b></div>
        {report.candidates.map((candidate, index) => {
          const candidateValidation = validationByCandidate.get(candidate.id);
          return <button className={`${candidate.id === selected.id ? "active" : ""} ${candidate.status}`} onClick={() => setSelectedId(candidate.id)} key={candidate.id}>
            <span className="queueRank">{String(index + 1).padStart(2, "0")}</span>
            <span><strong>{candidate.title}</strong><small>{candidate.strategy.replaceAll("_", " ")}</small></span>
            <span className={`queueState ${candidateValidation?.status ?? "pending"}`}><i />{candidate.status === "approved" ? "approved" : candidate.status === "rejected" ? "rejected" : candidateValidation?.status ?? "pending"}</span>
            <b>{candidate.overall_score}</b>
          </button>;
        })}
      </aside>
      <article className="repairDetail">
        <div className="repairDetailTop"><div><span>{selected.strategy.replaceAll("_", " ")}</span><h2>{selected.title}</h2><p>{selected.description}</p></div><div className="candidateScore"><strong>{selected.overall_score}</strong><span>FIT SCORE</span></div></div>
        <div className="impactComparison">
          <div className="impactBefore"><span>CURRENT EXPOSURE</span><strong>{currentRisk}</strong><small>Observed risk score</small></div>
          <div className="impactArrow"><span>EVIDENCE</span><i>→</i><small>{hasPassingEvidence ? "Tests passed" : "Gate incomplete"}</small></div>
          <div className="impactAfter"><span>POST-REPAIR EXPOSURE</span><strong>—</strong><small>{hasPassingEvidence ? "Requires a new post-repair scan" : "Not estimated without passing tests"}</small></div>
        </div>
        <div className="repairEvidenceGrid">
          <div className="repairScores"><p className="inspectorLabel">DECISION SIGNALS</p><div className="scoreBars"><Score label="Security" value={selected.security_score} /><Score label="Compatibility" value={selected.compatibility_score} /><Score label="Operations" value={selected.operational_score} /></div><RegistryBadge evidence={selected.registry_evidence} /><SocketBadge evidence={selected.registry_evidence} /><ValidationBadge validation={validation} /></div>
          <div className="repairRationale"><p className="inspectorLabel">WHY THIS REPAIR</p>{selected.rationale.map((item) => <p className="rationale" key={item}><Icon name="check" />{item}</p>)}</div>
        </div>
        <div className="executionEvidence"><div><p className="inspectorLabel">ISOLATED EXECUTION TRACE</p><span>{validation?.provider ?? "No provider"}</span></div><div className="twinLog">{validation?.logs.length ? validation.logs.map((line, index) => <code key={`${line}-${index}`}><b>{String(index + 1).padStart(2, "0")}</b>{line}</code>) : <code>No isolated execution evidence is available.</code>}</div></div>
        <div className="decisionBar"><div><span>HUMAN APPROVAL REQUIRED</span><p>This records a decision. It does not merge or deploy automatically.</p></div><button className="rejectAction" disabled={Boolean(processingId) || decided} onClick={() => onDecision(selected, "reject")}><Icon name="close" />{selected.status === "rejected" ? "Rejected" : "Reject"}</button><button disabled={Boolean(processingId) || decided} onClick={() => onDecision(selected, "approve")}><Icon name={processingId === selected.id ? "spinner" : "check"} />{selected.status === "approved" ? "Approved" : processingId === selected.id ? "Saving…" : "Approve repair"}</button></div>
      </article>
    </div>
  </section>;
}

function ValidationBadge({ validation }: { validation?: Validation }) {
  const passed = validation?.isolated && validation.status === "passed" && validation.checks.dependency_resolution === true;
  const failed = validation?.status === "failed" || validation?.status === "error";
  const inconclusive = validation?.status === "inconclusive";
  const dependencyState = validation?.checks.dependency_resolution;
  const message = passed
    ? "Dependencies and isolated tests passed"
    : failed && dependencyState === false
      ? "Controlled dependency resolution failed"
      : failed && validation?.checks.builds_passed === false
        ? "Isolated build failed"
        : failed && validation?.checks.tests_passed === false
          ? "Isolated tests failed"
          : inconclusive && dependencyState === true
            ? "Dependencies resolved; no executable tests"
            : inconclusive
              ? `Twin inconclusive: resolver ${String(dependencyState ?? "unavailable")}`
              : failed
                ? "Twin validation needs attention"
                : "Execution awaiting isolated provider";
  return <div className={`validation ${passed ? "safe" : failed ? "failed" : "gated"}`}><Icon name={passed ? "check" : failed || inconclusive ? "warning" : "lock"} /><span>{message}</span>{validation && <b>{validation.provider}</b>}</div>;
}

function RegistryBadge({ evidence }: { evidence: Candidate["registry_evidence"] }) {
  const verified = evidence?.status === "verified" || evidence?.status === "not_applicable";
  return <div className={`validation ${verified ? "safe" : "gated"}`}><Icon name={verified ? "check" : "warning"} /><span>{evidence?.status === "verified" ? `Registry verified ${String(evidence.resolved_version ?? evidence.requested_version ?? "target")}` : evidence?.status === "not_applicable" ? "Registry check not required for removal" : `Registry evidence: ${String(evidence?.status ?? "missing")}`}</span>{evidence?.source && <b>{String(evidence.source)}</b>}</div>;
}

function SocketBadge({ evidence }: { evidence: Candidate["registry_evidence"] }) {
  const socket = evidence?.socket_package_health as Record<string, unknown> | undefined;
  if (!socket) return null;
  const available = socket.status === "available";
  const overall = typeof socket.overall_score === "number" ? Math.round(socket.overall_score) : undefined;
  const message = available
    ? `Socket.dev package health ${overall ?? "n/a"}/100`
    : socket.status === "unconfigured"
      ? "Socket.dev: set KIMI_SOCKET_API_KEY to enable"
      : socket.status === "unauthorized"
        ? "Socket.dev: API key rejected"
        : `Socket.dev: ${String(socket.status ?? "unavailable")}`;
  return <div className={`validation ${available ? "safe" : "gated"}`}>
    <Icon name={available ? "check" : "warning"} />
    <span>{message}</span>
    <b>Socket.dev</b>
  </div>;
}

function Simulation({ report }: { report: ScanReport }) {
  if (!report.simulation) return <section className="card pageCard pageEnter"><Empty label="No attack-path simulation requested" /></section>;
  return <section className="card pageCard simulationPage pageEnter">
    <div className="sectionTitle"><div><p className="eyebrow">SIMULATED — NOT OBSERVED</p><h2>Attack-path digital model</h2><p className="sectionDescription">Deterministic Monte Carlo modeling of plausible supply-chain paths.</p></div><span>{report.simulation.runs.toLocaleString()} runs</span></div>
    <div className="simulationSummary"><div className="simulationRing" style={{ "--rate": `${report.simulation.modeled_success_rate * 360}deg` } as React.CSSProperties}><strong>{(report.simulation.modeled_success_rate * 100).toFixed(1)}%</strong><span>modeled rate</span></div><div><b>Modeled successful paths</b><p>Confidence interval {(report.simulation.confidence_interval[0] * 100).toFixed(1)}–{(report.simulation.confidence_interval[1] * 100).toFixed(1)}%. This result is a model, not a breach forecast.</p></div></div>
    <div className="pathList">{report.simulation.paths.map((path) => <div key={path.name}><span>{path.name}</span><div><i style={{ width: `${Math.max(2, path.modeled_success_rate * 100)}%` }} /></div><strong>{(path.modeled_success_rate * 100).toFixed(1)}%</strong></div>)}</div>
    <div className="assumptions"><p className="inspectorLabel">MODEL ASSUMPTIONS</p>{report.simulation.assumptions.map((assumption) => <p key={assumption}><Icon name="info" />{assumption}</p>)}</div>
  </section>;
}

function Inventory({ report }: { report: ScanReport }) {
  const validation = report.providers.sbom_validation;
  return <section className="card pageCard pageEnter">
    <div className="sectionTitle"><div><p className="eyebrow">INVENTORY</p><h2>Software bill of materials</h2><p className="sectionDescription">CycloneDX 1.7 components and only the dependency relationships proven by repository evidence.</p></div><span>{report.components.length} components</span></div>
    <div className={`providerNotice ${validation?.status === "valid" ? "available" : ""}`}><strong>CycloneDX schema</strong><span>{validation?.status === "valid" ? `Validated against ${validation.schema_version}` : "Validation evidence unavailable"}</span></div>
    <div className="inventoryTable"><div className="tableHead"><span>Package</span><span>Ecosystem</span><span>Version</span><span>Scope</span><span>Graph evidence</span></div>{report.components.map((component, index) => <div key={component.id} style={{ animationDelay: `${Math.min(index, 12) * 25}ms` }}><strong>{component.name}</strong><span>{component.ecosystem}</span><code>{component.version}</code><span className={`scope ${component.direct ? "direct" : ""}`}>{component.direct ? "Direct" : "Transitive"}</span><span className={`scope ${component.dependency_graph_complete ? "direct" : ""}`}>{component.dependency_graph_complete ? `${component.dependencies.length} proven` : "Unknown"}</span></div>)}</div>
  </section>;
}

function FindingRow({ finding }: { finding: Finding }) {
  return <article className="finding"><span className={`severityBadge ${finding.severity}`}>{finding.severity}</span><div><h3>{finding.title}</h3><p>{finding.description}</p><small>{finding.advisory_id ?? finding.category} · {finding.reachability.replaceAll("_", " ")} · confidence {finding.confidence}</small></div><strong className="findingScore">{Math.round(finding.risk_score)}</strong></article>;
}

function Score({ label, value }: { label: string; value: number }) {
  return <div><span>{label}</span><div><i style={{ width: `${value}%` }} /></div><b>{Math.round(value)}</b></div>;
}

function DashboardSkeleton() { return <div className="skeletonWrap"><div className="skeleton commandSkeleton" /><div className="skeleton twinSkeleton" /></div>; }
function Empty({ label }: { label: string }) { return <div className="empty"><Icon name="diamond" /><p>{label}</p></div>; }
function messageFrom(caught: unknown, fallback: string) { return caught instanceof Error ? caught.message : fallback; }

function Icon({ name }: { name: string }) {
  const paths: Record<string, React.ReactNode> = {
    grid: <><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></>,
    diamond: <path d="m12 3 9 9-9 9-9-9 9-9Z"/>, repair: <><path d="M4 7h11a4 4 0 0 1 4 4v0"/><path d="m16 8 3 3 3-3M20 17H9a4 4 0 0 1-4-4v0M8 16l-3-3-3 3"/></>,
    target: <><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4"/><path d="M12 3v3M21 12h-3M12 21v-3M3 12h3"/></>, inventory: <><path d="M4 5h16v14H4zM8 5v14M4 10h16M4 15h16"/></>,
    scan: <><path d="M4 8V4h4M16 4h4v4M20 16v4h-4M8 20H4v-4"/><circle cx="12" cy="12" r="3"/></>, check: <path d="m4 12 5 5L20 6"/>, close: <path d="m6 6 12 12M18 6 6 18"/>, warning: <><path d="M12 3 2.8 20h18.4L12 3Z"/><path d="M12 9v5M12 17h.01"/></>,
    code: <path d="m8 5-5 7 5 7M16 5l5 7-5 7M14 3l-4 18"/>, chevron: <path d="m8 10 4 4 4-4"/>, lock: <><rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></>,
    info: <><circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7h.01"/></>, pulse: <path d="M3 12h4l2-6 4 12 2-6h6"/>, spinner: <path d="M20 12a8 8 0 1 1-5.4-7.6"/>,
    orbit: <><circle cx="12" cy="12" r="3"/><ellipse cx="12" cy="12" rx="10" ry="4"/><ellipse cx="12" cy="12" rx="4" ry="10" transform="rotate(45 12 12)"/></>, play: <path d="m8 5 11 7-11 7V5Z"/>, pause: <path d="M9 5v14M15 5v14"/>, shield: <><path d="M12 3 5 6v5c0 4.5 2.8 8.1 7 10 4.2-1.9 7-5.5 7-10V6l-7-3Z"/><path d="m9 12 2 2 4-5"/></>,
  };
  return <svg className={`icon icon-${name}`} viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">{paths[name] ?? paths.info}</svg>;
}

export default App;
