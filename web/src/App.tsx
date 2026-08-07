import { useEffect, useMemo, useState } from "react";
import { decideCandidate, listScans, startScan } from "./api";
import type { Candidate, Finding, ScanReport, Severity } from "./types";

const severityOrder: Severity[] = ["critical", "high", "medium", "low", "info"];

function App() {
  const [scans, setScans] = useState<ScanReport[]>([]);
  const [selectedId, setSelectedId] = useState<string>();
  const [repositoryPath, setRepositoryPath] = useState(".");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();

  const selected = scans.find((scan) => scan.id === selectedId) ?? scans[0];
  const totals = useMemo(
    () => ({
      repositories: new Set(scans.map((scan) => scan.repository_name)).size,
      components: scans.reduce((sum, scan) => sum + scan.components.length, 0),
      findings: scans.reduce((sum, scan) => sum + scan.findings.length, 0),
      critical: scans.reduce(
        (sum, scan) => sum + scan.findings.filter((item) => item.severity === "critical").length,
        0,
      ),
    }),
    [scans],
  );

  async function refresh() {
    try {
      const result = await listScans();
      setScans(result);
      if (!selectedId && result[0]) setSelectedId(result[0].id);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Unable to load scans");
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  async function scan() {
    setBusy(true);
    setError(undefined);
    try {
      const result = await startScan(repositoryPath);
      setScans((current) => [result, ...current.filter((item) => item.id !== result.id)]);
      setSelectedId(result.id);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Scan failed");
    } finally {
      setBusy(false);
    }
  }

  async function decide(candidate: Candidate, decision: "approve" | "reject") {
    if (!selected) return;
    setBusy(true);
    try {
      await decideCandidate(selected.id, candidate.id, decision);
      await refresh();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Decision failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <span className="brandMark">S</span>
          <div><strong>KIMI</strong><small>Security Command</small></div>
        </div>
        <nav>
          <a className="active" href="#overview">⌁ <span>Overview</span></a>
          <a href="#findings">◇ <span>Risk findings</span></a>
          <a href="#candidates">⇄ <span>Remediation</span></a>
          <a href="#simulation">◎ <span>Attack model</span></a>
          <a href="#inventory">▦ <span>SBOM inventory</span></a>
        </nav>
        <div className="systemState">
          <span className="pulse" />
          <div><strong>Control plane online</strong><small>Execution gated</small></div>
        </div>
      </aside>

      <main>
        <header>
          <div><p className="eyebrow">ORGANIZATIONAL CYBER IMMUNE SYSTEM</p><h1>Security posture</h1></div>
          <div className="scanControl">
            <input value={repositoryPath} onChange={(event) => setRepositoryPath(event.target.value)} aria-label="Repository path" />
            <button onClick={scan} disabled={busy}>{busy ? "Analyzing…" : "Run full scan"}</button>
          </div>
        </header>

        {error && <div className="errorBanner">{error}</div>}

        <section className="metricGrid" id="overview">
          <Metric label="Repositories observed" value={totals.repositories} detail="Organization scope" />
          <Metric label="Components indexed" value={totals.components} detail="Direct + transitive" />
          <Metric label="Open findings" value={totals.findings} detail="Evidence-backed" />
          <Metric label="Critical exposure" value={totals.critical} detail="Immediate attention" danger={totals.critical > 0} />
        </section>

        <section className="workspace">
          <div className="scanList card">
            <div className="sectionTitle"><div><p className="eyebrow">REPOSITORIES</p><h2>Recent analyses</h2></div><span>{scans.length}</span></div>
            {scans.length === 0 ? <Empty label="No scans yet" /> : scans.map((scanItem) => (
              <button className={`scanRow ${selected?.id === scanItem.id ? "selected" : ""}`} key={scanItem.id} onClick={() => setSelectedId(scanItem.id)}>
                <span className={`statusDot ${scanItem.status}`} />
                <span><strong>{scanItem.repository_name}</strong><small>{scanItem.languages.join(" · ") || "Unknown stack"}</small></span>
                <b>{Math.round(scanItem.summary.maximum_risk ?? 0)}</b>
              </button>
            ))}
          </div>

          <div className="detailColumn">
            {selected ? <Report report={selected} onDecision={decide} busy={busy} /> : <div className="card heroEmpty"><Empty label="Run a scan to build organizational security memory" /></div>}
          </div>
        </section>
      </main>
    </div>
  );
}

function Metric({ label, value, detail, danger = false }: { label: string; value: number; detail: string; danger?: boolean }) {
  return <article className={`metric card ${danger ? "danger" : ""}`}><p>{label}</p><strong>{value.toLocaleString()}</strong><small>{detail}</small></article>;
}

function Report({ report, onDecision, busy }: { report: ScanReport; onDecision: (candidate: Candidate, decision: "approve" | "reject") => void; busy: boolean }) {
  const validationByCandidate = new Map(report.validations.map((item) => [item.candidate_id, item]));
  return <>
    <section className="card reportHeader">
      <div><p className="eyebrow">ACTIVE ANALYSIS</p><h2>{report.repository_name}</h2><code>{report.commit_sha?.slice(0, 12) ?? "working tree"}</code></div>
      <div className="riskDial"><span>MAX RISK</span><strong>{Math.round(report.summary.maximum_risk ?? 0)}</strong><small>/100</small></div>
    </section>

    <section className="card" id="findings">
      <div className="sectionTitle"><div><p className="eyebrow">EVIDENCE</p><h2>Priority findings</h2></div><span>{report.findings.length}</span></div>
      <div className="severityStrip">{severityOrder.map((severity) => <div key={severity}><i className={severity} /><span>{severity}</span><strong>{report.findings.filter((item) => item.severity === severity).length}</strong></div>)}</div>
      <div className="findingList">{report.findings.length === 0 ? <Empty label="No findings observed" /> : report.findings.slice(0, 12).map((finding) => <FindingRow key={finding.id} finding={finding} />)}</div>
    </section>

    <section className="card" id="candidates">
      <div className="sectionTitle"><div><p className="eyebrow">TREATMENT</p><h2>Repair candidates</h2></div><span>{report.candidates.length}</span></div>
      <div className="candidateGrid">{report.candidates.length === 0 ? <Empty label="No dependency repair candidates required" /> : report.candidates.slice(0, 6).map((candidate, index) => {
        const validation = validationByCandidate.get(candidate.id);
        return <article className="candidate" key={candidate.id}>
          <div className="candidateTop"><span>{index === 0 ? "RECOMMENDED" : candidate.strategy.replaceAll("_", " ")}</span><strong>{candidate.overall_score}</strong></div>
          <h3>{candidate.title}</h3><p>{candidate.description}</p>
          <div className="scoreBars"><Score label="Security" value={candidate.security_score} /><Score label="Compatibility" value={candidate.compatibility_score} /><Score label="Operations" value={candidate.operational_score} /></div>
          <div className={`validation ${validation?.isolated ? "safe" : "gated"}`}>{validation?.isolated ? "Isolated validation complete" : "Execution awaiting isolated provider"}</div>
          <div className="actions"><button disabled={busy} onClick={() => onDecision(candidate, "approve")}>Approve</button><button className="secondary" disabled={busy} onClick={() => onDecision(candidate, "reject")}>Reject</button></div>
        </article>;
      })}</div>
    </section>

    {report.simulation && <section className="card" id="simulation">
      <div className="sectionTitle"><div><p className="eyebrow">SIMULATED — NOT OBSERVED</p><h2>Attack-path model</h2></div><span>{report.simulation.runs.toLocaleString()} runs</span></div>
      <div className="simulationSummary"><strong>{(report.simulation.modeled_success_rate * 100).toFixed(1)}%</strong><div><b>Modeled successful paths</b><p>Confidence interval {(report.simulation.confidence_interval[0] * 100).toFixed(1)}–{(report.simulation.confidence_interval[1] * 100).toFixed(1)}%. This is a model result, not a forecast.</p></div></div>
      <div className="pathList">{report.simulation.paths.slice(0, 5).map((path) => <div key={path.name}><span>{path.name}</span><div><i style={{ width: `${Math.max(2, path.modeled_success_rate * 100)}%` }} /></div><strong>{(path.modeled_success_rate * 100).toFixed(1)}%</strong></div>)}</div>
    </section>}

    <section className="card" id="inventory">
      <div className="sectionTitle"><div><p className="eyebrow">INVENTORY</p><h2>Software bill of materials</h2></div><span>{report.components.length} components</span></div>
      <div className="inventoryTable"><div className="tableHead"><span>Package</span><span>Ecosystem</span><span>Version</span><span>Scope</span></div>{report.components.slice(0, 20).map((component) => <div key={component.id}><strong>{component.name}</strong><span>{component.ecosystem}</span><code>{component.version}</code><span>{component.direct ? "Direct" : "Transitive"}</span></div>)}</div>
    </section>
  </>;
}

function FindingRow({ finding }: { finding: Finding }) {
  return <article className="finding"><span className={`severityBadge ${finding.severity}`}>{finding.severity}</span><div><h3>{finding.title}</h3><p>{finding.description}</p><small>{finding.advisory_id ?? finding.category} · {finding.reachability.replaceAll("_", " ")} · confidence {finding.confidence}</small></div><strong className="findingScore">{Math.round(finding.risk_score)}</strong></article>;
}

function Score({ label, value }: { label: string; value: number }) {
  return <div><span>{label}</span><div><i style={{ width: `${value}%` }} /></div><b>{Math.round(value)}</b></div>;
}

function Empty({ label }: { label: string }) { return <div className="empty"><span>◇</span><p>{label}</p></div>; }

export default App;
