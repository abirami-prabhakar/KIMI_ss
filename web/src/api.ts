import type { ScanReport } from "./types";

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
): Promise<void> {
  await parse(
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
