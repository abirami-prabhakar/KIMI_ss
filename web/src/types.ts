export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface Finding {
  id: string;
  category: string;
  title: string;
  description: string;
  severity: Severity;
  confidence: string;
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
  strategy: string;
  title: string;
  description: string;
  status: string;
  security_score: number;
  compatibility_score: number;
  operational_score: number;
  overall_score: number;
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
  }>;
  findings: Finding[];
  candidates: Candidate[];
  validations: Validation[];
  simulation?: Simulation;
  summary: {
    components?: number;
    findings?: number;
    maximum_risk?: number;
    reachable_findings?: number;
    candidate_count?: number;
    modeled_attack_success_rate?: number;
    severity?: Record<Severity, number>;
  };
  errors: string[];
}
