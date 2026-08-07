# Approved scope matrix

| Capability | Runnable reference | Production provider required |
|---|---:|---:|
| Repository and language inventory | Yes | GitHub/GitLab event connector |
| npm, Python, Go, and Cargo dependency parsing | Yes | More ecosystem adapters |
| CycloneDX SBOM | Yes | Schema/signature publication |
| Vulnerability intelligence | Yes | Continuous OSV/NVD/GHSA synchronization |
| Malicious-package intelligence | Yes | Continuous OpenSSF/commercial feeds |
| Reachability | Yes, conservative | CodeQL/Semgrep and language call graphs |
| Explainable risk | Yes | KEV/EPSS and asset-catalog enrichment |
| AI code reviewer foundation | Yes | Model adapter and deep SAST providers |
| Multi-repository intelligence | Yes | PostgreSQL/Neo4j scaling layer |
| Secure dependency recommendations | Yes | Registry health and provenance providers |
| Multiple remediation candidates | Yes | Ecosystem-aware patch application workers |
| Digital twin | Provider contract and safe gate | Rootless Kubernetes execution plane |
| Monte Carlo attack model | Yes | Calibrated organization telemetry |
| Supply-chain attack scenarios | Yes | Isolated active scenario harness |
| Autonomous release policy | Yes | Git and deployment providers |
| Runtime observation | Yes | OpenTelemetry/monitoring connectors |
| AI-agent and MCP watch | Yes | Runtime tool-schema and permission connector |
| Audit trail and human decisions | Yes | Immutable enterprise audit storage |

“Provider required” means the core contract and safety gate exist, but a real
external system or credential is intentionally not emulated. KIMI reports
these capabilities honestly through `GET /api/v1/capabilities`.
