# Product specification traceability

The target vision is `kimi-cyber-immune-system-v2.md`. Runtime truth is served by
`GET /api/v1/capabilities`; this document maps larger specification concepts to that
evidence without redefining their status.

| Specification area | Current executable evidence | Remaining boundary |
|---|---|---|
| Repository monitoring | GitHub discovery, immutable archives, signed webhooks, durable jobs | GitLab and enterprise concurrency |
| Dependency graph and SBOM | Multi-ecosystem parsers, proven lock edges, CycloneDX 1.7, SPDX 2.3 and immutable publication | Some ecosystem graphs remain incomplete; signing requires an Ed25519 identity and external OCI/Rekor publication is not connected |
| Vulnerability and threat intelligence | OSV, NVD 2.0, CISA KEV, FIRST EPSS, registries, OpenSSF Scorecard | Maintainer/publisher graph and commercial malware feeds |
| Reachability and SAST | Rules, Python AST, bounded multi-file call graph and interprocedural taint | Complete multi-language semantic analysis |
| AI review | Optional OpenAI-compatible Responses adapter with redaction and strict citation validation | Provider credentials and production evaluation corpus |
| Recommendations | Multiple deterministic candidates, registry and Scorecard evidence | Complete alternative CVE/API compatibility comparison |
| Digital twin | Separate resolver/executor, bounded npm/Python builds and tests, validated release artifacts | Other ecosystems, chaos and performance orchestration |
| Attack simulation | Labeled Monte Carlo model plus isolated fixed synthetic attack probes | Real behavioral telemetry and calibration; model remains simulated |
| Multi-repository memory | SQLite history, persistent temporal threat graph, blast radius and bounded outcome reranking | Enterprise graph scale, causal evaluation and advanced drift monitoring |
| Authentication and authorization | Hashed API-key or OIDC UserInfo modes with organization RBAC | Production identity configuration and immutable audit backend |
| Pull requests and merging | Separate GitHub write provider, evidence gates and SHA-guarded merge | Provider configuration and live test-repository proof |
| Deployment and rollback | HMAC-signed deploy/rollback gateway, canary evidence and optional rollback | Platform-specific Kubernetes adapter and live environment proof |
| Runtime observation | Manual events and OTLP HTTP/JSON policy metrics | OTLP protobuf, logs/traces, Sentry/Datadog/Prometheus adapters |
| Multi-agent autonomy | Six permissioned evidence agents, durable state, evaluations, blockers and resume | Deterministic agents rather than open-ended LLM planners; mutations remain separately gated |
| Organizational learning | Validation, human and runtime labels drive thresholded, capped Beta-Binomial candidate reranking | Not a trained neural model; causal and longitudinal evaluation remains limited |
| Compliance reporting | Immutable executive and selected NIST SSDF/OWASP SCVS evidence reports | Evidence assessment only, not certification; organization policy and PDF export remain |

Modeled results remain modeled even when their implementation works. External and
mutating providers remain disabled until their credentials and safety controls are
explicitly configured.
