# Architecture

KIMI uses an evidence-first control plane. Deterministic analyzers establish
facts; reasoning components may enrich explanations and propose changes; policy
and authorization decide whether an action can occur.

## Runtime flow

```text
Repository event
  -> GitHub discovery or signed webhook validation
  -> durable deduplicated scan job and immutable commit archive
  -> path and tenant authorization
  -> inventory and normalized components
  -> CycloneDX 1.7 and SPDX 2.3 SBOM validation and immutable publication
  -> vulnerability, malware, code, and MCP analysis
  -> conservative reachability
  -> explainable risk calculation
  -> organization-memory retrieval
  -> competing remediation intents
  -> isolated execution-provider validation
  -> attack-path simulation
  -> policy and human decision
  -> Git/release provider
  -> runtime observation
  -> temporal threat graph and outcome learning
  -> durable permissioned evidence-agent decision
```

## Current modules

- `kimi/domain.py`: versioned API and evidence contracts.
- `kimi/storage.py`: tenant-scoped SQLite reference store. Production can
  replace it with PostgreSQL without changing service contracts.
- `kimi/services/repository.py`: safe workspace resolution, language and
  manifest inventory, dependency adapters, and proven lockfile relationships.
- `kimi/services/github.py`: read-only GitHub discovery, full-SHA ref resolution,
  bounded archive retrieval, and traversal/link-safe extraction.
- `kimi/services/automation.py`: webhook deduplication, scheduled scans, durable
  SQLite job claims, bounded retries, restart recovery, and audit events.
- `kimi/services/sbom.py`: CycloneDX 1.7 and SPDX 2.3 generation, explicit graph
  completeness, strict CycloneDX validation, and SPDX relationship validation.
- `kimi/services/artifacts.py`: content-addressed immutable publication plus
  optional DSSE/Ed25519 signing and exact-payload verification.
- `kimi/services/compliance.py`: evidence-backed selected NIST SSDF and OWASP
  SCVS control mapping plus executive summaries; never claims certification.
- `kimi/services/intelligence.py`: offline evidence and optional OSV
  provider.
- `kimi/services/exploit_intelligence.py`: live CISA KEV and FIRST EPSS
  enrichment for explicit CVE identifiers, with independent provider status.
- `kimi/services/code_review.py`: deterministic evidence-first source patterns,
  Python AST sinks, and bounded intraprocedural taint checks; whole-program
  deep-SAST and optional AI providers remain separate integrations.
- `kimi/services/deep_sast.py`: bounded multi-file Python call graphs and
  interprocedural entrypoint-to-sink taint propagation.
- `kimi/services/ai_review.py`: optional OpenAI-compatible Responses adapter with
  redaction, strict structured output, citation validation, and advisory-only authority.
- `kimi/services/auth.py`: disabled-by-default hashed API-key/OIDC UserInfo
  authentication, organization membership, and hierarchical RBAC.
- `kimi/services/reachability.py`: Python AST import evidence and conservative
  package-use analysis for other ecosystems.
- `kimi/services/risk.py`: transparent risk factors.
- `kimi/services/remediation.py`: candidate and alternative-dependency
  strategies.
- `kimi/services/registry.py`: authoritative target-version verification plus
  available license, provenance, artifact, publisher, and release evidence for
  npm, PyPI, crates.io, RubyGems, and Maven Central.
- `kimi/services/twin.py`: isolated execution-provider contract. The local
  provider refuses execution; Compose selects the remote Docker provider.
- `kimi/resolver_worker.py`: controlled npm/pip resolution with package scripts
  disabled, proxy-restricted registry egress, and hash-addressed bundle output.
- `kimi/twin_worker.py`: constrained worker that copies a repository into an
  ephemeral workspace, applies a structured dependency intent, verifies the
  resolver bundle, and returns manifest, syntax, build, and bounded-test evidence.
- `kimi/services/simulation.py`: attack graph, reproducible Monte Carlo
  model, and supply-chain scenario catalog.
- `kimi/services/mcp_watch.py`: MCP inventory and configuration risk.
- `kimi/services/policy.py`: release evidence and approval gates.
- `kimi/services/runtime.py`: post-deployment health assessment.
- `kimi/services/telemetry.py`: bounded OTLP HTTP/JSON metric ingestion.
- `kimi/services/release.py`: separately credentialed GitHub commit, branch, PR,
  and SHA-guarded merge operations from validated twin artifacts.
- `kimi/services/deployment.py`: HMAC-signed deployment and rollback gateway boundary.
- `kimi/services/knowledge.py`: multi-repository relationships and blast
  radius.
- `kimi/services/threat_graph.py`: persistent temporal package, version,
  advisory, CVE, source, and recommendation relationships with provenance.
- `kimi/services/learning.py`: thresholded and capped outcome-based statistical
  reranking with tenant isolation and explicit limitations.
- `kimi/services/agent_orchestration.py`: six durable evidence agents with
  per-agent tool allowlists, step evaluations, blockers, and resume support.
- `kimi/services/workflow.py`: end-to-end orchestration.

## Production evolution

The reference store becomes PostgreSQL for transactional state and Neo4j for
temporal threat and organizational relationships. A durable workflow service
owns retries and long-running approval waits. Agent reasoning runs inside
bounded steps and never owns deployment credentials. Object storage retains
SBOMs, scan evidence, patches, validation logs, and attestations.

An individual scan remains synchronous, while the local GitHub worker provides a
durable SQLite queue, retries, restart recovery, and scheduling without external
infrastructure. The request and evidence contracts are the migration boundary for
a distributed workflow engine.
