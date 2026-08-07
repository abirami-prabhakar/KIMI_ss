# Architecture

KIMI uses an evidence-first control plane. Deterministic analyzers establish
facts; reasoning components may enrich explanations and propose changes; policy
and authorization decide whether an action can occur.

## Runtime flow

```text
Repository event
  -> path and tenant authorization
  -> inventory and normalized components
  -> CycloneDX SBOM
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
  -> organization memory
```

## Current modules

- `kimi/domain.py`: versioned API and evidence contracts.
- `kimi/storage.py`: tenant-scoped SQLite reference store. Production can
  replace it with PostgreSQL without changing service contracts.
- `kimi/services/repository.py`: safe workspace resolution, language and
  manifest inventory, and dependency adapters.
- `kimi/services/intelligence.py`: offline evidence and optional OSV
  provider.
- `kimi/services/code_review.py`: evidence-first source review rules.
- `kimi/services/reachability.py`: conservative package-use analysis.
- `kimi/services/risk.py`: transparent risk factors.
- `kimi/services/remediation.py`: candidate and alternative-dependency
  strategies.
- `kimi/services/twin.py`: isolated execution-provider contract. The
  default provider refuses execution.
- `kimi/services/simulation.py`: attack graph, reproducible Monte Carlo
  model, and supply-chain scenario catalog.
- `kimi/services/mcp_watch.py`: MCP inventory and configuration risk.
- `kimi/services/policy.py`: release evidence and approval gates.
- `kimi/services/runtime.py`: post-deployment health assessment.
- `kimi/services/knowledge.py`: multi-repository relationships and blast
  radius.
- `kimi/services/workflow.py`: end-to-end orchestration.

## Production evolution

The reference store becomes PostgreSQL for transactional state and Neo4j for
temporal threat and organizational relationships. A durable workflow service
owns retries and long-running approval waits. Agent reasoning runs inside
bounded steps and never owns deployment credentials. Object storage retains
SBOMs, scan evidence, patches, validation logs, and attestations.

The local workflow is intentionally synchronous so it is runnable without
external infrastructure. Its request and evidence contracts are the migration
boundary for a durable distributed workflow.
