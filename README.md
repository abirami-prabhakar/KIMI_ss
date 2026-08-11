# KIMI

KIMI is an evidence-driven organizational cyber immune system for software
supply-chain defense. It inventories repositories, builds SBOMs, correlates
vulnerability and malware intelligence, evaluates reachability, reviews source
code, proposes competing remediations, validates them through execution-provider
adapters, simulates attack paths, and retains organization-scoped security memory.

This repository contains a runnable reference platform and provider boundaries for
production analysis, release, digital-twin, identity, and observability integrations.
GitHub discovery remains read-only. A separate, disabled-by-default write provider can
create validated Git objects and pull requests and perform SHA-guarded merges; it never
reuses the discovery credential.This architecture is intended to maintain traceability
between an observed security finding, the analysis performed on it, the remediation
proposed, and the evidence supporting the resulting security decision.

KIMI separates observed, inferred, modeled, simulated, and demonstration
evidence. Live OSV, CISA KEV, and FIRST EPSS intelligence are enabled by default.
Demonstration malware intelligence is disabled unless
`KIMI_ENABLE_DEMO_INTEL=true` is explicitly set.
The dashboard's **Verified product scope** card and
`GET /api/v1/capabilities` use the same authoritative registry, so working,
partial, modeled, and missing features are not presented as equivalent.

Optional integrations now include strict structured-output AI review, NVD API 2.0,
OpenSSF Scorecard, hashed API-key or OIDC UserInfo authentication with RBAC, OTLP
HTTP/JSON metrics, evidence-gated GitHub releases, and HMAC-signed deployment/rollback
gateways. Every external or mutating provider is disabled until explicitly configured.

Every completed scan publishes CycloneDX 1.7, SPDX 2.3, selected NIST SSDF/OWASP
SCVS evidence, and an executive report into the immutable artifact registry. Set
`KIMI_SIGNING_PRIVATE_KEY_PEM_B64` to a base64-encoded Ed25519 PKCS#8 PEM key to
create verifiable DSSE envelopes; local unsigned mode remains explicitly labeled.
The workflow also persists a temporal threat graph, records outcome feedback for
bounded statistical reranking, and executes six durable evidence agents with
per-agent tool allowlists.

SBOM output uses CycloneDX 1.7 and is checked with the official strict schema
validator. KIMI retains transitive edges proven by supported lockfiles and marks
unknown graphs as incomplete rather than inventing dependency-free components.
Python reachability uses parsed AST imports; other ecosystems currently use
conservative package-use patterns. Python source review also recognizes dangerous
AST sinks and bounded within-function flows into SQL, shell, and dynamic-execution
sinks; it is not presented as whole-program SAST or AI review.

## Local development

Prerequisites: Python 3.12+ and Node.js 20+.

```powershell
python -m pip install -r requirements-dev.txt
python -m uvicorn kimi.main:app --reload
```

The former `sentinelai.main:app` entry point remains available for compatibility.

In a second terminal:

```powershell
cd web
npm install
npm run dev
```

The API is available at `http://127.0.0.1:8000`, API documentation at
`http://127.0.0.1:8000/docs`, and the dashboard at `http://127.0.0.1:5173`.

Run backend tests with:

```powershell
python -m pytest
```

Run frontend verification with:

```powershell
cd web
npm run lint
npm run build
```

## Docker digital twin

Docker Compose starts the dashboard, API, and dedicated validation worker:

```powershell
docker compose up --build -d
```

Open `http://127.0.0.1:8080`. The sidebar reports **Docker twin online** when
the worker is reachable. The default dashboard view is an interactive WebGL
system twin: drag to orbit, scroll to zoom, click nodes for evidence, animate
attack propagation, and compare current exposure with a simulated repaired
state. Candidate dependency changes are applied only inside
an ephemeral copy of the repository. A separate controlled resolver, routed
through a package-domain allowlisting proxy, can install
npm dependencies or exact `requirements.txt` pins while lifecycle scripts and
source builds are disabled. The resulting dependency bundle is SHA-256 verified
before entering the internal-only execution worker. That worker checks syntax,
runs explicit JavaScript/Python builds, and executes bounded Python or JavaScript
tests. A result passes only when dependency resolution and a discovered test suite
both pass; repositories without tests remain **inconclusive**. The workers use
read-only source mounts, dropped capabilities, process/memory/CPU limits, and no
Docker socket. Repository code has no network route during build or test execution.

Use `docker compose down` to stop the stack. SQLite scan history remains in the
named `kimi-data` volume; synchronized immutable repository copies remain in the
`kimi-repositories` volume.

The compose stack also starts `mock-deployment-gateway`, a local test double that
implements KIMI's HMAC-signed deploy/rollback contract so the **Release control**
page's deployment flow can be exercised end-to-end without real infrastructure. It
simulates a canary rollout in memory only. Point `KIMI_DEPLOYMENT_WEBHOOK_URL` and
`KIMI_ROLLBACK_WEBHOOK_URL` at a real gateway for production use instead of relying
on this service.

## GitHub repository automation

Open **Repository automation**, paste a canonical URL such as
`https://github.com/dependabot/dependabot-core`, and select **Import & run KIMI**.
KIMI resolves the default branch to an immutable commit, downloads the bounded GitHub
archive, and runs the scan immediately. Candidate builds and repository tests run
automatically when the isolated Docker twin is online; otherwise those validations
are reported as inconclusive rather than claimed as passing.

Open **Repository automation** in the dashboard, enter a public GitHub organization
(for example `dependabot`), and select **Discover repositories**. Public discovery
needs no token. Set `KIMI_GITHUB_TOKEN` to a narrowly scoped token when private
repositories must be visible. Select **Process next 10** to process immediately;
the background worker also processes durable jobs and schedules rescans.

For webhooks, set a strong `KIMI_GITHUB_WEBHOOK_SECRET` in `.env`, configure the
GitHub webhook URL as `http(s)://your-host/api/v1/github/webhooks`, and subscribe to
push and pull-request events. KIMI validates `X-Hub-Signature-256` over the raw body,
deduplicates `X-GitHub-Delivery`, and queues the exact commit SHA. Internet-facing
webhooks require TLS and a reachable deployment; localhost is only suitable for
manual or tunneled development tests.

## Safety model

Repository content is untrusted. Local mode performs static analysis only by
default. Compose explicitly configures the isolated Docker worker for candidate
validation. Git writes, merges, deployments, and rollbacks require evidence gates,
separate provider credentials, and RBAC when authentication is enabled. The reference
deployment adapter calls a signed gateway; a platform-specific Kubernetes adapter is
still a roadmap item.

The original product vision is tracked against executable capability evidence in
`docs/specification-traceability.md`.

See `docs/architecture.md`, `docs/security-model.md`, and the original
`kimi-cyber-immune-system-v2.md` product specification.
