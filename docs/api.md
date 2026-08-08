# API quick reference

All tenant-scoped requests use `X-Organization-ID`. Local mode defaults to
`default`.

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/v1/health` | Service and execution-provider status |
| GET | `/api/v1/capabilities` | Authoritative feature status, evidence, limits, and configuration |
| POST | `/api/v1/scans` | Run the complete evidence workflow |
| GET | `/api/v1/scans` | List organization scans |
| GET | `/api/v1/scans/{id}` | Retrieve complete evidence |
| POST | `/api/v1/scans/{id}/decisions` | Approve or reject a candidate |
| POST | `/api/v1/code-reviews` | Review all or selected source files |
| POST | `/api/v1/code-reviews/deep` | Build a bounded Python call/data-flow graph |
| POST | `/api/v1/code-reviews/ai` | Run deterministic, deep, and configured AI review |
| GET | `/api/v1/organization/graph` | Shared dependency and incident graph |
| GET | `/api/v1/organization/blast-radius` | Cross-repository affected components |
| GET | `/api/v1/organization/threat-graph` | Persistent temporal threat graph |
| GET | `/api/v1/organization/learning` | Outcome-model evidence and strategy scores |
| POST | `/api/v1/organization/learning/outcomes` | Record explicit candidate outcome feedback |
| GET | `/api/v1/artifacts` | List immutable SBOM and report publications |
| GET | `/api/v1/artifacts/{id}` | Retrieve an exact published artifact |
| POST | `/api/v1/artifacts/{id}/verify` | Verify its DSSE/Ed25519 signature and digest |
| GET | `/api/v1/reports/{scan_id}` | Retrieve compliance and executive reports |
| POST | `/api/v1/scans/{scan_id}/agent-runs` | Start the bounded evidence-agent workflow |
| GET | `/api/v1/agent-runs` | List durable agent runs |
| GET | `/api/v1/agent-runs/{id}` | Inspect step permissions, output, and evaluation |
| POST | `/api/v1/agent-runs/{id}/resume` | Resume a blocked or failed agent run |
| POST | `/api/v1/github/sync` | Discover GitHub organization repositories and enqueue scans |
| POST | `/api/v1/github/repository-scans` | Import one GitHub URL at an immutable commit and run KIMI immediately |
| POST | `/api/v1/github/webhooks` | Validate a signed GitHub event and enqueue its exact commit |
| GET | `/api/v1/automation/repositories` | List registered repositories |
| GET | `/api/v1/automation/jobs` | List durable scan jobs |
| GET | `/api/v1/automation/jobs/{id}` | Retrieve a tenant-scoped job |
| POST | `/api/v1/automation/jobs/run` | Process queued jobs immediately |
| POST | `/api/v1/automation/jobs/{id}/retry` | Reset and requeue a failed job |
| GET | `/api/v1/attack-scenarios` | Supported supply-chain scenarios |
| POST | `/api/v1/attack-lab/run` | Run one fixed synthetic scenario in the isolated twin |
| POST | `/api/v1/runtime/events` | Ingest correlated deployment telemetry |
| GET | `/api/v1/runtime/events` | Retrieve runtime observations |
| POST | `/api/v1/telemetry/otlp/v1/metrics` | Ingest bounded OTLP HTTP/JSON policy metrics |
| POST | `/api/v1/releases/github/pull-requests` | Create an evidence-gated GitHub PR |
| POST | `/api/v1/releases/{id}/merge` | Perform a SHA-guarded squash merge |
| GET | `/api/v1/releases` | List release records |
| POST | `/api/v1/deployments` | Start a canary through the signed deployment gateway |
| POST | `/api/v1/deployments/{id}/observe` | Evaluate and persist canary signals |
| POST | `/api/v1/deployments/{id}/rollback` | Request an HMAC-signed rollback |
| GET | `/api/v1/deployments` | List deployment records |
| GET | `/api/v1/audit` | Retrieve tenant audit events |

Interactive OpenAPI documentation is generated at `/docs` while the API runs.

Scan responses include `providers` and `warnings`. Provider records distinguish
live evidence availability from offline fallback data. Remediation candidates
include `registry_evidence`; approval is rejected unless registry evidence,
dependency resolution, and passing isolated tests are all present.
`providers.sbom_validation` records the strict CycloneDX 1.7 validation result.
`providers.spdx_validation` records SPDX 2.3 structural and relationship validation.
Components expose dependency edges only when a supported lockfile proves them;
the SBOM composition explicitly reports incomplete graphs.

Completed scans publish CycloneDX, SPDX, selected NIST SSDF/OWASP SCVS evidence,
and an executive report. Publications are content-addressed and immutable. When
`KIMI_SIGNING_PRIVATE_KEY_PEM_B64` contains a base64-encoded Ed25519 PKCS#8 PEM
key, the exact serialized bytes are signed in a DSSE envelope. Without a key,
artifacts remain explicitly unsigned.

The capability response is the product's authoritative truth registry. Its
legacy grouped fields (`implemented`, `partial`, `modeled_or_simulated`,
`provider_dependent`) are derived from the detailed `features` collection rather
than maintained separately. `missing` is also returned explicitly.

`POST /api/v1/github/sync` uses the same organization ID in the JSON body and
`X-Organization-ID` header. `KIMI_GITHUB_TOKEN` is optional for public organizations
and required for private visibility. The webhook endpoint does not trust the tenant
header: after signature validation, it derives the organization from the signed
GitHub payload. Webhook processing is idempotent by `X-GitHub-Delivery`.

`POST /api/v1/github/repository-scans` accepts only canonical HTTPS GitHub repository
URLs. KIMI resolves the requested branch or ref to a full commit SHA, downloads a
bounded archive, rejects traversal and device entries, skips links, and scans the
immutable extracted copy. This is intentionally safer than invoking an unrestricted
`git clone` against user-controlled URLs. Candidate builds and tests run only through
the configured isolated twin; without it, execution evidence remains inconclusive.

Authentication is disabled in local mode. When `KIMI_AUTH_MODE` is `api_key` or
`oidc_userinfo`, protected API calls require a Bearer credential, organization
membership, and the route's minimum RBAC role. Release and deployment routes require
`release_manager`; approval routes require `approver`; analysis mutations require
`analyst`; reads require `viewer`.
