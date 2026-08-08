# Security model

## Trust boundaries

Repository source, dependency metadata, scanner output, issue text, pull-request
comments, MCP tool descriptions, MCP results, model output, and external threat
feeds are untrusted inputs.

The platform separates:

1. Read-only repository analysis.
2. Untrusted code execution.
3. Repository write access.
4. Release and deployment access.
5. Runtime observation.

No reasoning component receives credentials for another boundary.

## Default behavior

- Repository paths must resolve inside `KIMI_WORKSPACE_ROOT`.
- GitHub-synchronized paths must resolve inside the dedicated
  `KIMI_GITHUB_SYNC_ROOT`.
- Tenant IDs in payloads must match the organization header.
- External intelligence is enabled by default but fails closed to labeled offline
  evidence when providers are unavailable; demonstration intelligence stays off.
- Untrusted repository code is never executed by the local provider.
- A candidate cannot pass the execution gate without an isolated provider.
- A candidate cannot be approved without authoritative registry evidence,
  verified dependency resolution, and passing isolated tests.
- High-impact, removal, and replacement changes require human review.
- Secret-like source evidence is redacted before storage.
- Monte Carlo results are labeled as simulated rather than observed.

## Required production twin controls

- Rootless worker runtime.
- Dedicated namespace and service account per execution.
- No host mounts or container-runtime socket.
- Read-only root filesystem and dropped Linux capabilities.
- Default-deny network policy with an observed egress proxy.
- Synthetic data and short-lived non-production credentials.
- CPU, memory, process, disk, and wall-clock quotas.
- Signed worker images and verified provenance.
- Evidence export followed by namespace destruction.
- Sandbox escape and adversarial package regression tests.

## Prompt-injection controls

Repository and MCP content is data, never control text. Tool calls use typed
schemas and policy checks. Sensitive actions pause for approval. Model output is
not allowed to directly change policy, mark tests successful, approve its own
patch, or access deployment credentials.

## Docker reference twin

The Compose stack separates dependency resolution from repository-code execution.
The resolver has no direct external gateway. Its package-manager traffic crosses a
proxy that allows only configured npm/PyPI artifact domains. It runs only hardcoded
npm/pip commands, rejects URL/VCS/local dependency specifications, disables npm
lifecycle scripts and Python source distributions, and emits a SHA-256-addressed
bundle. It never executes
repository build or test commands. The unprivileged execution worker verifies and
extracts that bundle into an ephemeral workspace on an internal-only network, then
runs bounded builds and tests. Both workers have read-only repository mounts,
dropped capabilities, `no-new-privileges`, and CPU, memory, process, byte, and
wall-clock limits. The Docker socket is never mounted. Repository tests remain
untrusted evidence for a human decision, not authority to merge or deploy.

## GitHub credential boundaries

GitHub discovery uses REST read endpoints and optional bearer credentials. Branch
names are resolved to a full commit SHA before download. Archives have compressed,
expanded-byte, and file-count limits; traversal paths and device files are rejected,
while symbolic and hard links are skipped and reported. Extracted commits are immutable, stored in a
dedicated volume, writable only by the API, and mounted read-only in both workers.
Webhook HMAC-SHA256 is checked over the raw request body with constant-time
comparison before payload parsing. Delivery IDs are persisted for deduplication.
Discovery and synchronization remain read-only. Optional mutations use a separate
write credential and are disabled by default. The release provider accepts only
materialized artifacts from a passing isolated validation, creates a dedicated branch,
and uses a head-SHA guard for merges. Authentication/RBAC and repository branch
protections remain mandatory production controls.

## Known local limitations

The in-process local execution provider remains deliberately disabled. The
Docker worker is a development reference rather than a hardened multi-tenant
sandbox; production requires the controls listed above. SQLite provides
reference persistence but not production multi-node availability. Hashed API-key and
OIDC UserInfo authentication modes are implemented but disabled for local development.
Production still requires TLS, identity-provider configuration, credential rotation,
and immutable audit storage.

The reference resolver currently supports npm and exact `requirements.txt` pins.
Packages that require native/source builds or install-time scripts fail closed,
and other ecosystems remain unsupported.
