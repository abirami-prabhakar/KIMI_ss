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
- Tenant IDs in payloads must match the organization header.
- External intelligence is disabled unless explicitly enabled.
- Untrusted repository code is never executed by the local provider.
- A candidate cannot pass the execution gate without an isolated provider.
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

## Known local limitations

The local execution provider is deliberately disabled because Docker or another
approved sandbox is not available in the current environment. SQLite provides
reference persistence but not production multi-node availability. Authentication
is represented by organization scoping; production deployment requires OIDC,
RBAC, key management, and immutable audit storage.
