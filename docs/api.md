# API quick reference

All tenant-scoped requests use `X-Organization-ID`. Local mode defaults to
`default`.

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/v1/health` | Service and execution-provider status |
| GET | `/api/v1/capabilities` | Implemented and provider-dependent features |
| POST | `/api/v1/scans` | Run the complete evidence workflow |
| GET | `/api/v1/scans` | List organization scans |
| GET | `/api/v1/scans/{id}` | Retrieve complete evidence |
| POST | `/api/v1/scans/{id}/decisions` | Approve or reject a candidate |
| POST | `/api/v1/code-reviews` | Review all or selected source files |
| GET | `/api/v1/organization/graph` | Shared dependency and incident graph |
| GET | `/api/v1/organization/blast-radius` | Cross-repository affected components |
| GET | `/api/v1/attack-scenarios` | Supported supply-chain scenarios |
| POST | `/api/v1/runtime/events` | Ingest correlated deployment telemetry |
| GET | `/api/v1/runtime/events` | Retrieve runtime observations |
| GET | `/api/v1/audit` | Retrieve tenant audit events |

Interactive OpenAPI documentation is generated at `/docs` while the API runs.
