# Capability truth registry

The authoritative capability inventory is defined in `kimi/capabilities.py` and
served by `GET /api/v1/capabilities`. The dashboard reads that endpoint directly.
Documentation intentionally does not keep a second hand-maintained feature table,
because duplicated status lists can drift and create misleading product claims.

The endpoint returns every feature with:

- `status`: `working`, `partial`, `modeled_or_simulated`, or `missing`;
- `evidence_kind`: `observed`, `inferred`, `modeled`, `simulated`,
  `recommended`, or `none`;
- `availability`: built in, provider dependent, or unavailable;
- `configured`: whether a required provider is enabled in this deployment;
- a bounded summary and an explicit limitation.

## Status contract

`working` means the stated bounded behavior runs on real inputs and produces
traceable evidence. It does not imply that the feature has every possible
production integration.

`partial` means real behavior executes, but material coverage or production depth
is still missing. `modeled_or_simulated` means the result is a declared model and
must not be presented as observed reality. `missing` means there is no end-to-end
implementation.

Provider configuration does not change the implementation status. For example,
the OSV adapter is working but provider dependent; a deployment without network
access reports it as unconfigured or unavailable instead of silently claiming live
results.

## Demonstration-data contract

Fictional intelligence is disabled by default. Enabling
`KIMI_ENABLE_DEMO_INTEL=true` labels its findings as `demonstration`, identifies
the demonstration source in provider metadata, and exposes the enabled state in
the capability response. The offline advisory snapshot contains real advisory
records, but it is explicitly labeled as a limited snapshot rather than a live or
complete vulnerability database.
