# Changelog

## Unreleased

- Retired the public feed monitor. The static inbox now shows a dated, limited CISA KEV export. The workbench retains its synthetic assessment.
- When a local `collect --summary` is incomplete, failed source names also go to standard error. One-off collection still exits 3.

## 1.1.0 · 2026-12-23

Restore continuous advisory collection while keeping asset review offline.

- Added a local SQLite catalog, scheduled public health checks, per-source checkpoints, retries and a searchable standalone inbox. Built-in adapters cover GitHub REST and GraphQL, NVD, CISA, vendors and EPSS.
- Added operator-defined JSON and RSS feeds with separate environment bindings, an offline preview, configuration checks and a Python adapter example. Generic feeds cannot override official exploitation data.
- Added `--intel` for exact CVE joins in assessment reports. All existing inventory, policy, snapshots, commands, filter meanings and scoring rules remain available. The tool version and generated reports have changed.
- Added four exposure diagrams, a finding trace and `relay compare` for decision sensitivity. Reduced repeated catalog memory use with a selective EPSS reader. Published reproducible measurements, documented limits and a prioritized backlog.

## 1.0.0 · 2026-12-23

Initial independent release. The design moves from collecting advisory text to making one defensible maintenance decision from reviewed evidence.

- Rebuilt ingestion around a versioned asset inventory and local KEV and EPSS snapshots so a review can be replayed offline.
- Separated CVSS v4.0, the numeric OWASP AIVSS 1.0 method and deployment policy to keep technical severity auditable.
- Added independent IT, OT, IoT, reach and access filters, uncertainty ranges and an exact maintenance planner.
- Added text, JSON, SARIF and standalone HTML reports, synthetic fixtures, scoring tests, CI and a threat model.

This is a new schema. There is no implicit migration, scheduled network collection or compatibility layer for earlier collectors.
