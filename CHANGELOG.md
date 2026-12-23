# Changelog

## 1.0.0 · 2026-12-23

Initial independent release. The design moves from collecting advisory text to making one defensible maintenance decision from reviewed evidence.

- Rebuilt ingestion around a versioned asset inventory and local KEV and EPSS snapshots so a review can be replayed offline.
- Separated CVSS v4.0, the numeric OWASP AIVSS 1.0 method and deployment policy to keep technical severity auditable.
- Added independent IT, OT, IoT, reach and access filters, uncertainty ranges and an exact maintenance planner.
- Added text, JSON, SARIF and standalone HTML reports, synthetic fixtures, scoring tests, CI and a threat model.

This is a new schema. There is no implicit migration, scheduled network collection or compatibility layer for earlier collectors.
