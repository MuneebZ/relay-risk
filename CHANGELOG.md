# Changelog

## 1.2.0 · release candidate

From an advisory file you already hold to a decision someone else can check.

- Added `--feed-config` and `--feed-file` to `assess` and `validate`. They link a local JSON or RSS export to findings by exact CVE, with no URL, key, store or network. Unfinished pages, malformed rows and repeated identities stop the run before any output. For JSON, the message names the row and field without quoting them.
- Published the report format as `relay schema report`, with a standard-library consumer in `examples/consume.py`. The [integration guide](docs/integrate.md) is the place to start.
- Paths can declare their steps in an optional `chain`. Every link cites a field on the same finding and path. Missing references and overstated links fail validation. Steps never change a score or a plan.
- Rebuilt both pages. Findings leads with the decision and the next open question. A finding hangs its path as a strand of yarn, level while the evidence supports it. The strand drops below a rule where that stops, and a bar marks where a proposed control would act. Plan puts two budgets on the chart's own scale and names the work that drops out. The [design notes](DESIGN.md) give the rules.
- `preview-feed` now says which row and field failed.
- SARIF results also carry `cve` and `intel`, the KEV and EPSS values for that CVE.

**Compatibility.** Existing inventories, policies, snapshots, commands and exit codes are unchanged, and without the new options the JSON and text differ only in `version`. An inventory that uses `chain` needs 1.2.0 or later. The cold-store example now declares steps for R-01, R-02 and R-04, so its digest differs from 1.1.0 while its scores and plans don't. The page has new element names and addresses such as `#findings/R-01`, so scripts that read the old page need updating. Export now asks for confirmation and shows its scope first.

- Retired the public feed monitor. The static inbox now shows a dated, limited CISA KEV export. The workbench retains its synthetic assessment.
- When a local `collect --summary` is incomplete, failed source names also go to standard error. One-off collection still exits 3.

## 1.1.0 · 2026-12-23

Restore continuous advisory collection while keeping asset review offline.

- Added a local SQLite catalogue, scheduled public health checks, per-source checkpoints, retries and a searchable standalone inbox. Built-in adapters cover GitHub REST and GraphQL, NVD, CISA, vendors and EPSS.
- Added operator-defined JSON and RSS feeds with separate environment bindings, an offline preview, configuration checks and a Python adapter example. Generic feeds cannot override official exploitation data.
- Added `--intel` for exact CVE joins in assessment reports. All existing inventory, policy, snapshots, commands, filter meanings and scoring rules remain available. The tool version and generated reports have changed.
- Added four exposure diagrams, a finding trace and `relay compare` for decision sensitivity. Reduced repeated catalogue memory use with a selective EPSS reader. Published reproducible measurements, documented limits and a prioritised backlog.

## 1.0.0 · 2026-12-23

Initial independent release. The design moves from collecting advisory text to making one defensible maintenance decision from reviewed evidence.

- Rebuilt ingestion around a versioned asset inventory and local KEV and EPSS snapshots so a review can be replayed offline.
- Separated CVSS v4.0, the numeric OWASP AIVSS 1.0 method and deployment policy to keep technical severity auditable.
- Added independent IT, OT, IoT, reach and access filters, uncertainty ranges and an exact maintenance planner.
- Added text, JSON, SARIF and standalone HTML reports, synthetic fixtures, scoring tests, CI and a threat model.

This is a new schema. There is no implicit migration, scheduled network collection or compatibility layer for earlier collectors.
