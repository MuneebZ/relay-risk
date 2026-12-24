# Decisions and follow-up work

This register combines the release brief, the original [method review](methodology.md), [test audit](validation.md), field integration review and evaluation research. Estimates are engineering days for a first useful pass. Recruitment, procurement, access approvals and waiting for evidence are excluded.

## Delivered in this release

| Item | Origin | Why | Effort estimate | Dependencies and evidence |
| --- | --- | --- | ---: | --- |
| Optional advisory collection with a local store and a static public example | Original collector goal and field extension | Recover monitoring without coupling asset review to public services | 5–8 | [Adapters, operations and recovery](collection.md) |
| Operator-selected feeds, API-key isolation, offline preview and adapter example | Field deployment request and earlier integration recommendation | Teams can change providers and reuse their own contracts | 3–5 | [Mapping guide](custom-feeds.md), synthetic response and two live public examples |
| Source register with reuse cautions | Intelligence review and licensing follow-up | Keep vendor rights and confidence visible during deployment | 1–2 | [Feed register](intelligence.md) |
| Consequence diagrams and a trace for assessed findings | Exposure mapping request | Tell the difference between a hypothetical failure and a verified deployment decision | 2–3 | [Four scenarios](exposure.md) and the interactive map |
| Paired rating comparator and one-label sensitivity test | Earlier two-reviewer recommendation | See disagreement by metric and whether the resulting work changes | 2–3 | [Reproducible exercise](evaluation.md). Independent ratings remain open. |
| Profile repeated reads and remove full forecast allocation | Runtime and language review | Reduce memory without breaking the scoring interfaces | 1–2 | [Raw measurements](checks/runtime.json) and equivalence checks |
| Re-run the 13 deliberate defects | Earlier test audit | Keep coverage of priority and evidence boundaries through the extension | 1 | [Probe runner](../tools/probe_tests.py) and a clean test suite |

## Ordered backlog

Priorities here describe project work. They do not change the finding bands. **Proposed** marks new recommendations from this integration review.

| Order | Item and origin | Why and acceptance criterion | Effort | Dependency |
| --- | --- | --- | ---: | --- |
| 1 | Pilot paired ratings · methods and hiring review | Have two independent reviewers label a balanced frozen set. Publish consented agreement counts, uncertainty, top-three order, control changes and an unresolved disagreement. | 4–6 | Reviewers, evidence rubric, blinded case packets, holdout |
| 2 | Adjudicate priority bands · methodology | Compare P0/P1 to recorded operator decisions and safety obligations. Report false escalations and dangerous misses by domain. | 5–10 | Authorized, de-identified examples and independent safety review |
| 3 | **Proposed** · Feed drift and replay | Freeze a sanitized response per customer adapter. Fail if required fields disappear or a rolling list unexpectedly empties. Track lag, withdrawals and duplicates by issuer. | 2–4 | Publisher permission, owner, test responses and expected fields |
| 4 | Preserve an untouched defect set · test audit | Have a separate maintainer freeze new defects outside the public repository. Run after the grader is frozen. Publish whole-task and per-check failures. | 3–5 | Independent author, clean runtime and control run |
| 5 | Paired coding-agent benchmark · retrospective | Pilot 12 task families × 3 tasks × 3 fresh trials × 2 configurations. Record model identifiers, effort, budgets, tool choice, arguments, sequencing, retries, latency and spend. Report pass@1, pass@3 and paired family-level intervals. | 8–15 | Two verifiable configurations, matched environments, held-out tasks, blind review and budget. Historical task links alone cannot identify the executing model. |
| 6 | Per-path access for shared gateways · methodology | Evaluate cases where read, write and administrative actions have different prerequisites on one asset. Document a versioned migration before changing the schema. | 3–5 | Realistic gateway cases and a double-counting review against CVSS |
| 7 | Licensed providers and broader formats · integration brief | Select a requested private feed or CSAF, OSV or Debian source based on gaps. Verify attribution, rate budget, revision history and precision before enabling. | 2–5 each | Entitlement, sample contract, supported auth and owner |
| 8 | Separate decision tracks · methodology | Validate an SSVC decision tree and any applicable binding directive deadlines against scoped examples. Keep legal deadlines independent of local points. | 5–8 | Jurisdiction, designated authority, reviewed rules and fixtures |
| 9 | **Proposed** · Evidence change report | Compare two approved catalog snapshots on the same inventory. Explain newly listed, rejected and withdrawn records, show affected owners and require human review. | 3–5 | Snapshot retention, prior assessment, consent for exports |
| 10 | **Proposed** · Low-memory operation | Profile ingest and filtered reads on target edge hardware. Compare an indexed store against a bounded streaming implementation using identical decisions. | 3–6 | Hardware budget, sanitized large corpus, benchmark variance |
| 11 | Human factors and multimodal extension · evaluation research | Time a blind operator review of a JSON report and one-page handoff. If visual inspection is in scope, measure false holds and missed defects on benign inspection cases separately. | 4–8 | Operators, agreed actions and permission to use appropriate data |

## Recommended next steps

Start with independent ratings and a sanitized replay case from a real provider. They test the two assumptions most likely to fail in a deployment, namely that assessors interpret evidence consistently and the feed continues to mean what its mapping says. Calibrate local bands before automating any downstream service ticket. Use verified model identifiers for new trials and keep the historical workflow comparison descriptive.

## ASSUMPTIONS

A collector host can reach approved publishers. Each team controls its endpoint list, credentials, licenses, data retention and outbound policy. An assessor already has legitimate evidence about the deployment. The example estate, owners, findings and edits are fictional. There is no assumed employer, production access, actual incident, or attribution to a particular offensive agent. A portfolio demo can show design, controls and measurements without disclosing private operational data.
