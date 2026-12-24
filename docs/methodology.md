# From technical severity to a maintenance decision

The output preserves three quantities. CVSS describes technical severity. OWASP AIVSS adds the agentic effect on qualifying paths. Relay points order local work. They have different scales and interpretations.

## 1. Freeze the evidence

Record the assessment timestamp with UTC offset, the assessor, component versions and evidence references. Keep raw logs in an approved evidence store. Supply only sanitized descriptions. Each finding addresses one deployment. Attach any number of relevant systems through separate deployment records. Split conventional and agentic behavior into separate findings. List controls as alternatives only when each would address every path for the finding.

A path has one CVSS v4.0 vector. For agentic paths, confirm both scope conditions, record runtime identity and map [exploit maturity](cvss.md) before scoring. Relay checks consistency between the evidence rung and explicit E. An attested KEV listing also applies across deployments of the same CVE. Resolve conflicting dates or rungs before export. A missing snapshot stays unknown. A conventional path preserves the supplied vector even if KEV changes its local priority.

The importer joins [local catalog and forecast snapshots](feeds.md) by exact CVE. With [a collected catalog](collection.md), publisher notices appear as supporting records. Only the validated official snapshots participate in KEV and EPSS lookups. The same rule covers [a local advisory file](integrate.md). An issuer CVSS rating or a custom status never replaces an assessed vector. Snapshot dates and byte digests are included in JSON. An assessment with later snapshots gets a warning. For historical replay, use information available at the cutoff. EPSS is displayed as context only.

## 2. Compute severity

Use the [CVSS procedure](cvss.md) for each path, preserving both the mandatory Base score and full assessed score. For a qualifying agent, apply [OWASP AIVSS v1.0](aivss.md) to the full score and five separate metrics. The report keeps the vector, class, uplift ordinal U and all uncertainty flags. Any X requires a reassessment date. Human review must resolve ambiguous evidence.

Rank paths by descending AIVSS maximum for agentic findings or descending full CVSS for conventional findings. Break ties by higher full CVSS and then ascending path ID. Keep all equally severe IDs. This avoids combining metrics from different paths. Each finding contributes to the planner only once.

## 3. Apply deployment policy

The [default policy](../src/relay/default.json) expresses multipliers in whole percentages from 25 to 200. Change its version when editing. Supply the full file via `--policy`. Each report records the exact policy and its SHA-256 digest.

| Dimension | Default multipliers | Question for the assessor |
| --- | --- | --- |
| Reach | Internet-facing 1.20, internal-only 1.00, isolated 0.80 | From which network can the deployment be reached? |
| Access | None 1.00, authenticated 0.90, privileged 0.80, physical 0.75 | Which prerequisite best describes the exposed operation? |
| Impact | Standard 1.00, essential 1.15, safety 1.40 | What operational consequence has the owner documented? |

`points = round_half_up(10 × severity × reach × access × impact, 1)`

Compute using integers and round once. The scale is uncapped. P0 starts at 90, P1 at 70, P2 at 40 and P3 covers lower values. With `expedite_kev` enabled, any KEV listing forces P0 and leaves points unchanged. The queue sorts by band, descending points, descending severity and ascending finding ID. Missing EPSS and missing KEV data never reduce the score.

These dimensions model the deployment, while CVSS AV and PR describe the path. They can overlap. Exposure may be counted twice when the CVSS assessment already reflects deployment controls. Set a factor to 100 to neutralize it. Domain carries no automatic multiplier. Confirm that authentication actually constrains the operation. Record a bypassed prerequisite as none. The preview changes local weights only. Reassess CVSS and agentic evidence after real changes.

### Worked decision

For R-01 the retained path has CVSS-B 6.9 and E:P gives CVSS-BT 5.5. LC:I and CP:C establish A2. ES:M with RH:N gives U 8. The Medium/A2 lookup yields 8.9. The draft path yields 5.5 on AIVSS. Retained leads.

`8.9 × 10 × 1.00 × 0.90 × 1.40 = 112.14 → 112.1 points (P0)`

R-02 is a conventional internet-facing gateway. Its CVSS-B 8.7 gives 104.4 points. It also has a synthetic KEV entry. In the isolated, privileged preview R-01 falls to 79.7 points (P1). The gateway remains P0. This changes the decision without modifying either standard.

## 4. Fit a window

The planner enumerates subsets of up to 16 candidate controls with integer effort costs and returns one solution for each budget from 0 to 20. A bit mask records the union of findings. Adding a control that covers no new finding can only waste effort, so the search skips that branch. A bit-sliced integer sum aggregates points over the union.

Maximize covered P0 count first, then total covered points, then number of findings. Prefer lower effort, then lexicographically earlier sorted control IDs. All tie breaks are deterministic. At five units C03 and C06 cover R-01, R-02 and R-04, totaling 280.4 points including two P0s. At two units C03 alone covers a P0. A larger budget can replace an earlier choice. Points covered need not increase when a different plan covers more P0s.

This is a scheduling aid. Effort units are relative. A dependency chain must be represented as one combined control. The model has no partial effectiveness, concurrency, mandatory outage, conflicting controls or residual-risk estimates. It assumes each listed alternative can address the entire finding if verified. Review independent safety obligations, dependencies, rollback and operating constraints before accepting any plan.

## 5. Verify and interpret

The [tests](../tests) exercise FIRST and OWASP examples, class uncertainty, invalid data, feed boundaries, whole-report consistency and comparison against an independent exhaustive planner. The [browser check](../tools/check_browser.py) replays the triage, path and plan decisions, the exports, keyboard focus and return navigation, then checks the layout from 320 to 1440 pixels with the network off. The standalone HTML exports the full embedded scope even after a visual filter. SARIF 2.1.0 has one result per deployment finding, no invented source lines, and uses properties for the evidence. Consumers that require code locations may need an adapter.

## ASSUMPTIONS

- The intended reviewer understands AI or operational risk and benefits from a reproducible, offline handoff. The fictional scenario describes no real deployment, equipment access or past incident.
- A trusted assessor supplies applicability and evidence. A control owner verifies the recommendation. Default policy values are illustrative and uncalibrated.
- The first release prioritizes a bounded work package. Partition larger programs deliberately. A plan per partition may miss shared controls.

## Recommendations for review

1. Validate the priority bands against adjudicated decisions, especially disagreements between the safety owner and the enterprise queue.
2. Check whether one access prerequisite per deployment represents the intended estate. Consider per-path access for shared gateways.
3. Use [the paired comparison](evaluation.md) after two assessors code LC, CP, AP, RH and ES independently. Publish disagreements by metric before expanding automation.
4. Decide whether to add licensed advisory adapters or a validated SSVC/BOD track after the evidence model has been tested on sanctioned records.

## What the cold-store example demonstrates

Relay combines configurable advisory collection with offline decision support for AI and cyber-physical security teams. It traces individual findings from CVSS and OWASP AIVSS evidence through local exposure policy to a constrained maintenance plan. Its synthetic cold-storage demonstration shows how persistent agent memory changes a priority, where missing evidence matters and which fixes fit a five-unit window.
