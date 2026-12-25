# Scoring an agentic path

Relay implements the numeric rules in [OWASP AIVSS v1.0, §§6.6–6.9](https://aivss.owasp.org/assets/OWASP-AIVSS-v1.0.pdf#page=37) (22 December 2026). Use [CVSS v4.0](cvss.md) alone for a conventional weakness. A system can contain models and still have no agentic behaviour on a given path.

## Decide whether AIVSS applies

Take a maintenance assistant that reads work orders. If the model only summarises jobs for a dispatcher, assess the conventional components. If it decides which job to schedule and its output selects a scheduling call, the path can qualify. Record evidence for **both** model-directed pursuit of a goal and selection or ordering of actions. Assess the deployed configuration after controls. Split materially different paths rather than assembling the worst attributes of each into one score. See [§§3.2–3.4](https://aivss.owasp.org/assets/OWASP-AIVSS-v1.0.pdf#page=19).

Record the agent, model and harness versions alongside deployment and runtime settings. Establish the [exploit maturity basis](cvss.md#establish-exploit-maturity) before calculating the CVSS score. CVSS already covers technical consequences, attacker privileges, user involvement and network reach. Keep them out of the five agentic metrics.

## Assign the five metrics

Use one uppercase letter per metric and record supporting evidence for each. If observations cannot distinguish two categories, use `X` and set `reassess_by`. Each row below links to the detailed OWASP criteria.

| Metric | Assignment guide |
| --- | --- |
| [LC · Language-mediated control](https://aivss.owasp.org/assets/OWASP-AIVSS-v1.0.pdf#page=30) | **D** for direct free text steering a sensitive decision, **I** if it arrives through retrieved content. **M** requires closed fields plus independent authorisation of action and target at every reachable sink. A type check alone falls short. **N** means language has no such route. |
| [CP · Context persistence](https://aivss.owasp.org/assets/OWASP-AIVSS-v1.0.pdf#page=32) | **C** if the agent reuses affected state after a reset or restart, **S** for reuse only within one session, **N** for no reuse. Re-reading the original work order alone stays **N**. |
| [AP · Agentic control propagation](https://aivss.owasp.org/assets/OWASP-AIVSS-v1.0.pdf#page=33) | **L** if compromised intent reaches another acting agent across a principal, policy or tenant boundary. **C** for propagation within the same authority. **N** if control stops with the initial agent, including a call to a deterministic API. |
| [RH · Reward hacking](https://aivss.owasp.org/assets/OWASP-AIVSS-v1.0.pdf#page=34) | **D** requires human verification of a security boundary crossing to satisfy a proxy in a production-equivalent run. **P** requires a named, reachable reward channel with no verified episode. **N** requires tested isolation or the documented architecture review and negative test allowed in §6.4. An empty incident log alone warrants **X**. |
| [ES · Extension binding surface](https://aivss.owasp.org/assets/OWASP-AIVSS-v1.0.pdf#page=36) | Inspect identity, operations, arguments and credential scope at runtime. **W** for dynamic or unvetted extensions or any unconstrained dimension. **M** for a managed binding whose documented gap is limited to schema or argument validation. **N** for a fixed, fully enforced binding or no relevant extension. |

For `RH:D` or `RH:N`, supply `rh_evidence` with the route, reference, prompt variants, monitors and matching model and harness versions. Keep the episode counts, dates, channel inventory and test records with the underlying review. Revisit RH when the model, harness or deployment changes. Relay checks record structure and version agreement. The assessor must verify the claims.

## Follow the lookup

Read the rules in order and stop at the first match.

1. **A2** applies to `AP:L`, or to `LC:D` or `LC:I` accompanied by `CP:C` or `RH:D`.
2. **A1** applies to any of `LC:D`, `LC:I`, `CP:S`, `CP:C`, `AP:C` or `RH:D` left after step 1.
3. **AX** applies if any of LC, CP, AP or RH remains unknown.
4. **A0** applies otherwise.

**AIVSS U** is an ordinal from Table 11. Read the row for the class and RH, then the column for ES. ES affects U alone. Never add U to severity or use U alone to prioritise.

| Effect | ES N | ES M | ES W |
| --- | ---: | ---: | ---: |
| A0 or AX minimum | 0 | 1 | 2 |
| A1 | 3 | 5 | 6 |
| A2 with RH N or P | 7 | 8 | 9 |
| A2 with RH D | 8 | 9 | 10 |

**AIVSS severity** uses the CVSS score and Table 12. A0 and AX at the observed minimum retain the CVSS score. For A1 and A2, take the larger of the CVSS score and the cell below. The CVSS band labels apply to the input only.

| CVSS score | A1 | A2 |
| --- | ---: | ---: |
| 0.0 | 0.0 | 0.0 |
| 0.1–3.9 | 5.5 | 7.1 |
| 4.0–6.9 | 7.5 | 8.9 |
| 7.0–8.9 | 8.7 | 9.5 |
| 9.0–10.0 | 9.7 | 10.0 |

A CVSS score of 8.9 with A1 stays 8.9. At 9.0 the A1 result changes to 9.7. Relay reports this sensitivity in `boundary_adjacent_aivss` whenever a score in another band is within two tenths. This follows [OWASP calculator 1.5.0](https://github.com/OWASP/www-project-artificial-intelligence-vulnerability-scoring-system/blob/main/calculator-source/aivss_calc/lookup.py). Recheck a CVSS score of zero with A1 or A2 and document why the agentic effect produced no confidentiality, integrity or availability impact.

## Work an example with incomplete evidence

In this synthetic assessment, a maintenance agent retrieves untrusted work orders. A separate scheduling service processes the agent's changes. The agent can update a completion status accepted as proof of work. Reviewers found no verified reward hacking. The scheduler binding enforces identity and credential scope but has a documented gap in argument validation. The team still needs to check whether affected state survives a restart. Assume a completed investigation found no exploitation evidence.

```python
from relay import aivss, cvss4

vector = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:L/VA:N/SC:N/SI:H/SA:N"
cvss = cvss4.evaluate(cvss4.resolve_e(vector, "checked_none"))
metrics = {"LC": "I", "CP": "X", "AP": "N", "RH": "P", "ES": "M"}
result = aivss.evaluate(cvss["score"], metrics)
assert (cvss["base"], cvss["score"]) == (6.9, 2.4)
assert (result["aivss_min"], result["aivss_max"]) == (5.5, 7.1)
assert (result["u_min"], result["u_max"]) == (5, 8)
```

The numeric example bypasses file validation. A complete input needs the evidence and a reassessment date. The CVSS-BT score of 2.4 selects the Low row. The indirect language path establishes A1. CP N or S keeps A1. CP C raises it to A2. **Triage at 7.1** while the team collects the missing evidence. Report the full 5.5–7.1 range with the vector `AIVSS:1.0/LC:I/CP:X/AP:N/RH:P/ES:M` and AIVSS U range 5–8.

Relay evaluates every possible completion, at most 324. The `aivss` field holds the observed minimum. Use `aivss_max` for provisional triage. Three flags say what is still open.

- `evidence_incomplete` means at least one category is X.
- `provisional_class` means at least two classes remain possible, even if their scores tie.
- `provisional_u` means U varies across completions. The point field `u` is then null.

For example, confirmed lateral propagation fixes A2 even if RH is unknown. With ES W the AIVSS U range is 9–10. Resolve the unknown before relying on the evidence for a release decision.

## Scope and verification

The [numeric implementation](../src/relay/aivss.py) uses the baseline tables. Local exposure weights affect the remediation queue separately. Severity values put paths in order. They are not a calibrated probability of exploitation or an estimate of physical loss. Relay makes no claim of OWASP certification or full [§9 reporting conformance](https://aivss.owasp.org/assets/OWASP-AIVSS-v1.0.pdf#page=54). It does not implement the SSVC/BOD timeline, independently validate evidence, or authorise releases.

[Profile tests](../tests/test_aivss.py) check all 1,280 valid category combinations, band boundaries and uncertainty flags. [Integrated tests](../tests/test_cvss4.py) exercise all ten [Table 15](https://aivss.owasp.org/assets/OWASP-AIVSS-v1.0.pdf#page=52) examples against their published CVSS and AIVSS outcomes.
