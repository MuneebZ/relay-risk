# CVSS v4.0 and evidence

A single path has two useful numbers. **Base** is technical severity alone.
**Score** also uses the assessed Threat and Environmental groups. The second
number enters [AIVSS](aivss.md) when the path is agentic. Both calculations
use the [Python cvss library](https://pypi.org/project/cvss/3.6/) with the
[FIRST v4.0 rules](https://www.first.org/cvss/v4.0/specification-document).
Local queue weights never change these numbers.

## Read the vector

Use the exact `CVSS:4.0` prefix, capitalization and order in FIRST Table 23.
Include each Base metric once. Supply optional metrics in order or omit them.
The parser rejects duplicates, typos, reordered fields and earlier CVSS versions.
The returned vector preserves explicit `X` for audit.

| Group | Metrics | Meaning |
| --- | --- | --- |
| Base | AV, AC, AT, PR, UI | Entry point, complexity, prerequisites, privileges and human interaction |
| Base | VC, VI, VA | Confidentiality, integrity and availability loss on the vulnerable system |
| Base | SC, SI, SA | Loss on a subsequent system across the defined boundary |
| Threat | E | Exploit maturity at assessment time |
| Environmental | CR, IR, AR | Local importance of each vulnerable-system impact |
| Environmental | MAV, MAC, MAT, MPR, MUI, MVC, MVI, MVA, MSC, MSI, MSA | Deployment-specific overrides in Base order |
| Supplemental | S, AU, R, V, RE, U | Context only, including safety and provider urgency |

Start the label at `CVSS-B`, append `T` for a defined E, then append `E`
for any defined Environmental metric. A group containing only omitted or
`X` values does not extend the label. Supplemental values never change it.
CVSS provider urgency `U` and the AIVSS uplift indicator have separate meanings.

## Establish exploit maturity

For agentic assessments, identify the strongest supported evidence for the
specific path under [OWASP AIVSS v1.0 §7.1](https://aivss.owasp.org/assets/OWASP-AIVSS-v1.0.pdf#page=42).
Use one basis, reading down the table. The scorer inserts a missing E in the
correct position. A conflicting E, including an explicit `E:X`, fails validation.

| Rung | Basis | E | Evidence to record |
| --- | --- | --- | --- |
| 1 | `kev` | A | The CVE appears in CISA KEV. Record its addition date and the catalogue check date. |
| 2 | `reported` | A | Credible attempted or successful exploitation, including CISA Vulnrichment active or relevant production observations |
| 2 | `simplified` | A | A public or private solution makes exploitation easier. |
| 3 | `public_poc` | P | Public demonstration code exists and no stronger rung applies. |
| 4 | `checked_none` | U | A completed investigation found no affirmative evidence. |
| 5 | `unresolved` | X | Intelligence could not be resolved. Explain the gap. FIRST scores this like A. |

The analyst selects the basis. The function maps it to E and checks consistency.
It cannot verify a narrative or infer a completed review from a missing KEV match.
Cite a dated source and state which version, configuration and input channel
make the evidence applicable. A Vulnrichment `poc` label or a private exercise
alone cannot establish `public_poc`. For a reward-hacking path, apply the
[§5.3 episode rules](https://aivss.owasp.org/assets/OWASP-AIVSS-v1.0.pdf#page=26)
before selecting the corresponding basis.

## Reproduce the difference

In the [OWASP §8.2 teaching case](https://aivss.owasp.org/assets/OWASP-AIVSS-v1.0.pdf#page=49),
changing the assumed evidence changes the lookup row even though Base stays
fixed. These are alternative assumptions for a synthetic assessment.

```python
from relay.cvss4 import evaluate, resolve_e

path = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:L/VA:N/SC:N/SI:L/SA:N"
for basis in ("public_poc", "reported"):
    result = evaluate(resolve_e(path, basis))
    print(basis, result["base"], result["nomenclature"], result["score"])
```

| Basis | CVSS-B | CVSS-BT | AIVSS for effect A2 |
| --- | ---: | ---: | ---: |
| `public_poc` | 5.3 | 2.1 | 7.1 |
| `reported` | 5.3 | 5.3 | 8.9 |

For a physical system, document the consequence before assigning safety.
In the [FIRST insulin pump example](https://www.first.org/cvss/v4.0/examples),
`S:P` leaves CVSS-B at 8.6. Adding `MSI:S` establishes environmental safety
impact and yields CVSS-BE 9.7. A domain label alone cannot justify that change.
Likewise, an internal service may receive network-sourced content, so assess
`AV` from the path separately from inventory exposure.

[Regression tests](../tests/test_cvss4.py) exercise these examples, the FIRST
elevator vector, E conflicts, zero environmental impact, and all ten OWASP
Table 15 CVSS and agentic pairs. Recheck these fixtures when updating the
scoring dependency. They show that the numbers can be reproduced. Assessor judgement
and full conformance to the standards need separate review.
