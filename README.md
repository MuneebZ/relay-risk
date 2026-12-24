# Relay

**Which two changes should fit into the next maintenance window?**

Relay turns assessed vulnerabilities in AI agents, enterprise software and industrial devices into a traceable remediation plan. Choose your public and private advisory feeds, collect on a connected host, then run every assessment offline. Each decision links back to the deployment, technical scores, evidence, owner and verification step.

[**Try the workbench**](https://muneebz.github.io/relay-risk/) · [Advisory inbox](https://muneebz.github.io/relay-risk/inbox.html) · [Bring your own feed](docs/custom-feeds.md) · [Scoring](docs/methodology.md) · [Evaluation](docs/evaluation.md) · [File tree](docs/tree.md)

Both demos are static. The workbench uses a fictional cold store. The [inbox](docs/inbox.html) shows 30 real entries from CISA's 23 December 2026 KEV catalogue, captured on 24 December. Search for `CatDV` and expand a record to see its listing date and source. Neither page refreshes data or needs a running collector.

[![Relay showing an internal dispatch agent ranked ahead of a public supplier gateway](docs/queue.png)](https://muneebz.github.io/relay-risk/)

## A 90-second walkthrough

A fictional cold store has nine findings and five effort units. Its internal dispatch agent can carry a stale instruction into the next shift. A public supplier gateway can return another tenant’s records. Which goes first?

1. Open **R-01**. The retained instruction scores 5.5 on CVSS-BT and 8.9 on OWASP AIVSS 1.0. Local safety weighting raises it to 112.1 priority points. Expand **What if access changes?** to isolate the deployment assumption.
2. Filter to **IT** and **Review**. R-04 is missing downstream and reward evidence. The AIVSS range is 5.5–7.1. The queue uses the upper bound until someone resolves it.
3. Open **Window planner**. At five units, patching the gateway and restricting assistant tools covers both P0 findings and one other finding. At two units, the choice changes. Check what stays outside the window.

The planner uses every finding in the exported file. Dashboard filters only change the queue. Generate a scoped file with the CLI for a domain-specific plan.

## Quickstart

Use Python 3.11+ and [uv](https://docs.astral.sh/uv/). Installation needs package access. Assessment makes no network requests. To explore without installing, open [the standalone report](docs/index.html) in a browser after cloning.

```sh
git clone https://github.com/MuneebZ/relay-risk.git
cd relay-risk
uv sync --locked
uv run relay validate examples/site.json
uv run relay assess examples/site.json --kev examples/kev.json --epss examples/epss.csv
uv run relay assess examples/site.json --domain OT --access authenticated
uv run relay assess examples/site.json --reach internet-facing --format json
uv run relay assess examples/site.json --budget 5 --format html -o review.html
```

Alternatively, install with `python -m pip install .` in an isolated environment and run `relay` directly. Add both example feed flags to reproduce the dashboard exactly. The workbench inventory and its matching KEV and EPSS fixtures are fictional. Keep them separate from the [public inbox export](examples/inbox.json).

| Task | Options for `relay assess INVENTORY` |
| --- | --- |
| Select deployments | `--domain IT`, `--domain OT`, `--domain IoT` |
| Separate reach from access | `--reach internet-facing\|internal-only\|isolated`, `--access none\|authenticated\|privileged\|physical` |
| Narrow the queue | `--agentic`, `--kev-only`, `--band P0` through `P3` |
| Choose evidence | `--kev FILE`, `--epss FILE` for local [snapshot formats](docs/feeds.md) |
| Tune the plan | `--policy FILE`, `--budget 0` through `20` |
| Export | `--format text\|json\|sarif\|html`, `--out NEW_FILE` |
| Set an automation threshold | `--fail-on P1` exits 1 for P0 or P1 in scope, after writing output |

Repeat one filter to include alternatives. Different filters intersect. Validation covers the whole input before filtering. Exit 0 means success and 2 indicates usage, input or file errors. An empty filtered result can pass a threshold. Check the scope separately in automation.

## Optional one-off collection

Skip this section to use the static examples. Only an explicit `relay collect` polls external services. The default uses GitHub REST, NVD, CISA ICS, CISA alerts, KEV and FIRST EPSS without requiring a key. Add a vendor with `--include`, replace the selection with repeated `--only` flags or load a complete [profile](examples/monitor.toml). Review [feed terms](docs/intelligence.md) before enabling vendors.

```sh
uv run relay collect --summary
uv run relay inbox --source ics --limit 10
uv run relay inbox --format html -o private/advisories.html
uv run relay assess examples/site.json --intel private/relay.sqlite3
```

Each command above runs once. The repository has no scheduled collector. Incomplete collection exits 3. Check the failed sources even if the offline inbox opens successfully. Each failed source retains its last complete data and checkpoint. See [snapshot provenance, recovery and retention](docs/collection.md).

### Add a feed without changing Relay

Map a team's JSON API or RSS channel in TOML. Test a sanitized response offline, then bind endpoint and credentials through the collector environment. Each source can have its own key, header name, spacing and pagination. A profile can use only your feeds.

```sh
uv run relay preview-feed team examples/team.json --config examples/feeds.toml
uv run relay collect --config examples/monitor.toml --check-config
```

The [integration guide](docs/custom-feeds.md) includes a no-key Red Hat and CISA trial, a bearer-token example, a custom header example and the Python adapter contract for other APIs. Keep credentials, customer data and reports out of the repository. The collector never needs your inventory.

## Bring a finding

Copy [site.json](examples/site.json) into a private working directory. Set `synthetic` to false only for a real assessment. Use one asset per deployment, a finding per vulnerability on that asset, and a separate path for each coherent scenario. Assign an owner, a consequence and at least one mitigation that addresses the whole finding. See the [inventory schema](schemas/inventory.schema.json) and [policy schema](schemas/policy.schema.json) or run `relay schema inventory` and `relay schema policy`.

A conventional component uses [CVSS v4.0](docs/cvss.md). An agentic path also requires explicit evidence for goal pursuit, action selection, deployment context, exploit maturity and [five AIVSS metrics](docs/aivss.md). Record unknowns with a review date. A model file or prediction API alone does not establish agentic behavior.

## Architecture

```mermaid
flowchart LR
  A[Inventory JSON] --> V[Validate and resolve IDs]
  T[Selected APIs and feeds] --> D[(Private catalog)]
  D --> B[Advisory inbox]
  B -->|Owner verifies applicability| A
  D --> J[Exact CVE join]
  S[Local KEV and EPSS snapshots] --> J
  V --> J
  J --> C[CVSS v4.0 per path]
  C -->|Agentic| I[AIVSS 1.0 tables]
  C -->|Conventional| R[Finding rollup]
  I --> R
  P[Versioned policy] --> Q[Local priority]
  R --> Q
  Q --> F[Query and sort]
  F --> M[Window planner]
  M --> O[Text / JSON / SARIF / HTML]
```

Python keeps the CLI and customer adapters portable. SQLite commits each complete source window locally. [Runtime measurements](docs/evaluation.md) explain why reading only the needed forecasts reduced memory. Pydantic drives validation and schema generation. The pinned CVSS library handles FIRST scoring. The planner uses exact set coverage within a deliberately small change window. The HTML report embeds the results, scripts and styles so a reviewer needs only a browser. Assessment needs no server, API key or inference service.

## Test the tests

The first 232 tests passed while four deliberate errors still escaped detection. [Replay the 13-defect experiment](docs/validation.md) to see why the exact priority cutoffs and KEV dates needed their own assertions.

A second experiment asks whether **a different score changes the work**. Across 41 accepted single-label substitutions, four changed the top-three order. A different four changed the control set at budget 12. [Replay the sensitivity study](docs/evaluation.md) or run `relay compare` on two codings of the same evidence.

## Trust boundaries

Relay consumes assessments supplied by a human or an upstream system. It performs no discovery, vulnerability matching by product name, interaction with plant equipment or automatic fixes. The AIVSS implementation covers numeric scoring and selected evidence checks. It makes no certification or complete conformance claim. Local points are a policy choice. A low rank cannot authorize a release or a safety decision.

See the [four exposure maps](docs/exposure.md) for conceptual review paths. Real reports contain sensitive inventory, evidence and configuration. Keep them outside the public tree. See [security guidance](SECURITY.md) before automation. See [validation and limitations](docs/methodology.md) for assumptions, score boundaries and a portfolio summary.

## ASSUMPTIONS

A connected collector can be separated from a trusted assessment workstation. Asset owners supply authorized evidence, verify applicability and decide whether changes are safe. The fictional estate illustrates an AI and industrial security review. No production use or employer is implied. See [remaining questions and recommendations](docs/backlog.md).

## Development

```sh
uv sync --locked
uv run ruff check .
uv run ruff format --check .
uv run pytest -q
uv run python tools/build_inbox.py
uv run python tools/review_demo.py > docs/checks/sensitivity.json
uv run relay assess examples/site.json --kev examples/kev.json --epss examples/epss.csv --format html > docs/index.html
```

Regenerate the HTML after UI changes, then rerun the tests. The inbox builder verifies the pinned public export offline. It never opens a private store. For optional browser checks, run `uv run --with playwright playwright install chromium` and `uv run --with playwright python tools/check_browser.py`. See the [changelog](CHANGELOG.md).

[MIT license](LICENSE) for original project code. CVSS is a FIRST standard. OWASP publishes AIVSS. Both remain subject to their respective terms. This independent project has no implied endorsement.

This product uses data from the NVD API but is not endorsed or certified by the NVD. Credit FIRST and Empirical Security for EPSS. The [GitHub Advisory Database](https://github.com/github/advisory-database) is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Other feed data remains subject to its publishers’ terms.
