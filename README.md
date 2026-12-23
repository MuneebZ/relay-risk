# Relay

**Which two changes should fit into the next maintenance window?**

Relay turns assessed vulnerabilities in AI agents, enterprise software and industrial devices into a traceable remediation plan. Collect public advisories on a connected host, then run every assessment offline. Each decision links back to the deployment, technical scores, evidence, owner and verification step.

[**Try the synthetic demo**](https://muneebz.github.io/relay-risk/) · [Scoring method](docs/methodology.md) · [Threat model](SECURITY.md) · [Repository map](docs/tree.md)

[![Relay showing an internal dispatch agent ranked ahead of a public supplier gateway](docs/queue.png)](https://muneebz.github.io/relay-risk/)

## Live advisory collection

Run after installation. Only `collect` polls external services. `inbox` reads the local catalog and `assess` joins it to reviewed findings by CVE. No inventory leaves the workstation.

```sh
uv run relay collect --summary
uv run relay inbox --format html -o advisories.html
uv run relay inbox --source ics --limit 10
uv run relay assess examples/site.json --intel private/relay.sqlite3
```

Use `--only` or `--exclude` repeatedly to select sources and `--every 360` to poll in the foreground. A partial refresh returns 3 and keeps the last successful data. The [synthetic inbox](https://muneebz.github.io/relay-risk/inbox.html) contains fictional data. The [scheduled public monitor](https://github.com/MuneebZ/relay-risk/actions/workflows/collect.yml) shares aggregate health only.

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

Alternatively, install with `python -m pip install .` in an isolated environment and run `relay` directly. Add both example feed flags to reproduce the dashboard exactly. The future-year CVE identifiers and all evidence in the examples are fictional.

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

## Bring a finding

Copy [site.json](examples/site.json) into a private working directory. Set `synthetic` to false only for a real assessment. Use one asset per deployment, a finding per vulnerability on that asset, and a separate path for each coherent scenario. Assign an owner, a consequence and at least one mitigation that addresses the whole finding. See the [inventory schema](schemas/inventory.schema.json) and [policy schema](schemas/policy.schema.json) or run `relay schema inventory` and `relay schema policy`.

A conventional component uses [CVSS v4.0](docs/cvss.md). An agentic path also requires explicit evidence for goal pursuit, action selection, deployment context, exploit maturity and [five AIVSS metrics](docs/aivss.md). Record unknowns with a review date. A model file or prediction API alone does not establish agentic behavior.

## Architecture

```mermaid
flowchart LR
  A[Inventory JSON] --> V[Validate and resolve IDs]
  S[KEV and EPSS snapshots] --> J[Exact CVE join]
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

Python keeps the CLI portable. Pydantic drives validation and schema generation. The pinned CVSS library handles FIRST scoring. The planner uses exact set coverage within a deliberately small change window. The HTML report embeds the results, scripts and styles so a reviewer needs only a browser. No server, API key or inference service is required.

## Test the tests

The first 232 tests passed while four deliberate errors still escaped detection. [Replay the 13-defect experiment](docs/validation.md) to see why the exact priority cutoffs and KEV dates needed their own assertions.

## Trust boundaries

Relay consumes assessments supplied by a human or an upstream system. It performs no discovery, vulnerability matching by product name, interaction with plant equipment or automatic fixes. The AIVSS implementation covers numeric scoring and selected evidence checks. It makes no certification or complete conformance claim. Local points are a policy choice. A low rank cannot authorize a release or a safety decision.

Real reports contain sensitive inventory, evidence and configuration. Keep them outside the public tree. See [security guidance](SECURITY.md) before automation. See [validation and limitations](docs/methodology.md) for assumptions, score boundaries and a portfolio summary.

## Development

```sh
uv sync --locked
uv run ruff check .
uv run ruff format --check .
uv run pytest -q
uv run relay assess examples/site.json --kev examples/kev.json --epss examples/epss.csv --format html > docs/index.html
```

Regenerate the demo after input, scoring or UI changes, then rerun the tests. Use only the public fixtures. For optional browser checks, run `uv run --with playwright playwright install chromium` and `uv run --with playwright python tools/check_browser.py`. See the [changelog](CHANGELOG.md).

[MIT license](LICENSE) for original project code. CVSS is a FIRST standard. OWASP publishes AIVSS. Both remain subject to their respective terms. This independent project has no implied endorsement.
