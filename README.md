# Relay

**Which two changes should fit into the next maintenance window?**

Relay ranks assessed vulnerabilities in AI agents, enterprise software and industrial devices, shows the evidence behind each one and plans what fits. Bring an advisory file you already have, see which deployments it relates to and hand the result to your own tools. It runs offline.

[**Try the example**](https://muneebz.github.io/relay-risk/) · [**Integrate Relay**](docs/integrate.md) · [Real KEV records](https://muneebz.github.io/relay-risk/inbox.html) · [Scoring](docs/methodology.md) · [Evaluation](docs/evaluation.md)

[![A finding in Relay. Three numbered steps hang level on a solid strand of yarn, with a proposed control marked on the second link. A dashed strand then drops below a rule to a fourth step, a possible delayed safety check. The question that would settle it sits beside the drop.](docs/queue.png)](https://muneebz.github.io/relay-risk/#findings/R-01)

## Ninety seconds with the example

A fictional cold store has nine findings and five units of maintenance effort. An internal dispatch agent can carry an old instruction into the next shift. A public supplier gateway can return another tenant's records. Which goes first?

1. **Open R-01.** The agent ranks higher, at 112.1 points against 104.4. The gateway is easier to reach. The agent can affect safety, and that weighs more.
2. **Follow the yarn from step 1.** It runs level while the assessment supports it. At the last link it drops below a rule, where the page asks what would settle it. The orange bar shows where a proposed control would act. Hide it and the assessment stays the same.
3. **Open Plan.** Five units would cover both urgent findings. At two, R-01 drops out. The page names the dropped work, its owner and the check it would need.
4. **Open R-04.** Two ratings have no evidence, so Relay shows a range, uses the upper end and leaves a gap where the last link would be.

The cold store and its advisories are invented. The [KEV page](docs/inbox.html) holds 30 real entries from CISA's 23 December 2026 catalogue, captured the next day. The two are never joined, and neither page refreshes itself.

## Quickstart

You need Python 3.11 or later and [uv](https://docs.astral.sh/uv/). To look around without installing, open [docs/index.html](docs/index.html) from a clone.

```sh
git clone https://github.com/MuneebZ/relay-risk.git && cd relay-risk
uv sync --locked
uv run relay assess examples/site.json --kev examples/kev.json --epss examples/epss.csv
uv run relay assess examples/site.json --feed-config examples/feeds.toml \
  --feed-file team examples/team.json --format html -o review.html
```

The second command links a local advisory file by exact CVE. It needs no URL, key, database or network. [Integrate Relay](docs/integrate.md) covers mapping your own export, the JSON contract and a small consumer to copy.

| Task | Options for `relay assess INVENTORY` |
| --- | --- |
| Link your own advisories | `--feed-config FILE --feed-file NAME FILE` |
| Add official snapshots | `--kev FILE`, `--epss FILE` in these [formats](docs/feeds.md) |
| Narrow the scope | `--domain`, `--reach`, `--access`, `--band`, `--agentic`, `--kev-only` |
| Tune the plan | `--budget 0` to `20`, `--policy FILE` |
| Choose the output | `--format text\|json\|sarif\|html`, `--out NEW_FILE` |
| Gate a pipeline | `--fail-on P1` exits 1 for P0 or P1 in scope, after writing the report |

Repeat a filter to widen it. Different filters narrow each other. Exit 0 means a report was written and 2 means the input was rejected. An empty scope passes any threshold, so check the scope separately. Filters on the command line change the plan. Filters on the page don't.

## Assess your own site

Copy [site.json](examples/site.json) to a private directory. Use one asset per deployment, one finding per vulnerability on that asset and one path per scenario. Give each finding an owner, a consequence and at least one control that would address all of it. Conventional paths use [CVSS v4.0](docs/cvss.md). Agentic paths also need evidence for [five AIVSS metrics](docs/aivss.md). Mark what you don't know as X with a review date. You can also [declare the steps of a path](docs/exposure.md#declare-the-steps-of-a-path). `relay validate` checks every reference, and `relay schema inventory` prints the [schema](schemas/inventory.schema.json).

Relay can also [collect advisories](docs/collection.md) from public and [private feeds](docs/custom-feeds.md) when you run `relay collect`. Nothing here runs it for you.

## What it won't do

Relay works from assessments that people supply. It doesn't scan, match products by name, touch equipment, open tickets or approve a change. Points are a local policy choice. Coverage in a plan assumes a control works and passes its check. Reports contain your inventory and evidence, so keep them private. Read the [security guidance](SECURITY.md) before you automate anything and the [method's limits](docs/methodology.md) before you rely on a rank.

## Development

```sh
uv run ruff check . && uv run ruff format --check . && uv run pytest -q
uv run python tools/build_demo.py && uv run python tools/build_inbox.py
uv run python tools/draw_patterns.py
uv run --with playwright python tools/check_browser.py
```

Edit the sources in `src/relay/ui`, never the built pages in `docs`. The browser check needs Chromium, from `uv run --with playwright playwright install chromium` or a path in `CHROME`. See the [design notes](DESIGN.md), the [file map](docs/tree.md), the [test audit](docs/validation.md), the [backlog](docs/backlog.md) and the [changelog](CHANGELOG.md).

## Licences and credits

[MIT](LICENSE) for the project's code. The embedded fonts are under the [SIL Open Font License](src/relay/ui/fonts/OFL.txt). CVSS is a FIRST standard and OWASP publishes AIVSS. Both keep their own terms, and neither endorses this project.

This product uses data from the NVD API but is not endorsed or certified by the NVD. EPSS is by FIRST and Empirical Security. The [GitHub Advisory Database](https://github.com/github/advisory-database) is under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Other feeds keep their [publishers' terms](docs/intelligence.md).
