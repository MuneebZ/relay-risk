# Repository map

```text
relay-risk/
├── .github/
│   └── workflows/
│       └── ci.yml
├── .gitignore
├── CHANGELOG.md
├── DESIGN.md
├── LICENSE
├── README.md
├── SECURITY.md
├── docs/
│   ├── .nojekyll
│   ├── aivss.md
│   ├── backlog.md
│   ├── checks/
│   │   ├── after.json
│   │   ├── before.json
│   │   ├── joins.json
│   │   ├── pages.json
│   │   ├── probes.json
│   │   ├── runtime.json
│   │   └── sensitivity.json
│   ├── collection.md
│   ├── custom-feeds.md
│   ├── cvss.md
│   ├── evaluation.md
│   ├── exposure.md
│   ├── feeds.md
│   ├── inbox.html
│   ├── index.html
│   ├── integrate.md
│   ├── intelligence.md
│   ├── methodology.md
│   ├── patterns/
│   │   ├── fleet.svg
│   │   ├── release.svg
│   │   ├── schedule.svg
│   │   └── support.svg
│   ├── queue.png
│   ├── tree.md
│   └── validation.md
├── examples/
│   ├── consume.py
│   ├── desk.json
│   ├── epss.csv
│   ├── feeds.toml
│   ├── inbox.json
│   ├── kev.json
│   ├── monitor.toml
│   ├── public.toml
│   ├── site.json
│   └── team.json
├── pyproject.toml
├── schemas/
│   ├── feeds.schema.json
│   ├── inventory.schema.json
│   ├── notice.schema.json
│   ├── policy.schema.json
│   └── report.schema.json
├── src/
│   └── relay/
│       ├── __init__.py
│       ├── __main__.py
│       ├── aivss.py
│       ├── cli.py
│       ├── collect/
│       │   ├── __init__.py
│       │   ├── commands.py
│       │   ├── custom.py
│       │   ├── http.py
│       │   ├── join.py
│       │   ├── local.py
│       │   ├── sources.py
│       │   ├── store.py
│       │   └── viewer.py
│       ├── contract.py
│       ├── cvss4.py
│       ├── default.json
│       ├── engine.py
│       ├── feeds.py
│       ├── models.py
│       ├── planner.py
│       ├── report.py
│       ├── review.py
│       └── ui/
│           ├── app.js
│           ├── common.js
│           ├── fonts/
│           │   ├── OFL.txt
│           │   ├── geist.woff2
│           │   ├── jetbrains-mono.woff2
│           │   └── plus-jakarta-sans.woff2
│           ├── inbox.html
│           ├── inbox.js
│           ├── index.html
│           ├── mark.svg
│           └── style.css
├── tests/
│   ├── test_aivss.py
│   ├── test_cli.py
│   ├── test_collect.py
│   ├── test_custom.py
│   ├── test_cvss4.py
│   ├── test_decisions.py
│   ├── test_docs.py
│   ├── test_feeds.py
│   ├── test_import.py
│   ├── test_integration.py
│   ├── test_models.py
│   ├── test_planner.py
│   └── test_review.py
├── tools/
│   ├── bench_catalog.py
│   ├── bench_pages.py
│   ├── build_demo.py
│   ├── build_inbox.py
│   ├── check_browser.py
│   ├── draw_patterns.py
│   ├── grade_joins.py
│   ├── probe_tests.py
│   └── review_demo.py
└── uv.lock
```

The workbench uses synthetic fixtures. The inbox uses a frozen CISA KEV export. Edit the source files in src/relay/ui and regenerate as described in the [README](../README.md).
