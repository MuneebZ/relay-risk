# Repository map

```text
relay-risk/
├── .github/
│   └── workflows/
│       └── ci.yml
├── .gitignore
├── CHANGELOG.md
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
│   ├── intelligence.md
│   ├── methodology.md
│   ├── queue.png
│   ├── tree.md
│   └── validation.md
├── examples/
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
│   └── policy.schema.json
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
│       │   ├── sources.py
│       │   ├── store.py
│       │   └── viewer.py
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
│           ├── inbox.html
│           ├── inbox.js
│           ├── index.html
│           └── style.css
├── tests/
│   ├── test_aivss.py
│   ├── test_cli.py
│   ├── test_collect.py
│   ├── test_custom.py
│   ├── test_cvss4.py
│   ├── test_feeds.py
│   ├── test_integration.py
│   ├── test_models.py
│   ├── test_planner.py
│   └── test_review.py
├── tools/
│   ├── bench_catalog.py
│   ├── build_inbox.py
│   ├── check_browser.py
│   ├── probe_tests.py
│   └── review_demo.py
└── uv.lock
```

The workbench uses synthetic fixtures. The inbox uses a frozen CISA KEV export. Edit the source files in src/relay/ui and regenerate as described in the [README](../README.md).
