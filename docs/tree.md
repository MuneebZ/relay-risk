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
│   ├── checks/
│   │   ├── after.json
│   │   └── before.json
│   ├── cvss.md
│   ├── feeds.md
│   ├── index.html
│   ├── methodology.md
│   ├── queue.png
│   ├── tree.md
│   └── validation.md
├── examples/
│   ├── epss.csv
│   ├── kev.json
│   └── site.json
├── pyproject.toml
├── schemas/
│   ├── inventory.schema.json
│   └── policy.schema.json
├── src/
│   └── relay/
│       ├── __init__.py
│       ├── __main__.py
│       ├── aivss.py
│       ├── cli.py
│       ├── cvss4.py
│       ├── default.json
│       ├── engine.py
│       ├── feeds.py
│       ├── models.py
│       ├── planner.py
│       ├── report.py
│       └── ui/
│           ├── app.js
│           ├── index.html
│           └── style.css
├── tests/
│   ├── test_aivss.py
│   ├── test_cli.py
│   ├── test_cvss4.py
│   ├── test_feeds.py
│   ├── test_integration.py
│   ├── test_models.py
│   └── test_planner.py
├── tools/
│   ├── check_browser.py
│   └── probe_tests.py
└── uv.lock
```

The HTML in docs is generated from the synthetic examples. Edit the source files in src/relay/ui and regenerate as described in the [README](../README.md).
