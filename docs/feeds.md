# Offline advisory snapshots

This page covers `--kev` and `--epss`, which read files you already have. To fetch advisories into a private catalogue, see the [collector runbook](collection.md).

Relay joins **analyst-confirmed CVE identifiers** to two local files. The loader
opens no network connections. Use a trusted workstation to acquire the files
and transfer approved snapshots into the assessment environment. Keep local
copies under `private/`, which Git ignores by default.

| Source | What it establishes | Accepted file |
| --- | --- | --- |
| [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | CISA has recorded exploitation of a listed CVE in the wild. | [Catalogue JSON from CISA’s mirror](https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json) |
| [FIRST EPSS](https://www.first.org/epss/data) | Estimated chance of observing exploitation of a CVE in the wild over the next 30 days, from the snapshot date. | [Daily CSV.gz](https://epss.empiricalsecurity.com/epss_scores-current.csv.gz) or the same CSV decompressed |

The [FIRST FAQ](https://www.first.org/epss/faq) explains the distinction between
probability and percentile. The percentile ranks a forecast against the rest of the
scored CVE population. Neither field measures the probability of a compromise at
a particular site. EPSS is maintained by the FIRST EPSS SIG and calculated by
Empirical Security.

## Reproduce a lookup

The [KEV](../examples/kev.json) and [EPSS](../examples/epss.csv) fixtures use
fictional identifiers and values. Try the example from the project root after
installation.

```python
from pathlib import Path
from relay.feeds import load_feeds

feeds = load_feeds(kev=Path("examples/kev.json"), epss=Path("examples/epss.csv"))
print(feeds.metadata)
print(feeds.lookup("CVE-2099-1001"))
```

```json
{
  "kev": true,
  "kev_added": "2026-11-28",
  "epss": 0.032,
  "epss_percentile": 0.883
}
```

A modest forecast and a record of exploitation can both be true, as in this
synthetic finding. A 3.2% forecast at the 88.3rd percentile says nothing
about whether the affected system has already been compromised.

- A KEV miss is `false` only when the finding has a CVE and a catalogue was loaded.
  A miss means the identifier was absent from that particular catalogue.
- A missing identifier, missing file option or unavailable forecast produces
  `null` for the affected fields. A reported EPSS value of `0` stays zero.
- A matching ID alone cannot establish product version, configuration, local
  reachability or applicable regulatory deadlines. Confirm these separately.
  The importer neither matches names nor imports third-party instructions.

## Reproduce a decision

Preserve the exact file bytes alongside the assessed inventory and policy.
For each supplied feed, `metadata` records the source date, model or catalogue
version, row count and SHA-256 of the input file, including the gzip wrapper
when present. Recompressing a file may change its digest. A digest detects
changes against a trusted reference. It cannot authenticate a publisher or
prove a snapshot is complete. Check freshness before each assessment. For
historical work use the [CISA version history](https://github.com/cisagov/kev-data)
and [daily EPSS archive](https://github.com/empiricalsec/epss_scores) to select
snapshots available at the time.

## Import boundaries

- IDs follow the [CISA schema](https://github.com/cisagov/kev-data/blob/develop/known_exploited_vulnerabilities_schema.json).
  The loader requires uppercase `CVE-`, a four-digit year, a hyphen and 4–19
  ASCII digits. Whitespace, partial matches and duplicate IDs fail validation.
- KEV accepts a nonempty UTF-8 JSON catalogue up to 8 MiB. It checks the count,
  release metadata, required row fields and dates. Duplicate JSON keys fail
  validation. Optional fields are ignored. An entry added after the catalogue
  release date is inconsistent.
- EPSS accepts ASCII CSV with a `#model_version:…,score_date:…` comment, the
  header `cve,epss,percentile` and at least one observation. Both numeric fields
  must be in [0, 1]. Small values may use scientific notation. Early archives
  without this metadata are unsupported. Gzip is detected from the bytes.
  The input and expanded data each have a 32 MiB limit, with at most 800,000
  observations and 256 bytes per physical line.
- Supply local regular files. Any invalid snapshot aborts the import. The
  reader retains in-memory indexes, so runtime memory exceeds the file sizes.
  Treat input directories as trusted and use resource limits for unattended runs.
