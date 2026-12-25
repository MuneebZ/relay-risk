# From a feed to a reviewed finding

A new advisory arrives. The service owner needs to know which product versions it mentions, whether anyone has seen it exploited and which maintenance decision it would change. Relay keeps these three questions separate.

```mermaid
flowchart LR
  subgraph Connected collector
    P[Profile and secret bindings] --> S[Select sources]
    S --> H[HTTPS with rate limits]
    H --> A[Source adapters]
    A --> V[Validate complete window]
    V -->|One transaction per source| D[(Private SQLite catalog)]
    V -->|Failure| E[Mark stale and keep last success]
    E --> D
  end
  subgraph Offline review
    D --> I[Inbox grouped by CVE]
    I --> R[Owner verifies versions and deployment]
    R --> F[Inventory with assessed findings]
    D --> J[Exact CVE lookup]
    F --> J
    J --> M[Scoring and maintenance plan]
    M --> O[HTML / JSON / SARIF / Text]
  end
```

Only `relay collect` initiates network requests in the installed CLI. The collector has no inventory argument. It never follows a notice link, probes a product, queries a model, or sends asset identifiers to a publisher. Reviewers can open approved source links themselves. The database can be transferred through an approved process to an offline workstation.

## Runbook

1. **Choose a profile.** The default is reviewed GitHub REST, NVD, CISA ICS, CISA alerts, CISA KEV and FIRST EPSS. Add sources with `--include`, choose an explicit set with `--only`, then remove any with `--exclude`. All three flags repeat. `--graphql` adds GitHub GraphQL. A [TOML profile](custom-feeds.md) can select zero built-ins. Names and bindings can be checked offline.
2. **Collect in a dedicated private directory.** Allow only the intended destinations through an outbound network policy. Use a read-only credential per provider. Use one writer per store. Each poll defines the whole active set. To try one source on its own, use a separate store.
3. **Inspect the source health and dates.** Default output is JSON. `--summary` emits a Markdown table. Exit 3 indicates one or more incomplete sources. Exit 2 covers bad configuration, invalid input or storage failure. A failed source with no previous success contributes no data. Failed source names also go to standard error in summary mode, so redirecting the table preserves a diagnostic. The separate `--every` option is an explicit local loop only. It continues after partial failures and requires at least 120 minutes between polls.
4. **Review a group in the inbox.** Check issuer, date, status, affected versions and any partial-detail flag. Rejected and withdrawn records remain visible. Verify the installed artifact, reachability, authority and business consequence outside Relay. An RSS mention can concern mitigation or an unaffected product.
5. **Assess approved findings.** Pass the catalogue to `validate` or `assess` via `--intel`. Use this option separately from `--kev` and `--epss`. Exact CVE matches attach notices to reports. The existing KEV logic can advance priority and requires agentic exploitation evidence to agree. EPSS and issuer CVSS ratings provide context. Relay preserves the assessor's CVSS vector.
6. **Freeze a review.** Keep an approved copy of a quiescent database, inventory, policy, installed release and exported report together. Do not copy a database while a writer is active. A later query can add a freshness warning. Review the recorded dates and hashes before relying on historical scores.

```sh
umask 077
uv run relay collect --config examples/monitor.toml --check-config
uv run relay collect --config examples/monitor.toml --store private/site.sqlite3 --summary
uv run relay inbox --store private/site.sqlite3 --source ics --limit 15
uv run relay inbox --store private/site.sqlite3 --kev-only --format json
uv run relay inbox --store private/site.sqlite3 --format html -o private/inbox.html
uv run relay assess examples/site.json --intel private/site.sqlite3 --format html -o private/review.html
```

The demonstration inventory has fictional CVEs. Use the bundled [synthetic snapshots](feeds.md) to reproduce the example rankings. Use your own reviewed inventory to see real joins. The inbox search matches IDs, titles, products and CPEs. A source filter includes the full group with the other publishers' context. `--source epss` selects groups with forecasts. An export limit truncates the rows, with the total retained in the JSON. HTML exports embed the listed rows, including those hidden by interactive filtering.

## Public snapshot

The [static inbox](inbox.html) contains the 30 most recent groups by listing date and CVE ID from [CISA's KEV release](https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json) ([CC0](https://github.com/cisagov/kev-data#license)). CISA published version 2026.12.23 at 17:48 UTC on 23 December 2026. The file was captured on 24 December. Relay validated the complete 1,867-entry catalogue before limiting the display. Its SHA-256 is `a3f9e35384b410faf0a31248ec922163be10495022af76ba2086c2890a20ca4b`.

The [saved inbox export](../examples/inbox.json) contains display records and provenance. It cannot be used as a KEV catalogue. Absence from this sample tells you nothing about a CVE. EPSS is unknown. The [builder](../tools/build_inbox.py) verifies the export's own digest and renders it offline. No workflow collects feeds. Opening an original source link contacts the publisher.

## One-off collection and recovery

The [local profile](../examples/monitor.toml) selects 11 sources. Adding `--graphql` requires a token and selects a second GitHub transport. Each selected adapter must complete its own window. Inspect the source table before using the results. A database that opens can still hold only some of the sources, or older data. Use a separate store to test a failing source so you do not change the active set in your primary store. Respect [provider limits](intelligence.md) before retrying.

| Event | Behaviour and implication |
| --- | --- |
| New GHSA, NVD or time-aware custom feed | Look back 12 hours by default. Set `--hours` to 1–24 on first use. Subsequent windows start five minutes before the completed checkpoint and span at most 24 hours. Longer outages require additional explicit runs. The initial window is a bounded sample. |
| REST / GraphQL pagination | Use publisher cursors with a fixed origin. NVD checks page offsets, total counts and uniqueness. GitHub GraphQL rejects partial errors. Built-in API loops stop at 50 pages and fail incomplete windows. |
| RSS and snapshots | Send conditional headers where available. HTTP 304 keeps the previous response and refreshes coverage. A successful poll only proves availability of the publisher's current rolling feed. Gaps outside its history cannot be reconstructed. |
| Rate limit, timeout or upstream fault | Space requests per host, at least 6.2 seconds for NVD and 1.05 seconds for others. Three attempts maximum with exponential backoff and jitter. Respect Retry-After and applicable rate reset headers. Delays over 60 seconds defer work to a later poll. Socket timeout is 30 seconds. |
| Integrity failure | Incomplete, malformed or backward-dated snapshots fail the source. The last complete window stays readable with a warning. A missing EPSS or KEV lookup remains unknown when no usable snapshot exists. An edited database with a mismatched snapshot digest stops the read. |
| Retention | Replace current KEV membership and EPSS snapshot on success. Keep other notices for 30 days after last observation, pruned on successful polls of that source. Disabled sources are hidden and retained. Retention is a query policy, not secure deletion. |
| Stale data | Warn after 24 hours without covered data and when EPSS is over two calendar days old. Check publication dates as well. A successful fetch does not establish that a publisher is up to date. |

For an incomplete window that repeatedly exceeds limits, reduce the first lookback in a new store or use an approved bulk provider. Do not reset a successful checkpoint as a shortcut. See [provider constraints and selection](intelligence.md).

## Implementation contracts

- [HTTP client](../src/relay/collect/http.py) binds credentials to destinations. Redirects are refused except one same-host redirect for the built-in dated EPSS file. HTTPS, response size checks and paginated limits are enforced. Use them alongside your own outbound network policy, not instead of it.
- [Adapters](../src/relay/collect/sources.py) implement `poll(client, window) -> Batch`. `Window` contains UTC start and end and prior validators. A `Batch` contains notices, validators, a possible unchanged flag and reserved fields for official snapshots. [Profile adapters](../src/relay/collect/custom.py) implement the same contract. [Add a feed](custom-feeds.md) includes a complete Python example.
- [Storage](../src/relay/collect/store.py) uses SQLite schema 1. A notice is identified by source and publisher ID. Updates replace that row. Exact CVEs define display groups. A no-CVE GitHub record uses its GHSA ID, and other no-CVE records use source and ID. Both GitHub transports preserve their original records. The multiple-source filter counts GitHub once. Separate issuers can disagree. No fuzzy match implies applicability.
- [Notice schema](../schemas/notice.schema.json) contains source, identifier, title, HTTPS reference where available, published and modified dates, status, relation, CVEs, products, CPEs, an array of issuer scores and vectors, and a partial flag. The inbox represents each CVE once per group with a bulletin CVE count. This avoids copying a large list of identifiers into every row. CPE extraction is a hint and does not evaluate Boolean configurations or version boundaries. KEV date is the listing date. An absent withdrawal signal does not guarantee a current advisory.
- [Scoring](methodology.md) runs on locally validated evidence. No inferred priority can authorise an operational change. [Exposure maps](exposure.md) show review questions for different trust boundaries.

This product uses data from the NVD API but is not endorsed or certified by the NVD. Credit FIRST and Empirical Security for EPSS and the [GitHub Advisory Database](https://github.com/github/advisory-database) under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Normalisation groups records and shortens descriptions. Respect each issuer's terms when using or sharing output.
