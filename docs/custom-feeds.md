# Bring your own feed

You have three separate decisions to make. Choose the publishers, give each one an address and a credential, then choose a priority policy. The first two affect what you can see. The third decides how reviewed findings compete for a maintenance window.

Already have the file? [Integrate Relay](integrate.md) links a local export to findings without a collector. This page covers live collection and the full mapping reference.

## Try an integration in one minute

From the repository root, after `uv sync --locked`, run the sample without keys, network access or a database.

```sh
uv run relay preview-feed team examples/team.json --config examples/feeds.toml
```

Expect one notice, `TEAM-42`, mentioning `CVE-2099-1001` with the vendor's 8.7 rating. Change the field names in a copy of [the profile](../examples/feeds.toml) to match a sanitised example response from your provider. Compare the result against the original notice, especially status, versions and dates. The preview prints normalised values. Use a private terminal.

### Try two real sources without keys

The [public example](../examples/public.toml) maps a top-level JSON array from Red Hat and an RSS 2.0 channel from CISA. These two names have no special treatment in the engine. The JSON example requests just the first 20 records. It cannot establish historical coverage.

```sh
export RELAY_FEED_REDHAT_URL=https://access.redhat.com/hydra/rest/securitydata/cve.json
export RELAY_FEED_BULLETINS_URL=https://www.cisa.gov/cybersecurity-advisories/all.xml
uv run relay collect --config examples/public.toml --check-config
uv run relay collect --config examples/public.toml --store private/trial.sqlite3
uv run relay inbox --store private/trial.sqlite3 --source redhat --limit 5
```

The example returned 20 JSON rows and 30 RSS bulletins in a live check on 23 December 2026. Counts can change. Credit [Red Hat](https://access.redhat.com/security/data) under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) if sharing its data, link to the original, and indicate normalisation or other modifications.

## Configure a tenant

Save this shape in `private/site.toml`. Use a different database and credential set per tenant, access scope and environment. Protect the enclosing directory and the database. Plan deletion and backup retention before collection.

```toml
version = 1
enabled = ["team", "plant", "kev", "epss"]

[feeds.team]
type = "json"
auth = "bearer"
items = "data.advisories"
since_param = "updated_after"
until_param = "updated_before"
cursor_param = "cursor"
cursor_path = "data.next"
params = { page_size = "50" }
spacing_seconds = 3

[feeds.team.fields]
id = "id"
title = "summary"
cves = "identifiers.cve"
link = "reference"
modified = "updated"

[feeds.plant]
type = "rss"
auth = "header"
header = "X-API-Key"
```

Use your deployment's secret manager to inject variables into the collector process. Relay trusts the URL you give it, so review it first. Supply only an HTTPS origin and path. Keep authentication material out of URLs, configuration files, command lines, evidence and report links. Avoid expiring signed URLs.

| Binding | Operator responsibility |
| --- | --- |
| `RELAY_FEED_TEAM_URL` | Exact reviewed JSON endpoint. No query string, embedded credentials or fragment. |
| `RELAY_FEED_TEAM_KEY` | Raw token, without the Bearer prefix. Relay adds the prefix. |
| `RELAY_FEED_PLANT_URL` | Exact RSS endpoint. |
| `RELAY_FEED_PLANT_KEY` | Raw header value for the configured API-key header. |
| `RELAY_GITHUB_TOKEN` | Optional for GitHub REST, required for `ghsa-graphql`. |
| `RELAY_NVD_KEY` | Optional NVD API key. |

```sh
uv run relay collect --config private/site.toml --check-config
uv run relay collect --config private/site.toml --store private/site.sqlite3 --summary
```

The first command checks names and local bindings offline. It cannot verify credentials, network routes or the provider contract. The second collects once and exits. Use one writer per database. See [collection operations](collection.md).

### What the mapping language supports

- `enabled` is the complete selection. A configuration can use just built-ins, just new feeds or both. Names start with a lowercase ASCII letter and contain up to 40 lowercase letters, digits and underscores. They cannot replace built-ins. Uppercase the name in `RELAY_FEED_<NAME>_URL` and `_KEY`. Use distinct names for distinct endpoints.
- `auth` defaults to `none`. Use `bearer` or `header` for a named credential. Common headers include `X-API-Key`, `X-OTX-API-KEY`, `apiKey`, `Auth-Key` and `Authorization`. Header names used for routing or connection control are restricted. Only reviewed feeds belong in a trusted profile. Keys are bound by name to an operator-provided endpoint. Never run a stranger's profile with production credentials.
- `type = "rss"` accepts RSS 2.0 items with an HTTPS link. Relay indexes CVE mentions in the title, identifier, URL and description. It retains the title and reference, discarding description text after extraction.
- `type = "json"` accepts a root array or a dot-separated object path in `items`. Within each item, map `id` and `title`. Optional mappings include `link`, `published`, `modified`, `status`, `cves`, `products`, `cpes`, and a paired `score` and `vector`. A mapped path must exist. Use null for missing dates, lists and paired ratings. Identifiers must be stable. Titles must be nonempty strings. CVEs, products and CPEs accept a string or list of strings. Status accepts `active`, `withdrawn` or `rejected` and defaults to active. Issuer scores are retained as supplied. No executable expressions, transformations or array traversal are evaluated.
- A query parameter map holds fixed **nonsecret** strings. `since_param` enables a UTC modification window. Pair with `until_param` for bounded catch-up. A since-only API may return records newer than the cursor. Repeated IDs across polls update existing rows. The API must support ISO timestamps and stable pagination. Map both cursor fields for pagination. The final page must return null or an empty string at `cursor_path`. Relay encodes cursors as opaque query values and never navigates response links.
- A single-page snapshot can use ETag or Last-Modified. Paginated feeds re-read the full selected window. Repeated cursors or record IDs in one JSON window fail the source. Caps include 50 pages, 8 MiB per page, 32 MiB combined payload, 20,000 notices per poll and 128 values per mapped list. Spacing is 1–120 seconds. Choose a value consistent with the service's terms.
- A changed URL or mapping starts a new source history. On failure, prior rows for that different mapping are hidden. A successful replacement removes them. Rotation of the key alone preserves the checkpoint. **Use a new store when entitlements change**, even when the endpoint is identical. Disabling a source hides rows and keeps the cache.

[Profile schema](../schemas/feeds.schema.json) · [Normalised notice schema](../schemas/notice.schema.json) · [Contract tests](../tests/test_custom.py). The CLI applies cross-field checks beyond basic JSON Schema.

## When a provider needs code

For OAuth refresh, signed requests, POST queries, SOAP, alternative pagination or vendor SDKs, write a small, reviewed adapter in your deployment package. A trusted service can also expose a normalised GET endpoint internally. Keep the scoring package unchanged. The Python boundary is `Callable[[Client, Window], Batch]`. A complete built-in [NVD adapter](../src/relay/collect/sources.py) demonstrates paginated window validation, CPE extraction and multiple issuer ratings.

This example adapts an internal service whose response has a dictionary keyed by advisory ID. It reuses Relay's endpoint binding and field validation. It expects a single, complete response per poll, with a fixed, trusted destination for the lifetime of the store.

```python
import json
from pathlib import Path

from relay.collect.custom import Feed, Fields, binding, parse
from relay.collect.http import Client
from relay.collect.sources import Batch, Window
from relay.collect.store import collect

spec = Feed(type="json", auth="bearer", fields=Fields(id="id", title="summary", cves="cve"))


def operations(client: Client, window: Window) -> Batch:
    endpoint = binding("operations", spec)
    response = client.get(endpoint.url, binding=endpoint, limit=2_000_000)
    items = json.loads(response.body)["advisories"]
    rows = [
        {"id": key, "summary": item["summary"], "cve": item["cve"]} for key, item in items.items()
    ]
    notices, _ = parse("operations", spec, json.dumps(rows).encode())
    return Batch(notices=notices)


if __name__ == "__main__":
    status = collect(
        Path("private/operations.sqlite3"), ["operations"], adapters={"operations": operations}
    )
    raise SystemExit(3 if status["operations"]["status"] == "failed" else 0)
```

An example response is `{"advisories":{"REF-1":{"summary":"Check service version","cve":"CVE-2099-1001"}}}`. Bind `RELAY_FEED_OPERATIONS_URL` and `RELAY_FEED_OPERATIONS_KEY`. For incremental adapters set `incremental = True` on the callable and honour both window bounds. Return the entire batch after validating every page. Raise `ValueError` for incomplete data or `Unavailable` with a constant, operator-safe message for a service error. Return notices with the registered source name. Custom adapters cannot supply official KEV or EPSS snapshots. Python adapters run with process privileges. Relay never imports a module named in TOML.

Before you rely on an adapter, test two identical deliveries, a changed record, no CVE, a withdrawal, missing credentials, an expired credential, malformed content and an outage after the first page. Confirm locally that the previous checkpoint survives and that no response contains secrets. Never share real responses as fixtures.
