# Integrate Relay

You have an export of advisories and a list of assessed deployments. This page takes you from that file to a decision your own tools can read. You need Python 3.11 or later and [uv](https://docs.astral.sh/uv/). After installation nothing here uses the network, a key, a database or Relay's interface.

```sh
git clone https://github.com/MuneebZ/relay-risk.git && cd relay-risk
uv sync --locked
```

## 1. Run the example

```sh
uv run --offline relay assess examples/site.json \
  --feed-config examples/feeds.toml --feed-file team examples/team.json \
  --format json
```

`site.json` holds nine fictional findings. `team.json` holds one fictional advisory, `TEAM-42`, which names `CVE-2099-1001`. Finding R-02 has the same CVE, so the record is attached to it. An excerpt:

```json
{
  "report_version": "1.0",
  "findings": [
    {
      "id": "R-02",
      "cve": "CVE-2099-1001",
      "priority": {"points": 104.4, "band": "P0"},
      "known_exploited": false,
      "intel": {"kev": null, "epss": null},
      "advisories": [
        {
          "source": "team",
          "identifier": "TEAM-42",
          "status": "active",
          "modified": "2026-12-01T14:05:00Z"
        }
      ]
    }
  ],
  "imports": [
    {
      "source": "team",
      "scope": "1 record in one supplied file. Publisher coverage is unknown.",
      "file_sha256": "64ac96cb45ddad7d51c7b2262c0581a0e5917897cf43b1ff29568aa812ff57ef",
      "records": 1,
      "linked": 1,
      "outside_filter": [],
      "unlinked": [],
      "unassessed_cves": []
    }
  ]
}
```

`kev` and `epss` are `null` because no official snapshot was supplied. Your file can't fill them, whatever it says. Add `--kev` and `--epss` with [local snapshots](feeds.md) if you have them.

## 2. Map your own export

Take a small sample and remove anything you wouldn't paste into a ticket. Say it looks like this:

```json
[
  {"ref": "DESK-310", "headline": "Gateway tenant check", "cve": "CVE-2099-1001",
   "state": "active", "issued": "2026-11-30", "revised": "2026-12-01",
   "affects": ["supplier gateway 2.x"]}
]
```

Name the feed and point each Relay field at the one in your file. Dots reach into nested objects.

```toml
version = 1
enabled = ["desk"]

[feeds.desk]
type = "json"
# items = "data.advisories"   # only if the list is not at the top level

[feeds.desk.fields]
id = "ref"
title = "headline"
cves = "cve"
status = "state"        # active, withdrawn or rejected
published = "issued"
modified = "revised"
products = "affects"
# score = "rating"      # map score and vector together, or neither
# vector = "vector"
```

Only `id` and `title` must be mapped. Once you map a field, every record needs that key. Use `null` when there is no value.

| Field | Accepts |
| --- | --- |
| `id` | Text or a whole number, unique in the file |
| `title` | Text. A translated or split title needs flattening first. |
| `link` | An `https` address or `null` |
| `cves`, `products` | One text value or a list of them. `null` and `[]` mean none. An empty string, `N/A` or several CVEs in one string are rejected. |
| `status` | `active`, `withdrawn` or `rejected`, in lower case |
| `published`, `modified` | An ISO date or timestamp, or `null`. An empty string is rejected. Stored in UTC. |

`type = "rss"` reads an RSS 2.0 file and needs no field map. The [mapping reference](custom-feeds.md#what-the-mapping-language-supports) lists every option. Check the mapping, then link the file:

```sh
uv run --offline relay preview-feed desk examples/desk.json --config examples/feeds.toml
uv run --offline relay validate examples/site.json --feed-config examples/feeds.toml --feed-file desk examples/desk.json
```

Repeat `--feed-file` to add another feed from the same mapping file.

### What links, and what doesn't

A record links to a finding when both give the same CVE. Nothing else counts. [`desk.json`](../examples/desk.json) shows each case:

| Record | Outcome |
| --- | --- |
| `DESK-310`, same CVE as R-02 | Linked. Its 8.2 rating sits beside the assessed 8.7 and changes nothing. |
| `DESK-311`, withdrawn, same CVE as R-03 | Linked, marked withdrawn, with a warning to check whether the finding still stands. |
| `DESK-312`, another CVE, similar product name | Unlinked, `cve_not_assessed`. |
| `DESK-313`, no CVE, names an assessed kind of agent | Unlinked, `no_cve`. |

An unlinked record isn't safe and isn't a finding. Someone has to check whether the product is installed. If a linked bulletin also names CVEs that no finding has, they appear in `unassessed_cves`. If you filter the assessment, records linked only to findings outside the filter appear in `outside_filter`.

## 3. Read the result

[`consume.py`](../examples/consume.py) is a complete consumer in about 60 lines of standard-library Python. It checks the version, then prints one JSON line for each finding, each advisory without a finding in the report and each warning. Copy it and change what it emits.

```sh
uv run --offline relay assess examples/site.json \
  --feed-config examples/feeds.toml --feed-file desk examples/desk.json \
  --format json | python3 examples/consume.py
```

```json
{"finding": "R-02", "title": "Supplier records cross tenant boundaries", "owner": "Platform", "deployment": "Supplier gateway", "band": "P0", "points": 104.4, "proposed_controls": ["C03"], "verify": ["Run the supplier isolation suite and compare expected document sets."], "open_questions": [], "advisories": ["desk/DESK-310 (active)"]}
{"advisory": "desk/DESK-312", "finding": null, "cves": ["CVE-2099-7001"], "reason": "cve_not_assessed"}
```

In a pipe the shell reports the last command's exit code. Write the report with `-o report.json` first if you need Relay's own.

### The contract

`relay schema report` prints the [JSON Schema](../schemas/report.schema.json). Accept any `report_version` that starts with `1.` and ignore fields you don't know. Version 1 can gain fields. It won't rename one, drop one or change what it means.

| Field | Read it as |
| --- | --- |
| `findings` | Already in order of work. If you sort again, sort by band and then points. A KEV listing can make a P0 with fewer points than a P1. |
| `priority.band`, `priority.points` | Local order of work. Not a severity and not a probability. |
| `intel.kev` | What the KEV snapshot says. `null` means nobody supplied one, or there is no CVE. |
| `known_exploited` | True from the snapshot, or from an assessor's own dated KEV evidence. With `intel.kev` at `null`, false means nobody checked. |
| `findings[].mitigations` | Alternatives. One is enough if it works as described. |
| `advisories` | What publishers claim. Never used in a score or a plan. Absent when you supply no file. |
| `review` | Evidence that is still missing. |
| `plans[n].covered` | What `n` units would cover if every control works and passes its check. |
| `imports[].unlinked` | Records with no assessed finding. Show them somewhere. Absent when you supply no file. |
| `warnings` | Withdrawn, late or inconsistent records, and a KEV or EPSS file newer than the assessment. An old file gives no warning, so compare `feeds.kev.date` with your own limit. |

JSON is the contract, and the HTML page embeds the same data. Text and [SARIF](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) are summaries for people and scanners.

## When something is wrong

Relay rejects a whole file and never skips a record, because a dropped advisory would look like good news. It does so before writing any output. The message gives the first problem and never repeats the content. For JSON it names the row, counted from 1, and the field. If your adapter holds back a bad record, report that yourself.

| Exit | Meaning | Example |
| ---: | --- | --- |
| 0 | A report was written | |
| 1 | `--fail-on` matched. The report was still written | `--fail-on P1` |
| 2 | Nothing was written | `file does not match the configured feed · check cves, row 3` |
| 2 | The file can't be read | `file does not match the configured feed · check that it is UTF-8 JSON without repeated keys` |
| 2 | More pages remain | `team file is an unfinished page. Export every record into one file` |
| 2 | One identity appears twice | `desk file repeats an identifier at row 5` |
| 2 | Two possible sources of truth | `choose --intel or --feed-file` |

A file can hold 8 MiB and 20,000 records. If your export has a paging field, map it as `cursor_param` and `cursor_path` so that Relay can refuse a half-finished download. Without that mapping it can't tell.

## Privacy and removal

The report contains your inventory, owners, evidence and every record you supplied. Keep inputs and outputs in a private directory such as `private/`, which Git ignores here. Relay stores nothing between runs and sends nothing. To remove it, delete the clone, your mapping and the reports.

This path never touches a [collector database](collection.md). Your file can't move a checkpoint or switch off a source.

## Give this to your coding agent

> Use this guide and my sanitised sample to build a local adapter in my project. Map only explicit source fields. Show me matched, unmatched and rejected examples. Prove that an unrelated product name cannot create a match and that missing evidence stays unknown. Verify the export against the documented version. Do not transmit data, change live systems or create tickets.
