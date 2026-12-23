"""CLI boundary for explicit network activity and local inbox queries."""

import json
import time
from pathlib import Path

from ..report import pretty
from .sources import DEFAULT, SOURCES
from .store import catalog, collect

DEFAULT_STORE = Path("private/relay.sqlite3")


def register(commands):
    sync = commands.add_parser(
        "collect", help="Poll public advisory feeds over HTTPS", allow_abbrev=False
    )
    sync.add_argument(
        "--only",
        action="append",
        choices=sorted(SOURCES),
        help="Enable just these sources (repeatable)",
    )
    sync.add_argument(
        "--exclude",
        action="append",
        choices=sorted(SOURCES),
        default=[],
        help="Disable a source (repeatable)",
    )
    sync.add_argument(
        "--graphql", action="store_true", help="Include the authenticated GitHub adapter"
    )
    sync.add_argument("--hours", type=int, default=12, help="Initial API lookback, 1–24 hours")
    sync.add_argument(
        "--every", type=int, metavar="MINUTES", help="Repeat in foreground, minimum 120 minutes"
    )
    sync.add_argument("--store", type=Path, default=DEFAULT_STORE)
    sync.add_argument(
        "--summary", action="store_true", help="Print safe per-source Markdown status only"
    )
    inbox = commands.add_parser(
        "inbox", help="Browse locally collected notices", allow_abbrev=False
    )
    inbox.add_argument("--store", type=Path, default=DEFAULT_STORE)
    inbox.add_argument("--source", action="append", choices=sorted(SOURCES))
    inbox.add_argument("--search", default="")
    inbox.add_argument("--kev-only", action="store_true")
    inbox.add_argument("--limit", type=int, help="Maximum CVE groups, newest first")
    inbox.add_argument("--format", choices=["text", "json", "html"], default="text")
    inbox.add_argument("-o", "--out", type=Path)


def poll(args):
    if args.every is not None and args.every < 120:
        raise ValueError("minimum poll interval is 120 minutes")
    enabled = list(args.only or DEFAULT)
    if args.graphql:
        enabled.append("ghsa-graphql")
    names = [n for n in enabled if n not in args.exclude]
    while True:
        results = collect(args.store, names, hours=args.hours)
        if args.summary:
            print(
                "## Relay · public source health\n\n|Source|Status|Rows in last response|Coverage through UTC|Requests|\n|---|---|---:|---|---:|"
            )
            for name, info in results.items():
                print(
                    f"|{name}|{info['status']}|{info.get('received', '—')}|{info.get('through', '—')}|{info['requests']}|"
                )
            print(
                "\nCounts include overlapping records. No asset or customer data was used.",
                flush=True,
            )
        else:
            print(json.dumps(results, sort_keys=True), flush=True)
        if not args.every:
            return 3 if any(i["status"] == "failed" for i in results.values()) else 0
        time.sleep(args.every * 60)


def inbox(args):
    if args.limit is not None and args.limit < 1:
        raise ValueError("limit must be positive")
    with catalog(args.store) as cache:
        result = cache.inbox(
            source=args.source, kev_only=args.kev_only, search=args.search, limit=args.limit
        )
    if args.format == "json":
        output = pretty(result)
    elif args.format == "html":
        from .viewer import render

        output = render(result)
    else:
        rows = result["advisories"]
        lines = [f"RELAY · {len(rows)} of {result['total']} groups", *result["warnings"]]
        for row in rows:
            lines.append(
                f"{row['id']}  {'KEV' if row['kev'] else '—'}  {', '.join(row['sources'])}  {row['records'][0]['title']}"
            )
        output = "\n".join(lines) + "\n"
    if args.out:
        with args.out.open("x", encoding="utf8") as file:
            file.write(output)
    else:
        print(output, end="")
    return 0
