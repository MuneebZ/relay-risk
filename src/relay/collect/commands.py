"""CLI boundary for explicit network activity and local inbox queries."""

import json
import os
import sys
import time
from pathlib import Path

from ..report import pretty
from .custom import Configured, binding, preview, read_profile
from .http import Unavailable
from .sources import SOURCES
from .store import catalog, collect

DEFAULT_STORE = Path("private/relay.sqlite3")


def register(commands):
    test = commands.add_parser(
        "preview-feed", help="Map one sample file offline without keys", allow_abbrev=False
    )
    test.add_argument("name")
    test.add_argument("file", type=Path)
    test.add_argument("--config", type=Path, required=True)
    sync = commands.add_parser(
        "collect",
        help="Poll selected advisory feeds over HTTPS",
        allow_abbrev=False,
        epilog="Built-in sources · "
        + ", ".join(sorted(SOURCES))
        + ". Review publisher terms before use.",
    )
    sync.add_argument("--config", type=Path, help="Use a TOML source profile")
    sync.add_argument(
        "--check-config",
        action="store_true",
        help="List enabled sources and check bindings offline",
    )
    sync.add_argument(
        "--only",
        action="append",
        help="Enable just these sources (repeatable)",
    )
    sync.add_argument(
        "--include",
        action="append",
        default=[],
        help="Add a source to the selected profile (repeatable)",
    )
    sync.add_argument(
        "--exclude",
        action="append",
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
    inbox.add_argument("--source", action="append")
    inbox.add_argument("--search", default="")
    inbox.add_argument("--kev-only", action="store_true")
    inbox.add_argument("--limit", type=int, help="Maximum CVE groups, newest first")
    inbox.add_argument("--format", choices=["text", "json", "html"], default="text")
    inbox.add_argument("-o", "--out", type=Path)


def preview_feed(args):
    print(pretty(preview(read_profile(args.config), args.name, args.file)), end="")
    return 0


def poll(args):
    if args.every is not None and args.every < 120:
        raise ValueError("minimum poll interval is 120 minutes")
    profile = read_profile(args.config)
    adapters = {name: Configured(name, spec) for name, spec in profile.feeds.items()}
    enabled = list(args.only or profile.enabled) + args.include
    if args.graphql:
        enabled.append("ghsa-graphql")
    names = list(dict.fromkeys(n for n in enabled if n not in args.exclude))
    if (
        not names
        or set(enabled + args.exclude) - SOURCES.keys() - adapters.keys()
        or not 1 <= args.hours <= 24
    ):
        raise ValueError("choose known sources and an initial window of 1–24 hours")
    if args.check_config:
        failed = False
        for name in names:
            try:
                if name in profile.feeds:
                    binding(name, profile.feeds[name])
                if name == "ghsa-graphql" and not os.getenv("RELAY_GITHUB_TOKEN"):
                    raise Unavailable("set RELAY_GITHUB_TOKEN")
                print(name, "· configured")
            except Unavailable as exc:
                print(name, "·", exc)
                failed = True
        return 2 if failed else 0
    while True:
        results = collect(args.store, names, hours=args.hours, adapters=adapters)
        failures = [name for name in names if results[name]["status"] == "failed"]
        if args.summary:
            # Markdown may be redirected. Keep the failing source names visible
            # without copying response bodies, validators or credentials to logs.
            if failures:
                print("Incomplete collection for " + ", ".join(failures), file=sys.stderr)
            print(
                "## Relay · source health\n\n|Source|Status|Rows in last response|Coverage through UTC|Requests|Issue|\n|---|---|---:|---|---:|---|"
            )
            for name, info in results.items():
                print(
                    f"|{name}|{info['status']}|{info.get('received', '—')}|{info.get('through', '—')}|{info['requests']}|{info.get('error') or '—'}|"
                )
            print(
                "\nCounts include overlapping records. Coverage tracks completed polls.",
                flush=True,
            )
        else:
            print(json.dumps(results, sort_keys=True), flush=True)
        if not args.every:
            return 3 if failures else 0
        time.sleep(args.every * 60)


def inbox(args):
    if args.limit is not None and args.limit < 1:
        raise ValueError("limit must be positive")
    with catalog(args.store) as cache:
        if set(args.source or []) - cache.states.keys():
            raise ValueError("choose a source enabled in this catalog")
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
            if "cisco" in row["sources"]:
                lines.append("  Includes data from Cisco Systems, Inc.")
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
