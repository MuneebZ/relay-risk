"""Command-line interface with explicit policy exits and non-clobbering output."""

import argparse
import sqlite3
import sys
from pathlib import Path
from typing import get_args

from . import __version__, report
from .collect import commands as live
from .collect import local
from .collect.custom import Profile, read_profile
from .collect.sources import Notice
from .collect.store import catalog
from .contract import Report
from .engine import DEFAULT_POLICY, Query, assess
from .feeds import load_feeds
from .models import Access, Band, Domain, Inventory, Policy, Reach
from .planner import MAX_BUDGET

SCHEMAS = {
    "inventory": Inventory,
    "policy": Policy,
    "feeds": Profile,
    "notice": Notice,
    "report": Report,
}


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(
        prog="relay",
        description="Collect advisories and assess AI and cyber-physical risk offline",
        allow_abbrev=False,
    )
    top.add_argument("--version", action="version", version=__version__)
    commands = top.add_subparsers(dest="command", required=True)
    live.register(commands)
    compare = commands.add_parser(
        "compare", help="Compare paired ratings of identical evidence", allow_abbrev=False
    )
    compare.add_argument("left", type=Path)
    compare.add_argument("right", type=Path)
    compare.add_argument("--policy", type=Path, default=DEFAULT_POLICY)
    compare.add_argument("--kev", type=Path)
    compare.add_argument("--epss", type=Path)
    schema = commands.add_parser("schema", help="Print JSON Schema")
    schema.add_argument("model", choices=sorted(SCHEMAS))
    for command, help_text in [
        ("validate", "Validate records, references and scores"),
        ("assess", "Rank findings and plan mitigations"),
    ]:
        sub = commands.add_parser(command, help=help_text, allow_abbrev=False)
        sub.add_argument("inventory", type=Path)
        sub.add_argument("--intel", type=Path, help="Local relay collect database, no network")
        sub.add_argument("--policy", type=Path, default=DEFAULT_POLICY)
        sub.add_argument("--kev", type=Path, help="Local CISA KEV JSON")
        sub.add_argument("--epss", type=Path, help="Local FIRST EPSS CSV or CSV.gz")
        sub.add_argument(
            "--feed-config", type=Path, action="append", help="TOML mapping for --feed-file"
        )
        sub.add_argument(
            "--feed-file",
            nargs=2,
            action="append",
            metavar=("NAME", "FILE"),
            help="Link a local advisory file by exact CVE, no network. Repeat for another feed",
        )
    for key, typ in [("domain", Domain), ("reach", Reach), ("access", Access), ("band", Band)]:
        sub.add_argument(
            "--" + key,
            choices=get_args(typ),
            action="append",
            default=[],
            help="Repeat to include multiple values",
        )
    sub.add_argument("--agentic", action="store_true", help="Only agentic findings")
    sub.add_argument("--kev-only", action="store_true", help="Only KEV findings")
    sub.add_argument("--budget", type=int, default=5, metavar=f"0..{MAX_BUDGET}")
    sub.add_argument("--format", choices=["text", "json", "sarif", "html"], default="text")
    sub.add_argument("-o", "--out", type=Path, help="Create a new output file")
    sub.add_argument(
        "--fail-on", choices=get_args(Band), help="Exit 1 for this priority or higher after filters"
    )
    return top


def _exports(args):
    """Settle every ambiguous combination before scoring or opening an output file."""
    if bool(args.feed_config) != bool(args.feed_file):
        raise ValueError("use --feed-config and --feed-file together")
    if not args.feed_file:
        return []
    if len(args.feed_config) > 1:
        raise ValueError("use one --feed-config")
    if args.intel:
        raise ValueError("choose --intel or --feed-file")
    files = [(name, Path(file)) for name, file in args.feed_file]
    return local.read_exports(read_profile(args.feed_config[0]), files)


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if args.command == "schema":
        model = SCHEMAS[args.model]
        sys.stdout.write(report.pretty(model.model_json_schema()))
        return 0
    try:
        if args.command == "compare":
            from .review import compare

            print(
                report.pretty(
                    compare(
                        args.left, args.right, policy_path=args.policy, kev=args.kev, epss=args.epss
                    )
                ),
                end="",
            )
            return 0
        if args.command == "preview-feed":
            return live.preview_feed(args)
        if args.command == "collect":
            return live.poll(args)
        if args.command == "inbox":
            return live.inbox(args)

        exports = _exports(args)

        def run(**options):
            if exports:
                assessed = set()

                def snapshots(cves):
                    assessed.update(cves)
                    return load_feeds(args.kev, args.epss)

                data = assess(
                    args.inventory, policy_path=args.policy, catalog_feeds=snapshots, **options
                )
                return local.attach(data, exports, assessed)
            if not args.intel:
                return assess(
                    args.inventory, policy_path=args.policy, kev=args.kev, epss=args.epss, **options
                )
            if args.kev or args.epss:
                raise ValueError("choose --intel or explicit snapshots")
            with catalog(args.intel) as cache:
                return cache.attach(
                    assess(
                        args.inventory,
                        policy_path=args.policy,
                        catalog_feeds=cache.feeds,
                        **options,
                    )
                )

        if args.command == "validate":
            result = run()
            print(f"Validated {result['total']} findings.")
            for item in result.get("imports", []):
                print(
                    f"{item['source']} · {item['records']} read · {item['linked']} linked · "
                    f"{len(item['unlinked'])} unlinked"
                )
            return 0
        query = Query(
            tuple(args.domain),
            tuple(args.reach),
            tuple(args.access),
            args.agentic,
            args.kev_only,
            tuple(args.band),
        )
        data = run(query=query, budget=args.budget)
        render = {
            "text": report.brief,
            "json": report.pretty,
            "sarif": report.sarif,
            "html": report.html,
        }
        output = render[args.format](data)
        if args.out:
            with args.out.open("x", encoding="utf-8", newline="\n") as handle:
                handle.write(output)
        else:
            sys.stdout.write(output)
        if args.fail_on and any(
            row["priority"]["band"] <= args.fail_on for row in data["findings"]
        ):
            return 1
        return 0
    except sqlite3.Error:
        print("relay — database unavailable or invalid", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError) as exc:
        message = exc.strerror if isinstance(exc, OSError) else str(exc)
        print(f"relay — {message}", file=sys.stderr)
        return 2
