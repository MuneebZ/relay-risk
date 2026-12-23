"""Command-line interface with explicit policy exits and non-clobbering output."""

import argparse
import sqlite3
import sys
from pathlib import Path
from typing import get_args

from . import __version__, report
from .collect import commands as live
from .collect.store import catalog
from .engine import DEFAULT_POLICY, Query, assess
from .models import Access, Band, Domain, Inventory, Policy, Reach
from .planner import MAX_BUDGET


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(
        prog="relay", description="Offline AI and cyber-physical risk triage", allow_abbrev=False
    )
    top.add_argument("--version", action="version", version=__version__)
    commands = top.add_subparsers(dest="command", required=True)
    live.register(commands)
    schema = commands.add_parser("schema", help="Print JSON Schema")
    schema.add_argument("model", choices=["inventory", "policy"])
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


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if args.command == "schema":
        model = Inventory if args.model == "inventory" else Policy
        sys.stdout.write(report.pretty(model.model_json_schema()))
        return 0
    try:
        if args.command == "collect":
            return live.poll(args)
        if args.command == "inbox":
            return live.inbox(args)

        def run(**options):
            if not args.intel:
                return assess(
                    args.inventory, policy_path=args.policy, kev=args.kev, epss=args.epss, **options
                )
            if args.kev or args.epss:
                raise ValueError("choose --intel or explicit snapshots")
            with catalog(args.intel) as cache:
                return cache.attach(
                    assess(args.inventory, policy_path=args.policy, **cache.paths, **options)
                )

        if args.command == "validate":
            result = run()
            print(f"Validated {result['total']} findings.")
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
