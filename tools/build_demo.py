"""Render the fictional workbench from the example files. Offline, no private input."""

from pathlib import Path

from relay.collect.custom import read_profile
from relay.collect.local import attach, read_exports
from relay.engine import assess
from relay.feeds import load_feeds
from relay.report import html

ROOT = Path(__file__).resolve().parents[1]
EX = ROOT / "examples"


def report():
    """The same result as the assess command in docs/integrate.md with both snapshots."""
    profile = read_profile(EX / "feeds.toml")
    exports = read_exports(profile, [("team", EX / "team.json"), ("desk", EX / "desk.json")])
    assessed = set()

    def snapshots(cves):
        assessed.update(cves)
        return load_feeds(EX / "kev.json", EX / "epss.csv")

    return attach(assess(EX / "site.json", catalog_feeds=snapshots), exports, assessed)


def build():
    return html(report(), companion="inbox.html")


if __name__ == "__main__":
    (ROOT / "docs/index.html").write_text(build(), encoding="utf-8", newline="\n")
