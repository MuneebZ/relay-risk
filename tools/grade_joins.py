"""Count correct, missed and false advisory links, then check that the count can fail.

These are public regression cases. They were written alongside the join, so a perfect
score says the behaviour has not changed. It says nothing about unseen exports.
"""

import json
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

from relay.collect.custom import Profile
from relay.collect.local import attach, read_exports
from relay.engine import assess
from relay.feeds import load_feeds
from relay.report import pretty

SITE = Path(__file__).resolve().parents[1] / "examples/site.json"
MAPPING = {"id": "id", "title": "title", "cves": "cves", "products": "products", "status": "status"}

# Record, CVEs, product text, status and the findings it should reach.
CASES = [
    ("exact", ["CVE-2099-1001"], "gateway", "active", ["R-02"]),
    ("second issuer view", ["CVE-2099-1001"], "document API", "active", ["R-02"]),
    ("one of several", ["CVE-2099-9000", "CVE-2099-1003"], "controller", "active", ["R-05"]),
    ("two findings", ["CVE-2099-1004", "CVE-2099-1005"], "pipeline", "active", ["R-06", "R-07"]),
    ("lower case", ["cve-2099-1006"], "ledger", "active", ["R-08"]),
    ("withdrawn", ["CVE-2099-1002"], "sensor bridge", "withdrawn", ["R-03"]),
    (
        "exact beside a longer one",
        ["CVE-2099-1001", "CVE-2099-10020"],
        "gateway",
        "active",
        ["R-02"],
    ),
    ("longer identifier", ["CVE-2099-10010"], "supplier gateway", "active", []),
    ("same number, other year", ["CVE-2098-1001"], "supplier gateway", "active", []),
    ("same product, other CVE", ["CVE-2099-7001"], "Supplier gateway 2.4", "active", []),
    ("product name only", None, "Dispatch agent", "active", []),
    ("CVE-2099-1001 in the title only", None, "supplier gateway", "active", []),
    ("empty list", [], "Claims assistant", "active", []),
]


def report():
    rows = [
        {"id": f"CASE-{i}", "title": name, "cves": cves, "products": product, "status": status}
        for i, (name, cves, product, status, _) in enumerate(CASES, 1)
    ]
    feed = {"type": "json", "fields": MAPPING}
    profile = Profile(version=1, enabled=["cases"], feeds={"cases": feed})
    assessed = set()

    def snapshots(cves):
        assessed.update(cves)
        return load_feeds()

    with TemporaryDirectory() as folder:
        path = Path(folder) / "cases.json"
        path.write_text(json.dumps(rows), encoding="utf-8")
        exports = read_exports(profile, [("cases", path)])
        return attach(assess(SITE, catalog_feeds=snapshots), exports, assessed)


def grade(data):
    """Compare each record and finding pair with its label."""
    expected = {(f"CASE-{i}", finding) for i, case in enumerate(CASES, 1) for finding in case[4]}
    found = {(a["identifier"], r["id"]) for r in data["findings"] for a in r["advisories"]}
    quiet = {f"CASE-{i}" for i, case in enumerate(CASES, 1) if not case[4]}
    unlinked = {n["identifier"] for item in data["imports"] for n in item["unlinked"]}
    return {
        "correct_joins": len(expected & found),
        "missed_joins": len(expected - found),
        "false_joins": len(found - expected),
        "correct_abstentions": len((quiet & unlinked) - {record for record, _ in found}),
    }


def by_name(data):
    """A deliberately wrong join. It trusts a product name."""
    broken = deepcopy(data)
    for item in broken["imports"]:
        for notice in item["unlinked"]:
            for row in broken["findings"]:
                if any(row["asset"]["name"].lower() in p.lower() for p in notice["products"]):
                    row["advisories"].append(notice)
    return broken


def without_links(data):
    """A deliberately deaf join. It drops everything."""
    broken = deepcopy(data)
    for row in broken["findings"]:
        row["advisories"] = []
    return broken


def run():
    data = report()
    return {
        "kind": "Public regression cases, not a holdout",
        "records": len(CASES),
        "expected_joins": sum(len(case[4]) for case in CASES),
        "expected_abstentions": sum(not case[4] for case in CASES),
        "relay": grade(data),
        "control_joining_by_name": grade(by_name(data)),
        "control_dropping_links": grade(without_links(data)),
    }


if __name__ == "__main__":
    print(pretty(run()), end="")
