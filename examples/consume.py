"""Turn a Relay report into one JSON line per finding, then one per unlinked advisory.

Standard library only. Copy this file into your project and change `rows` to suit it.

    relay assess site.json --format json | python consume.py
"""

import json
import sys


def rows(report):
    version = str(report.get("report_version"))
    if version.split(".")[0] != "1":
        raise ValueError(f"unsupported report version {version}")
    plan = next(p for p in report["plans"] if p["budget"] == report["budget"])
    controls = {c["id"]: c for c in report["mitigations"]}
    for finding in report["findings"]:
        planned = [c for c in finding["mitigations"] if c in plan["mitigations"]]
        yield {
            "finding": finding["id"],
            "title": finding["title"],
            "owner": finding["asset"]["owner"],
            "deployment": finding["asset"]["name"],
            "band": finding["priority"]["band"],
            "points": finding["priority"]["points"],
            "proposed_controls": planned,
            "verify": [controls[c]["verify"] for c in planned],
            "open_questions": finding["review"],
            "advisories": [
                f"{a['source']}/{a['identifier']} ({a['status']})"
                for a in finding.get("advisories", [])
            ],
        }
    for item in report.get("imports", []):
        for record in item["unlinked"]:
            yield {
                "advisory": f"{record['source']}/{record['identifier']}",
                "finding": None,
                "reason": record["reason"],
            }


if __name__ == "__main__":
    try:
        for row in rows(json.load(sys.stdin)):
            print(json.dumps(row))
    except (ValueError, KeyError, StopIteration) as exc:
        print(f"cannot read this report: {exc}", file=sys.stderr)
        raise SystemExit(2) from None
