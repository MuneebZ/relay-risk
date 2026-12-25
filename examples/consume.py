"""Turn a Relay report into JSON lines. Findings, then advisories without one, then warnings.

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
    # Keep this order. It sorts by band first, and a P0 can have fewer points than a P1.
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
        for record in item["unlinked"] + item["unassessed_cves"]:
            yield {
                "advisory": f"{item['source']}/{record['identifier']}",
                "finding": None,
                "cves": record["cves"],
                "reason": record.get("reason", "cve_not_assessed"),
            }
        # These match a finding that a filter left out of this report.
        for identifier in item["outside_filter"]:
            yield {
                "advisory": f"{item['source']}/{identifier}",
                "finding": None,
                "cves": None,
                "reason": "outside_filter",
            }
    for warning in report["warnings"]:
        yield {"warning": warning}


if __name__ == "__main__":
    try:
        for row in rows(json.load(sys.stdin)):
            print(json.dumps(row))
    except (ValueError, KeyError, StopIteration) as exc:
        print(f"cannot read this report: {exc}", file=sys.stderr)
        raise SystemExit(2) from None
