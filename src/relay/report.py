"""Portable outputs. User content enters the browser as inert JSON only."""

import json
import re
from base64 import b64encode
from hashlib import sha256
from pathlib import Path

UI = Path(__file__).with_name("ui")


def pretty(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n"


def html(report: dict, *, companion: str = "") -> str:
    return render_page(report, "index.html", "app.js", companion=companion)


def render_page(report: dict, page: str, js: str, *, companion: str = "") -> str:
    """One file with its own fonts, styles and script. The hashes admit nothing else."""
    if companion and not re.fullmatch(r"[a-z]+\.html", companion):
        raise ValueError("expected a plain file name")

    def source(name):
        return (UI / name).read_text(encoding="utf-8")

    def font(match):
        raw = (UI / "fonts" / f"{match[1]}.woff2").read_bytes()
        return "data:font/woff2;base64," + b64encode(raw).decode("ascii")

    template = source(page).replace("@@MARK@@", source("mark.svg").strip())
    style = re.sub(r"@@FONT:([a-z-]+)@@", font, source("style.css"))
    for name, text in [("CSS", style), ("JS", source("common.js") + source(js))]:
        digest = b64encode(sha256(text.encode()).digest()).decode("ascii")
        template = template.replace(f"@@{name}_HASH@@", digest).replace(f"@@{name}@@", text)
    payload = json.dumps(report, allow_nan=False, separators=(",", ":")).replace("<", r"\u003c")
    # Report text goes in last so that nothing inside it is treated as a placeholder.
    return template.replace("@@COMPANION@@", companion).replace("@@REPORT@@", payload)


def sarif(report: dict) -> str:
    """One result per deployment finding. Assets have no source line location."""
    results = []
    for r in report["findings"]:
        band = r["priority"]["band"]
        results.append(
            {
                "ruleId": "relay/agentic"
                if r["finding_aivss_max"] is not None
                else "relay/component",
                "level": {"P0": "error", "P1": "error", "P2": "warning", "P3": "note"}[band],
                "message": {
                    "text": "{0} · {1} · {2} — {3}",
                    "arguments": [band, r["asset"]["name"], r["title"], r["consequence"]],
                },
                "properties": {
                    "findingId": r["id"],
                    "assetId": r["asset"]["id"],
                    "asset": r["asset"],
                    "cve": r["cve"],
                    "intel": r["intel"],
                    "priority": r["priority"],
                    "paths": r["paths"],
                    "review": r["review"],
                    "mitigations": r["mitigations"],
                    "knownExploited": r["known_exploited"],
                    **({"advisories": r["advisories"]} if "advisories" in r else {}),
                },
            }
        )
    driver = {
        "name": "Relay",
        "version": report["version"],
        "rules": [
            {"id": "relay/agentic", "shortDescription": {"text": "Agentic finding"}},
            {"id": "relay/component", "shortDescription": {"text": "Component finding"}},
        ],
    }
    return pretty(
        {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": driver},
                    "results": results,
                    "properties": {k: v for k, v in report.items() if k != "findings"},
                }
            ],
        }
    )


def brief(report: dict) -> str:
    rows = report["findings"]
    plan = report["plans"][report["budget"]]
    fixes = {m["id"]: m for m in report["mitigations"]}
    label = " · SYNTHETIC" if report["synthetic"] else ""
    lines = [
        f"RELAY  /  {report['name']}{label}",
        f"{len(rows)} of {report['total']} findings · {report['assessed_at']} · policy {report['policy']['version']}",
        *report["warnings"],
        "",
    ]
    if "cisco" in report.get("collection", {}):
        lines.append("Cisco notices from Cisco Systems, Inc.")
    for r in rows:
        a, p = r["asset"], r["priority"]
        lines.extend(
            [
                f"{p['band']}  {p['points']:5.1f} pts  {r['id']}  {r['title']}",
                f"  {a['domain']} · {a['name']} · {a['reach']} · {a['access']} · {a['owner']}",
                f"  {r['consequence']}",
            ]
        )
        if r["known_exploited"]:
            lines.append(f"  KEV listed {r['kev_date']}")
        for item in r.get("advisories", []):
            lines.append(
                f"  {item['source']} · {item['status']} · {item['relation']} · {item['title']}"
            )
        for path in r["paths"]:
            cv, ai = path["cvss"], path["aivss"]
            line = (
                f"  {path['id']} · {cv['nomenclature']} {cv['score']:.1f} (base {cv['base']:.1f})"
            )
            if ai:
                line += f" · AIVSS {ai['aivss_min']:.1f}–{ai['aivss_max']:.1f} · {ai['effect_class']} · U {ai['u_min']}–{ai['u_max']} · {ai['vector']}"
            lines.extend([line, "  " + cv["vector"]])
        lines.extend("  Review · " + note for note in r["review"])
        lines.extend(["  Fix · " + " OR ".join(fixes[m]["name"] for m in r["mitigations"]), ""])
    for item in report.get("imports", []):
        lines.append(
            f"IMPORT  /  {item['source']} · {item['scope']} {item['linked']} linked · "
            f"{len(item['outside_filter'])} outside this filter · {len(item['unlinked'])} unlinked"
        )
        for r in rows:
            for notice in r["advisories"]:
                if notice["source"] == item["source"]:
                    dated = notice["modified"] or notice["published"] or "undated"
                    lines.append(
                        f"  {notice['source']}/{notice['identifier']} → {r['id']} by {r['cve']} · "
                        f"{notice['status']} · {dated[:10]}"
                    )
        for notice in item["unlinked"]:
            reason = {
                "no_cve": "no CVE supplied",
                "cve_not_assessed": "no assessed finding has this CVE",
            }[notice["reason"]]
            lines.append(f"  {notice['source']}/{notice['identifier']} · unlinked · {reason}")
        for record in item["unassessed_cves"]:
            named = ", ".join(record["cves"][:5])
            more = f" and {len(record['cves']) - 5} more" if len(record["cves"]) > 5 else ""
            lines.append(
                f"  {item['source']}/{record['identifier']} · also names {named}{more} · "
                "no assessed finding"
            )
        lines.append("")
    lines.append(
        f"WINDOW  /  {plan['spent']} of {plan['budget']} effort units · {len(plan['covered'])} findings in scope"
    )
    for mid in plan["mitigations"]:
        m = fixes[mid]
        lines.extend(
            [
                f"  {mid} · {m['name']} ({m['effort']})",
                f"  {m['action']}",
                f"  Verify · {m['verify']}",
            ]
        )
    lines.append(
        "Coverage assumes successful verification. Obtain site approval before any change."
    )
    return "\n".join(lines) + "\n"
