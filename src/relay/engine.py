"""Score the entire inventory, then filter. No hidden paths or remote calls."""

from dataclasses import asdict, dataclass
from pathlib import Path
from typing import get_args

from . import __version__, aivss, cvss4
from .feeds import Feeds, load_feeds
from .models import Access, Asset, Band, Domain, Finding, Inventory, Policy, Reach, read_model
from .planner import MAX_BUDGET, frontier

DEFAULT_POLICY = Path(__file__).with_name("default.json")


@dataclass(frozen=True)
class Query:
    domain: tuple[Domain, ...] = ()
    reach: tuple[Reach, ...] = ()
    access: tuple[Access, ...] = ()
    agentic: bool = False
    kev: bool = False
    band: tuple[Band, ...] = ()

    def matches(self, row):
        asset = row["asset"]
        return (
            (not self.domain or asset["domain"] in self.domain)
            and (not self.reach or asset["reach"] in self.reach)
            and (not self.access or asset["access"] in self.access)
            and (not self.agentic or row["finding_aivss_max"] is not None)
            and (not self.kev or row["known_exploited"])
            and (not self.band or row["priority"]["band"] in self.band)
        )


def priority(score: float, asset: Asset, kev: bool, policy: Policy) -> dict:
    """Fixed-point arithmetic. Keep technical severity completely separate."""
    factors = {
        "reach": policy.reach[asset.reach],
        "access": policy.access[asset.access],
        "impact": policy.impact[asset.impact],
    }
    numerator = round(score * 10) * 10
    for factor in factors.values():
        numerator *= factor
    points = ((numerator + 500_000) // 1_000_000) / 10
    expedite = kev and policy.expedite_kev
    band = (
        "P0"
        if expedite or points >= 90
        else "P1"
        if points >= 70
        else "P2"
        if points >= 40
        else "P3"
    )
    return {"points": points, "band": band, "factors": factors, "kev_override": expedite}


def _assess(f: Finding, asset: Asset, feeds: Feeds, policy: Policy, attested: dict) -> dict:
    intel = feeds.lookup(f.cve)
    listed_on = intel["kev_added"] or attested.get(f.cve)
    known = bool(listed_on)
    paths = []
    review = []
    for p in f.paths:
        vector = p.cvss
        if a := p.agentic:
            e = a.exploitation
            if listed_on and (e.basis != "kev" or e.kev_added.isoformat() != listed_on):
                raise ValueError(
                    f"{f.id}/{p.id} — reconcile the matching KEV entry with exploit evidence"
                )
            if e.basis == "kev":
                known = True
                if intel["kev"] is False:
                    review.append(f"{p.id} — attested KEV listing missing from snapshot")
            if e.basis == "unresolved":
                review.append(f"{p.id} — resolve exploit maturity")
            vector = cvss4.resolve_e(vector, e.basis)
        conventional = cvss4.evaluate(vector)
        result = None
        severity = conventional["score"]
        if a:
            result = aivss.evaluate(severity, a.metrics.model_dump())
            severity = result["aivss_max"]
            if result["evidence_incomplete"]:
                review.append(
                    f"{p.id} — reassess {', '.join(result['x_metrics'])} by {a.reassess_by}"
                )
            if not severity:
                review.append(f"{p.id} — verify zero impact")
        paths.append(
            {
                **p.model_dump(mode="json", exclude={"cvss"} if p.chain else {"cvss", "chain"}),
                "cvss": conventional,
                "aivss": result,
                "severity": severity,
            }
        )

    paths.sort(key=lambda p: (-p["severity"], -p["cvss"]["score"], p["id"]))
    top = paths[0]
    score = top["severity"]
    return {
        **f.model_dump(mode="json", exclude={"asset", "paths"}),
        "asset": asset.model_dump(mode="json"),
        "paths": paths,
        "leading_path": top["id"],
        "tied_path_ids": [p["id"] for p in paths if p["severity"] == score],
        "severity": score,
        "finding_aivss_max": score if top["aivss"] else None,
        "intel": intel,
        "known_exploited": known,
        "kev_date": listed_on,
        "review": review,
        "priority": priority(score, asset, known, policy),
        "scenarios": [
            {
                "reach": r,
                "access": x,
                **priority(
                    score, asset.model_copy(update={"reach": r, "access": x}), known, policy
                ),
            }
            for r in get_args(Reach)
            for x in get_args(Access)
        ],
    }


def assess(
    inventory: Path,
    *,
    policy_path: Path = DEFAULT_POLICY,
    kev: Path | None = None,
    epss: Path | None = None,
    query: Query = Query(),
    budget: int = 5,
    catalog_feeds=None,
    compared: bool = False,
) -> dict:
    if type(budget) is not int or not 0 <= budget <= MAX_BUDGET:
        raise ValueError("budget must be in 0..20")
    data, source_hash = read_model(inventory, Inventory, compared=compared)
    policy, policy_hash = read_model(policy_path, Policy)
    feeds = (
        catalog_feeds({f.cve for f in data.findings if f.cve})
        if catalog_feeds
        else load_feeds(kev, epss)
    )
    assets = {asset.id: asset for asset in data.assets}
    systems = {s.id: s for s in data.systems}
    # A KEV listing applies to the CVE across paths and deployments.
    attested = {
        f.cve: p.agentic.exploitation.kev_added.isoformat()
        for f in data.findings
        for p in f.paths
        if p.agentic and p.agentic.exploitation.basis == "kev"
    }
    rows = []
    for f in data.findings:
        asset = assets[f.asset]
        try:
            row = _assess(f, asset, feeds, policy, attested)
        except ValueError as exc:
            raise ValueError(f"{f.id} — {exc}") from None
        if query.matches(row):
            row["system"] = systems[asset.system].model_dump()
            rows.append(row)
    rows.sort(
        key=lambda r: (r["priority"]["band"], -r["priority"]["points"], -r["severity"], r["id"])
    )
    used = {c for row in rows for c in row["mitigations"]}
    controls = [m for m in data.mitigations if m.id in used]
    warnings = []
    for name, meta in feeds.metadata.items():
        if meta and str(meta["date"]) > data.assessed_at.date().isoformat():
            warnings.append(f"{name.upper()} snapshot postdates assessment. Revalidate findings.")
    return {
        "report_version": "1.0",
        "tool": "Relay",
        "version": __version__,
        **data.model_dump(mode="json", exclude={"systems", "assets", "findings", "mitigations"}),
        "inventory_sha256": source_hash,
        "policy_sha256": policy_hash,
        "policy": policy.model_dump(),
        "feeds": feeds.metadata,
        "warnings": warnings,
        "query": asdict(query),
        "total": len(data.findings),
        "findings": rows,
        "mitigations": [m.model_dump() for m in controls],
        "plans": frontier(rows, controls),
        "budget": budget,
    }
