"""Compare two codings of the same evidence without leaking assessor names."""

from collections import Counter
from pathlib import Path

from .engine import DEFAULT_POLICY, assess
from .models import Inventory, Metrics, read_model


def agreement(pairs):
    """Nominal Cohen's kappa. Treat X as an explicit, meaningful label."""
    n = len(pairs)
    left = Counter(a for a, _ in pairs)
    right = Counter(b for _, b in pairs)
    same = sum(a == b for a, b in pairs)
    chance = sum(left[k] * right[k] for k in left)
    return {
        "pairs": n,
        "agree": same,
        "fraction": round(same / n, 4) if n else None,
        "kappa": round((same * n - chance) / (n * n - chance), 4) if chance != n * n else None,
        "includes_x": sum("X" in pair for pair in pairs),
    }


def _extract(path, options):
    # Declared steps cite ratings. Raters may disagree with one, so leave the steps out.
    model, digest = read_model(path, Inventory, steps=False)
    evidence = model.model_dump(exclude={"assessor"})
    ratings = {}
    for finding in evidence["findings"]:
        for route in finding["paths"]:
            if agent := route["agentic"]:
                ratings[(finding["id"], route["id"])] = agent.pop("metrics")
    report = assess(path, steps=False, **options)
    if digest != report["inventory_sha256"]:
        raise ValueError("inventory changed during comparison")
    decisions = {}
    for rank, r in enumerate(report["findings"], 1):
        decisions[r["id"]] = {
            "rank": rank,
            "band": r["priority"]["band"],
            "points": r["priority"]["points"],
            "severity": r["severity"],
            "path": r["leading_path"],
            "review": bool(r["review"]),
        }
    return evidence, ratings, report, decisions


def compare(left: Path, right: Path, *, policy_path=DEFAULT_POLICY, kev=None, epss=None):
    options = {"policy_path": policy_path, "kev": kev, "epss": epss}
    base, a, r1, d1 = _extract(left, options)
    other, b, r2, d2 = _extract(right, options)
    if base != other or r1["policy_sha256"] != r2["policy_sha256"] or r1["feeds"] != r2["feeds"]:
        raise ValueError(
            "freeze evidence, ordering, policy and feeds. Only assessor and agentic metrics may differ"
        )
    if not a:
        raise ValueError("no paired agentic paths")
    metrics = {}
    changes = []
    for metric in Metrics.model_fields:
        metrics[metric] = agreement([(a[k][metric], b[k][metric]) for k in a])
        for k in a:
            if a[k][metric] != b[k][metric]:
                changes.append(
                    {
                        "finding": k[0],
                        "path": k[1],
                        "metric": metric,
                        "left": a[k][metric],
                        "right": b[k][metric],
                    }
                )
    top1, top2 = list(d1)[:3], list(d2)[:3]
    return {
        "synthetic": base["synthetic"],
        "version": r1["version"],
        "input_sha256": [r1["inventory_sha256"], r2["inventory_sha256"]],
        "policy_sha256": r1["policy_sha256"],
        "feeds": r1["feeds"],
        "warnings": r1["warnings"],
        "metrics": metrics,
        "disagreements": changes,
        "top_three": {"left": top1, "right": top2, "in_common": len(set(top1) & set(top2))},
        "decision_changes": [
            {"id": k, "left": d1[k], "right": d2[k]} for k in d1 if d1[k] != d2[k]
        ],
        "changed_control_sets": [
            {"budget": p["budget"], "left": p["mitigations"], "right": q["mitigations"]}
            for p, q in zip(r1["plans"], r2["plans"], strict=True)
            if p["mitigations"] != q["mitigations"]
        ],
    }
