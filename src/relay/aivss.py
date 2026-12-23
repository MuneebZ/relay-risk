"""OWASP AIVSS 1.0 numeric rules for a single assessed agentic path.

Sections 6.6-6.9 and Tables 11-12, baseline profile. See docs/aivss.md.
The caller owns evidence, scope and the independent FIRST CVSS v4.0 calculation.
"""

from bisect import bisect_left
from itertools import product
from typing import Any

# Explicit X means insufficient evidence. Missing metrics are input errors.
VALUES = {"LC": "NMID", "CP": "NSC", "AP": "NCL", "RH": "NPD", "ES": "NMW"}

# Table 11. Columns follow ES N, M, W. U is an ordinal only.
_UPLIFT = {
    "A0": (0, 1, 2),
    "A1": (3, 5, 6),
    "A2": (7, 8, 9),
    "A2+D": (8, 9, 10),
}

# Table 12. Row selection uses CVSS in tenths, avoiding float edge tests.
_UPPER = (0, 39, 69, 89, 100)
_CELLS = {
    "A1": (0.0, 5.5, 7.5, 8.7, 9.7),
    "A2": (0.0, 7.1, 8.9, 9.5, 10.0),
}


def _classify(lc: str, cp: str, ap: str, rh: str) -> tuple[str, str]:
    """Section 6.6. Positive evidence takes precedence over missing evidence."""
    language = lc in {"D", "I"}
    if ap == "L":
        return "A2", "Compromised intent crossed into another agent's trust domain."
    if language and cp == "C":
        return (
            "A2",
            "Language control coincides with persistent state across sessions.",
        )
    if language and rh == "D":
        return "A2", "Language control coincides with demonstrated reward hacking."

    factors = []
    if language:
        factors.append("language control")
    if cp in {"S", "C"}:
        factors.append("persistent context")
    if ap == "C":
        factors.append("contained propagation")
    if rh == "D":
        factors.append("demonstrated reward hacking")
    if factors:
        return "A1", "Evidence shows " + ", ".join(factors) + "."
    if "X" in (lc, cp, ap, rh):
        return "AX", "Evidence cannot yet establish or rule out an agentic effect."
    return "A0", "The assessed path meets no agentic uplift rule."


def _lookup(tenths: int, effect: str) -> float:
    cvss = tenths / 10
    if effect in {"A0", "AX"}:
        return cvss
    return max(cvss, _CELLS[effect][bisect_left(_UPPER, tenths)])


def _adjacent(tenths: int, effect: str) -> float | None:
    """Nearest score in a different band, up to two tenths away."""
    band = bisect_left(_UPPER, tenths)
    for delta in (-1, 1, -2, 2):
        near = tenths + delta
        if 0 <= near <= 100 and bisect_left(_UPPER, near) != band:
            return _lookup(near, effect)
    return None


def evaluate(score: float, metrics: dict[str, str]) -> dict[str, Any]:
    """Score a CVSS v4.0 result with LC, CP, AP, RH and ES already assessed.

    The observed AIVSS may be provisional. Use aivss_max for triage and
    display both endpoints. Never use the observed minimum to approve release.
    """
    if (
        isinstance(score, bool)
        or not isinstance(score, (float, int))
        or not 0 <= score <= 10
        or round(score, 1) != score
    ):
        raise ValueError("Expected a CVSS v4.0 score in tenths from 0.0 to 10.0")
    if not isinstance(metrics, dict) or metrics.keys() != VALUES.keys():
        raise ValueError("Expected exactly LC, CP, AP, RH and ES")
    for name, choices in VALUES.items():
        value = metrics[name]
        if not isinstance(value, str) or len(value) != 1 or value not in choices + "X":
            raise ValueError(f"Invalid {name} category. Choose one of {choices} or X")

    tenths = round(score * 10)
    effect, reason = _classify(metrics["LC"], metrics["CP"], metrics["AP"], metrics["RH"])
    missing = [k for k in VALUES if metrics[k] == "X"]

    # At most 324 completions. Keep RH paired with the class it actually
    # produced, since RH:D selects a different A2 row in Table 11.
    classes: set[str] = set()
    uplifts: set[int] = set()
    completions = [VALUES[k] if k in missing else metrics[k] for k in VALUES]
    for lc, cp, ap, rh, es in product(*completions):
        resolved, _ = _classify(lc, cp, ap, rh)
        classes.add(resolved)
        row = "A2+D" if resolved == "A2" and rh == "D" else resolved
        uplifts.add(_UPLIFT[row][VALUES["ES"].index(es)])

    # Only A0, A1 and A2 occur in complete assignments.
    low, high = min(classes), max(classes)
    minimum, maximum = _lookup(tenths, low), _lookup(tenths, high)
    if low != high:
        reason += f" Triage at {maximum:.1f} until the evidence is complete."
    if not tenths and effect in {"A1", "A2"}:
        reason += " Recheck and explain the absence of CVSS impact before publication."
    return {
        "vector": "AIVSS:1.0" + "".join(f"/{k}:{metrics[k]}" for k in VALUES),
        "metrics": {k: metrics[k] for k in VALUES},
        "effect_class": effect,
        "class_min": low,
        "class_max": high,
        "aivss": minimum,
        "aivss_min": minimum,
        "aivss_max": maximum,
        "u": min(uplifts) if len(uplifts) == 1 else None,
        "u_min": min(uplifts),
        "u_max": max(uplifts),
        "x_metrics": missing,
        "evidence_incomplete": bool(missing),
        "provisional_class": low != high,
        "provisional_u": len(uplifts) > 1,
        "boundary_adjacent_aivss": _adjacent(tenths, effect),
        "rationale": reason,
    }
