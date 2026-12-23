"""Strict FIRST v4.0 vectors and the OWASP AIVSS v1.0 evidence mapping."""

from typing import Literal, TypedDict

from cvss import CVSS4
from cvss.constants4 import METRICS, METRICS_MANDATORY, METRICS_VALUE_NAMES

ExploitBasis = Literal["kev", "reported", "simplified", "public_poc", "checked_none", "unresolved"]

# An analyst attests to the highest applicable rung of AIVSS §7.1.
_EXPLOIT_MATURITY = {
    "kev": "A",
    "reported": "A",
    "simplified": "A",
    "public_poc": "P",
    "checked_none": "U",
    "unresolved": "X",
}
_ORDER = {name: index for index, name in enumerate(METRICS)}
# Environmental metrics run from CR through MSA, immediately before Safety.
_ENVIRONMENTAL = frozenset(METRICS[_ORDER["CR"] : _ORDER["S"]])
_PREFIX = "CVSS:4.0"


class Result(TypedDict):
    base: float
    score: float
    nomenclature: str
    vector: str


def _parse(vector: str) -> dict[str, str]:
    # The underlying scorer accepts reordered vectors. FIRST Table 23 forbids
    # them. Parse before scoring, including before any E insertion.
    if not isinstance(vector, str) or len(vector) > 256 or not vector.startswith(_PREFIX + "/"):
        raise ValueError("Expected a CVSS:4.0 vector of at most 256 characters")
    metrics: dict[str, str] = {}
    previous = -1
    for field in vector.split("/")[1:]:
        key, _, value = field.partition(":")
        if key not in _ORDER or value not in METRICS_VALUE_NAMES[key]:
            raise ValueError("Invalid CVSS v4.0 metric or value")
        if _ORDER[key] <= previous:
            raise ValueError(f"Duplicate or out-of-order CVSS v4.0 metric {key}")
        metrics[key] = value
        previous = _ORDER[key]
    missing = [key for key in METRICS_MANDATORY if key not in metrics]
    if missing:
        raise ValueError(f"Missing CVSS v4.0 Base metrics {', '.join(missing)}")
    return metrics


def resolve_e(vector: str, basis: ExploitBasis) -> str:
    """Fill missing E from attested evidence, rejecting explicit disagreements."""
    metrics = _parse(vector)
    if not isinstance(basis, str) or basis not in _EXPLOIT_MATURITY:
        raise ValueError("Expected an explicit exploit maturity evidence basis")
    expected = _EXPLOIT_MATURITY[basis]
    if "E" in metrics and metrics["E"] != expected:
        raise ValueError(f"CVSS E conflicts with {basis} evidence (requires E:{expected})")
    metrics["E"] = expected
    return _PREFIX + "".join(f"/{k}:{metrics[k]}" for k in METRICS if k in metrics)


def evaluate(vector: str) -> Result:
    """Compute Base separately from the full score, keeping explicit X for audit."""
    metrics = _parse(vector)
    assessed = {k for k, v in metrics.items() if v != "X"}
    label = "CVSS-B"
    if "E" in assessed:
        label += "T"
    if assessed & _ENVIRONMENTAL:
        label += "E"

    # CVSS4.scores()[0] reflects *all* supplied groups, despite its API name.
    base_vector = _PREFIX + "".join(f"/{k}:{metrics[k]}" for k in METRICS_MANDATORY)
    score = CVSS4(vector).scores()[0]
    base = score if base_vector == vector else CVSS4(base_vector).scores()[0]
    return {"base": base, "score": score, "nomenclature": label, "vector": vector}
