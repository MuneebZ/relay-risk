"""Exact, bounded maximum coverage for a single maintenance window."""

from .models import Mitigation

MAX_BUDGET = 20


def frontier(rows: list[dict], controls: list[Mitigation]) -> list[dict]:
    """Best set at each budget. One bit per finding prevents double counting."""
    options = []
    urgent = 0
    weights: dict[int, int] = {}
    for i, row in enumerate(rows):
        if row["priority"]["band"] == "P0":
            urgent |= 1 << i
        # Bit-sliced sum keeps evaluation fast even on dense, overlapping sets.
        weight = round(row["priority"]["points"] * 10)
        for bit in range(weight.bit_length()):
            if weight & (1 << bit):
                weights[bit] = weights.get(bit, 0) | (1 << i)
    for c in sorted(controls, key=lambda c: c.id):
        mask = sum(1 << i for i, r in enumerate(rows) if c.id in r["mitigations"])
        if mask:
            options.append((c.id, c.effort, mask))

    # Order by P0 count, points, total covered, then lower effort and lexical IDs.
    best = [None] * (MAX_BUDGET + 1)

    def visit(start, cost, covered, ids):
        points = sum((covered & mask).bit_count() << b for b, mask in weights.items())
        key = (-(urgent & covered).bit_count(), -points, -covered.bit_count(), cost, ids)
        if best[cost] is None or key < best[cost][0]:
            best[cost] = (key, covered)
        for i in range(start, len(options)):
            name, effort, mask = options[i]
            if cost + effort <= MAX_BUDGET and mask & ~covered:
                visit(i + 1, cost + effort, covered | mask, ids + (name,))

    visit(0, 0, 0, ())
    result = []
    for budget in range(MAX_BUDGET + 1):
        key, mask = min(item for item in best[: budget + 1] if item is not None)
        result.append(
            {
                "budget": budget,
                "spent": key[3],
                "mitigations": list(key[4]),
                "covered": [r["id"] for i, r in enumerate(rows) if mask & (1 << i)],
                "p0_covered": -key[0],
                "points": -key[1] / 10,
            }
        )
    return result
