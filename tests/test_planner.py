"""Check the bitset planner against ordinary exhaustive set coverage."""

from decimal import Decimal
from itertools import combinations
from random import Random

import pytest

from relay.models import Mitigation
from relay.planner import MAX_BUDGET, frontier


def control(name, effort):
    return Mitigation(id=name, name=name, action="Change", verify="Check", effort=effort)


def finding(name, points, actions, band="P2"):
    return {"id": name, "priority": {"points": points, "band": band}, "mitigations": actions}


def exhaustive(rows, controls):
    """Enumerate every subset, including redundant actions and unused controls."""
    options = []
    for size in range(len(controls) + 1):
        for chosen in combinations(controls, size):
            actions = {c.id for c in chosen}
            covered = [r for r in rows if actions.intersection(r["mitigations"])]
            urgent = sum(r["priority"]["band"] == "P0" for r in covered)
            points = sum(Decimal(str(r["priority"]["points"])) for r in covered)
            effort = sum(c.effort for c in chosen)
            options.append(
                {
                    "spent": effort,
                    "mitigations": sorted(actions),
                    "covered": [r["id"] for r in covered],
                    "p0_covered": urgent,
                    "points": float(points),
                }
            )

    def rank(plan):
        return (
            -plan["p0_covered"],
            -plan["points"],
            -len(plan["covered"]),
            plan["spent"],
            plan["mitigations"],
        )

    return [
        {"budget": budget, **min((p for p in options if p["spent"] <= budget), key=rank)}
        for budget in range(MAX_BUDGET + 1)
    ]


def test_empty_queue_and_unused_controls():
    assert MAX_BUDGET == 20
    for controls in ([], [control("unused", 1)]):
        plans = frontier([], controls)
        assert plans == exhaustive([], controls)
        assert all(plan["spent"] == 0 and plan["covered"] == [] for plan in plans)


def test_p0_coverage_outranks_points_and_plans_need_not_be_nested():
    rows = [
        finding("expedited", 0, ["C"], "P0"),
        finding("critical", 99, ["A"], "P0"),
        finding("another", 0.1, ["C"], "P0"),
        finding("normal", 80, ["B"], "P1"),
        finding("extra", 80, ["B"], "P1"),
    ]
    controls = [control("A", 1), control("B", 1), control("C", 2)]
    plans = frontier(rows, controls)
    assert plans == exhaustive(rows, controls)
    assert plans[1]["mitigations"] == ["A"]
    assert plans[2]["mitigations"] == ["C"]
    assert plans[2]["p0_covered"] == 2
    assert plans[2]["points"] == 0.1


def test_shared_mitigations_cover_each_finding_once():
    rows = [
        finding("shared", 99.9, ["A", "B"], "P0"),
        finding("second", 12.2, ["A"]),
        finding("third", 31.1, ["B"]),
        finding("fourth", 39.9, ["C"]),
    ]
    controls = [control("A", 1), control("B", 1), control("C", 1)]
    plans = frontier(rows, controls)
    assert plans == exhaustive(rows, controls)
    assert plans[2]["mitigations"] == ["B", "C"]
    assert plans[3]["points"] == 183.1
    assert plans[3]["p0_covered"] == 1


def test_count_then_effort_then_lexical_id_break_equal_point_ties():
    rows = [
        finding("one", 60.2, ["A"]),
        finding("two", 30.1, ["B", "D", "C"]),
        finding("three", 30.1, ["B", "D", "C"]),
    ]
    controls = [control("D", 7), control("C", 7), control("B", 8), control("A", 6)]
    plans = frontier(rows, controls)
    assert plans == exhaustive(rows, controls)
    assert plans[8]["mitigations"] == ["C"]
    assert frontier(rows, controls[::-1]) == plans


def test_largest_allowed_queue_and_budget_boundary():
    controls = [control(f"M{i:02}", 1) for i in range(15)] + [control("large", 20)]
    rows = [finding(str(i), 80.1, [f"M{i % 15:02}"], "P1") for i in range(499)]
    rows.append(finding("urgent", 800.0, ["large"], "P0"))
    plans = frontier(rows, controls)
    assert plans[0]["spent"] == 0
    assert plans[19]["spent"] == 15
    assert len(plans[19]["covered"]) == 499
    assert plans[19]["points"] == 39969.9
    assert plans[20]["covered"] == ["urgent"]


@pytest.mark.parametrize("seed", [7, 43, 101])
def test_all_budgets_match_exhaustive_search(seed):
    rng = Random(seed)
    for _ in range(12):
        ids = list("abcdefgh")[: rng.randint(2, 8)]
        controls = [control(name, rng.randint(1, 10)) for name in ids]
        rng.shuffle(controls)
        rows = [
            finding(
                str(i),
                rng.randint(0, 8000) / 10,
                rng.sample(ids, rng.randint(1, min(4, len(ids)))),
                rng.choice(["P0", "P1", "P2", "P3"]),
            )
            for i in range(rng.randint(1, 20))
        ]
        assert frontier(rows, controls) == exhaustive(rows, controls)
