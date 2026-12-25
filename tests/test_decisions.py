"""Decisions the cold-store example must keep, whatever the interface looks like.

These values were frozen before the interface changed. A different number here is a
changed decision. Explain it in the changelog before updating the expectation.
"""

import json
import runpy
from pathlib import Path

import pytest
from test_planner import exhaustive

from relay.engine import assess
from relay.models import Inventory, read_model

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "examples/site.json"
SNAPSHOTS = {"kev": ROOT / "examples/kev.json", "epss": ROOT / "examples/epss.csv"}

QUEUE = [
    ("R-01", "P0", 112.1),
    ("R-02", "P0", 104.4),
    ("R-03", "P1", 76.7),
    ("R-08", "P2", 69.0),
    ("R-04", "P2", 63.9),
    ("R-09", "P2", 63.9),
    ("R-07", "P2", 53.6),
    ("R-06", "P2", 47.2),
    ("R-05", "P2", 43.7),
]


@pytest.fixture(scope="module")
def report():
    return assess(SITE, **SNAPSHOTS)


def test_queue_order_bands_and_points(report):
    assert [
        (r["id"], r["priority"]["band"], r["priority"]["points"]) for r in report["findings"]
    ] == QUEUE
    agent, gateway = report["findings"][:2]
    assert (agent["asset"]["reach"], gateway["asset"]["reach"]) == (
        "internal-only",
        "internet-facing",
    )
    leading = agent["paths"][0]
    assert (leading["id"], leading["cvss"]["nomenclature"]) == ("retained", "CVSS-BT")
    assert (leading["cvss"]["score"], leading["aivss"]["aivss_max"]) == (5.5, 8.9)


def test_missing_evidence_stays_missing(report):
    row = next(r for r in report["findings"] if r["id"] == "R-04")
    result = row["paths"][0]["aivss"]
    assert result["x_metrics"] == ["AP", "RH"]
    assert (result["aivss_min"], result["aivss_max"]) == (5.5, 7.1)
    assert row["severity"] == 7.1
    assert row["paths"][0]["agentic"]["reassess_by"] == "2026-12-15"
    assert row["review"] == ["main — reassess AP, RH by 2026-12-15"]


def test_every_budget_matches_exhaustive_search(report):
    controls = read_model(SITE, Inventory)[0].mitigations
    assert report["plans"] == exhaustive(report["findings"], controls)
    plans = {p["budget"]: p for p in report["plans"]}
    assert plans[0]["covered"] == plans[0]["mitigations"] == []
    assert (plans[2]["mitigations"], plans[2]["covered"]) == (["C03"], ["R-02"])
    assert plans[5]["mitigations"] == ["C03", "C06"]
    assert plans[5]["covered"] == ["R-01", "R-02", "R-04"]
    assert (plans[5]["p0_covered"], plans[5]["points"]) == (2, 280.4)


def test_one_changed_assumption_moves_the_right_decision():
    replay = runpy.run_path(str(ROOT / "tools/review_demo.py"))["run"]()
    rank = replay["examples"]["R-01/retained/CP/C-S"]
    moved = {row["id"]: row for row in rank["decision_changes"]}
    assert moved["R-01"]["right"]["points"] == 94.5
    assert rank["top_three"]["right"][:2] == ["R-02", "R-01"]
    assert rank["changed_control_sets"] == []
    plan = replay["examples"]["R-09/main/CP/C-S"]
    assert plan["top_three"]["left"] == plan["top_three"]["right"]
    assert [p["budget"] for p in plan["changed_control_sets"]] == [12]
    saved = json.loads((ROOT / "docs/checks/sensitivity.json").read_bytes())
    assert saved == json.loads(json.dumps(replay))
