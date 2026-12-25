"""A disagreement in rank need not change the selected controls."""

import json
from pathlib import Path

import pytest

from relay.cli import main
from relay.engine import assess
from relay.review import agreement, compare

EX = Path(__file__).resolve().parents[1] / "examples"
SITE = EX / "site.json"
FEEDS = {"kev": EX / "kev.json", "epss": EX / "epss.csv"}


def altered(tmp_path, finding):
    data = json.loads(SITE.read_bytes())
    row = next(f for f in data["findings"] if f["id"] == finding)
    path = next(p for p in row["paths"] if p["agentic"]["metrics"]["CP"] == "C")
    path["agentic"]["metrics"]["CP"] = "S"
    data["assessor"] = "Private review"
    file = tmp_path / "other"
    file.write_text(json.dumps(data), encoding="utf8")
    return file


def test_rank_change_without_plan_change(tmp_path):
    result = compare(SITE, altered(tmp_path, "R-01"), **FEEDS)
    assert result["top_three"]["right"] == ["R-02", "R-01", "R-03"]
    assert result["top_three"]["in_common"] == 3 and not result["changed_control_sets"]
    assert result["metrics"]["CP"] == {
        "pairs": 4,
        "agree": 3,
        "fraction": 0.75,
        "kappa": 0.6364,
        "includes_x": 0,
    }
    assert result["metrics"]["LC"]["kappa"] is None and result["metrics"]["AP"]["includes_x"] == 1
    assert "Private review" not in str(result)


def test_plan_change_without_top_change(tmp_path):
    result = compare(SITE, altered(tmp_path, "R-09"), **FEEDS)
    assert result["top_three"]["left"] == result["top_three"]["right"]
    assert [r["budget"] for r in result["changed_control_sets"]] == [12]


def test_same_evidence_required(tmp_path, capsys):
    other = altered(tmp_path, "R-09")
    data = json.loads(other.read_bytes())
    data["findings"][0]["consequence"] = "Different"
    other.write_text(json.dumps(data), encoding="utf8")
    with pytest.raises(ValueError, match="freeze evidence"):
        compare(SITE, other)
    assert main(["compare", str(SITE), str(SITE)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["disagreements"] == result["decision_changes"] == []


def test_agreement_cases():
    assert agreement([])["kappa"] is None
    assert agreement([("A", "B"), ("B", "A")])["kappa"] == -1
    assert agreement([("A", "A"), ("B", "B")])["kappa"] == 1


def test_raters_can_disagree_with_a_rating_that_a_step_cites(tmp_path):
    data = json.loads(SITE.read_bytes())
    path = data["findings"][0]["paths"][0]
    path["agentic"]["metrics"]["CP"] = "N"
    other = tmp_path / "other.json"
    other.write_text(json.dumps(data), encoding="utf-8")
    result = compare(SITE, other)
    assert [c["metric"] for c in result["disagreements"]] == ["CP"]
    with pytest.raises(ValueError, match="rated N"):
        assess(other)


@pytest.mark.parametrize(
    ("edit", "message"),
    [
        (lambda path: path.update(chain="text"), "valid array"),
        (lambda path: path["chain"][2]["link"].update(controls=["C99"]), "control outside"),
        (lambda path: path["chain"][1]["link"].update(verb="rewrites"), "freeze evidence"),
    ],
)
def test_comparison_checks_the_declared_steps(tmp_path, edit, message):
    data = json.loads(SITE.read_bytes())
    edit(data["findings"][0]["paths"][0])
    other = tmp_path / "other.json"
    other.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        compare(SITE, other)
