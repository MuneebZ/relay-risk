"""Baseline OWASP AIVSS v1.0 numeric fixtures and exhaustive profile checks."""

from itertools import product

import pytest

from relay.aivss import evaluate

KEYS = ("LC", "CP", "AP", "RH", "ES")


def profile(codes: str) -> dict[str, str]:
    return dict(zip(KEYS, codes, strict=True))


@pytest.mark.parametrize(
    ("score", "codes", "effect", "classes", "uplift", "severity"),
    [
        # OWASP §8.2, §8.3, §8.4 LOW-1 and AX-1
        (2.1, "DSLNM", "A2", ("A2", "A2"), (8, 8), (7.1, 7.1)),
        (7.8, "INNXM", "A1", ("A1", "A2"), (5, 9), (8.7, 9.5)),
        (2.1, "NNNXW", "AX", ("A0", "A1"), (2, 6), (2.1, 5.5)),
        # §6.9. An unknown RH can leave the class firm and U unresolved.
        (2.1, "NNLXW", "A2", ("A2", "A2"), (9, 10), (7.1, 7.1)),
        (2.1, "DNNXW", "A1", ("A1", "A2"), (6, 10), (5.5, 7.1)),
        (2.1, "DNNPX", "A1", ("A1", "A1"), (3, 6), (5.5, 5.5)),
        (7.8, "XNLPW", "A2", ("A2", "A2"), (9, 9), (9.5, 9.5)),
        (9.8, "MNNNW", "A0", ("A0", "A0"), (2, 2), (9.8, 9.8)),
        (6.1, "XXXXX", "AX", ("A0", "A2"), (0, 10), (6.1, 8.9)),
        # Even a tie on numeric severity can leave the class unresolved.
        (10.0, "XXXXX", "AX", ("A0", "A2"), (0, 10), (10.0, 10.0)),
    ],
)
def test_ranges(score, codes, effect, classes, uplift, severity):
    result = evaluate(score, profile(codes))
    assert result["effect_class"] == effect
    assert (result["class_min"], result["class_max"]) == classes
    assert (result["u_min"], result["u_max"]) == uplift
    assert (result["aivss_min"], result["aivss_max"]) == severity
    assert result["aivss"] == severity[0]
    assert result["u"] == (uplift[0] if uplift[0] == uplift[1] else None)
    assert result["provisional_class"] == (classes[0] != classes[1])
    assert result["provisional_u"] == (uplift[0] != uplift[1])
    assert result["evidence_incomplete"] == ("X" in codes)


@pytest.mark.parametrize(
    ("score", "a1", "a2", "adjacent_a2"),
    [
        (0.0, 0.0, 0.0, 7.1),
        (0.1, 5.5, 7.1, 0.0),
        (0.2, 5.5, 7.1, 0.0),
        (0.3, 5.5, 7.1, None),
        (3.7, 5.5, 7.1, None),
        (3.8, 5.5, 7.1, 8.9),
        (3.9, 5.5, 7.1, 8.9),
        (4.0, 7.5, 8.9, 7.1),
        (4.1, 7.5, 8.9, 7.1),
        (4.2, 7.5, 8.9, None),
        (6.9, 7.5, 8.9, 9.5),
        (7.0, 8.7, 9.5, 8.9),
        (8.9, 8.9, 9.5, 10.0),
        (9.0, 9.7, 10.0, 9.5),
        (9.9, 9.9, 10.0, None),
    ],
)
def test_table_12_and_adjacent_bands(score, a1, a2, adjacent_a2):
    assert evaluate(score, profile("DNNPN"))["aivss"] == a1
    result = evaluate(score, profile("ICNPN"))
    assert result["aivss"] == a2
    assert result["boundary_adjacent_aivss"] == adjacent_a2
    if score == 0:
        assert "Recheck" in result["rationale"]


def test_every_profile_matches_the_extremes_in_section_6_9():
    # Independent check of exhaustive completion via the endpoint rule.
    for values in product("DMINX", "CSNX", "LCNX", "DPNX", "WMNX"):
        data = dict(zip(KEYS, values, strict=True))
        lower = {k: "N" if v == "X" else v for k, v in data.items()}
        upper = {k: profile("DCLDW")[k] if v == "X" else v for k, v in data.items()}
        low, high = evaluate(5.0, lower), evaluate(5.0, upper)
        actual = evaluate(5.0, data)
        assert actual["class_min"] == low["effect_class"]
        assert actual["class_max"] == high["effect_class"]
        assert actual["u_min"] == low["u"]
        assert actual["u_max"] == high["u"]
        assert 5.0 <= actual["aivss_min"] <= actual["aivss_max"] <= 10
        assert actual["x_metrics"] == [k for k, v in data.items() if v == "X"]


def test_canonical_order_and_non_arithmetic_u():
    data = dict(reversed(list(profile("NNNDW").items())))
    result = evaluate(4.3, data)
    assert result["vector"] == "AIVSS:1.0/LC:N/CP:N/AP:N/RH:D/ES:W"
    assert result["u"] == 6
    assert result["aivss"] == 7.5
    data["ES"] = "N"
    assert result["metrics"]["ES"] == "W"
    assert evaluate(4.3, data)["aivss"] == result["aivss"]


@pytest.mark.parametrize("score", [None, True, "5", -0.1, 10.1, 4.01, float("nan"), float("inf")])
def test_invalid_score(score):
    with pytest.raises(ValueError):
        evaluate(score, profile("NNNNN"))


@pytest.mark.parametrize("replacement", [None, True, "x", "", "NM", ["N"], "?", "W"])
def test_invalid_metric(replacement):
    with pytest.raises(ValueError, match="LC"):
        evaluate(5, {**profile("NNNNN"), "LC": replacement})


@pytest.mark.parametrize("metrics", [{}, None, ["N"] * 5, {**profile("NNNNN"), "U": 8}])
def test_invalid_metric_set(metrics):
    with pytest.raises(ValueError):
        evaluate(5, metrics)
