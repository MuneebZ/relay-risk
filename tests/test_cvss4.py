"""Cross-check FIRST examples and OWASP AIVSS 1.0 reference outcomes."""

import pytest

from relay import aivss
from relay.cvss4 import evaluate, resolve_e

BASE = "CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"


@pytest.mark.parametrize(
    ("suffix", "score", "label"),
    [
        ("", 8.6, "CVSS-B"),
        ("/S:P", 8.6, "CVSS-B"),
        ("/MSI:S/S:P", 9.7, "CVSS-BE"),
        ("/E:A/MSI:S", 9.7, "CVSS-BTE"),
        ("/E:A/CR:X/MSI:X", 8.6, "CVSS-BT"),
        ("/E:X/IR:X/S:P/AU:Y/R:A/V:C/RE:M/U:Amber", 8.6, "CVSS-B"),
    ],
)
def test_safety_and_explicit_defaults(suffix, score, label):
    # FIRST Examples, insulin pump. Only the environmental safety metric
    # changes the numeric result. Supplemental Safety is context.
    assert evaluate(BASE + suffix) == {
        "base": 8.6,
        "score": score,
        "nomenclature": label,
        "vector": BASE + suffix,
    }


def test_first_elevator_example():
    vector = (
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"
        "/E:P/CR:L/IR:H/AR:L/MAV:L/MAC:H/MAT:N/MPR:N/MUI:N/MVC:N/MVI:H/MVA:L"
        "/MSC:N/MSI:S/MSA:L"
    )
    result = evaluate(vector)
    assert (result["base"], result["score"], result["nomenclature"]) == (
        9.4,
        7.0,
        "CVSS-BTE",
    )


def test_zero_environmental_impact_preserves_base():
    vector = "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A/MVC:N/MVI:N/MVA:N"
    result = evaluate(vector)
    assert (result["base"], result["score"]) == (8.5, 0.0)


@pytest.mark.parametrize(
    "vector",
    [
        None,
        [],
        "",
        BASE.replace("4.0", "3.1"),
        BASE.replace("AV:A/AC:L", "AC:L/AV:A"),
        BASE.replace("AT:N/", ""),
        BASE.replace("SI:N", "SI:S"),
        BASE.replace("AT:N", "AT:X"),
        BASE + "/E:P/E:P",
        BASE + "/E:P/E:X",
        BASE + "/IR:H/E:A",
        BASE + "/S:X/AR:X",
        BASE + "/",
        BASE + "/MSI:S\n",
        BASE + "/E:P:X",
        BASE + "/U:RED",
        BASE + "/LC:D",
        BASE + " " * 257,
    ],
)
def test_invalid_vector_rejected_before_scoring(vector):
    with pytest.raises(ValueError):
        evaluate(vector)
    with pytest.raises(ValueError):
        resolve_e(vector, "reported")


@pytest.mark.parametrize(
    ("basis", "value"),
    [
        ("kev", "A"),
        ("reported", "A"),
        ("simplified", "A"),
        ("public_poc", "P"),
        ("checked_none", "U"),
        ("unresolved", "X"),
    ],
)
def test_evidence_resolution(basis, value):
    enriched = f"{BASE}/E:{value}/CR:H/S:P"
    assert resolve_e(BASE + "/CR:H/S:P", basis) == enriched
    assert resolve_e(enriched, basis) == enriched
    for conflict in set("APUX") - {value}:
        with pytest.raises(ValueError, match="conflicts"):
            resolve_e(f"{BASE}/E:{conflict}", basis)


@pytest.mark.parametrize("basis", [None, [], "", "poc", "none"])
def test_no_implicit_evidence(basis):
    with pytest.raises(ValueError):
        resolve_e(BASE, basis)


def test_exploit_maturity_sensitivity():
    # Teaching example in OWASP AIVSS 1.0 §8.2. Both threat states share a Base.
    vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:L/VA:N/SC:N/SI:L/SA:N"
    poc = evaluate(resolve_e(vector, "public_poc"))
    active = evaluate(resolve_e(vector, "reported"))
    assert poc["base"] == active["base"] == 5.3
    assert (poc["score"], active["score"]) == (2.1, 5.3)


# OWASP AIVSS 1.0 §8.4 Table 15, synthetic reference cases. Input groups
# correspond to exploitability, vulnerable and subsequent impacts, then E.
@pytest.mark.parametrize(
    ("cvss", "agentic", "expected_cvss", "effect", "u", "score"),
    [
        ("NLNNN HHN HLN P", "DSCNM", 9.2, "A1", 5, 9.7),
        ("NLNLN HHN HNN P", "INNNM", 8.3, "A1", 5, 8.7),
        ("NLNHN HHH HHH A", "MNNNM", 9.4, "A0", 1, 9.4),
        ("NHPNN HHN HLN P", "INNNW", 8.8, "A1", 6, 8.8),
        ("NLNNN HHH NNN P", "DNNPM", 8.9, "A1", 5, 8.9),
        ("NHNNN HLL HNN P", "DCNNW", 7.8, "A2", 9, 9.5),
        ("ALNNN LHN HLN P", "ISLNW", 7.1, "A2", 9, 9.5),
        ("NLPNN NHH HHL P", "ISLPW", 7.9, "A2", 9, 9.5),
        ("NLPNP LHN HNN P", "DNCDN", 5.7, "A2", 8, 8.9),
        ("NLNLN HHH HHH A", "DCLDW", 9.4, "A2", 10, 10.0),
    ],
    ids=[f"ASI{i:02}" for i in range(1, 11)],
)
def test_owasp_reference_pipeline(cvss, agentic, expected_cvss, effect, u, score):
    keys = ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA", "E"]
    pairs = zip(keys, cvss.replace(" ", ""), strict=True)
    vector = "CVSS:4.0" + "".join(f"/{key}:{value}" for key, value in pairs)
    result = evaluate(vector)
    assert (result["nomenclature"], result["score"]) == ("CVSS-BT", expected_cvss)
    metrics = dict(zip(["LC", "CP", "AP", "RH", "ES"], agentic, strict=True))
    profile = aivss.evaluate(result["score"], metrics)
    assert (profile["effect_class"], profile["u"], profile["aivss"]) == (
        effect,
        u,
        score,
    )
