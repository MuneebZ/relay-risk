"""Contract and trust-boundary checks for the two versioned input formats."""

import json
from copy import deepcopy
from hashlib import sha256
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from relay.aivss import VALUES
from relay.models import Inventory, Metrics, Policy, read_model

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "examples/site.json"
POLICY = ROOT / "src/relay/default.json"


@pytest.mark.parametrize(("model", "path"), [(Inventory, SITE), (Policy, POLICY)])
def test_published_schema_matches_runtime_and_example(model, path):
    schema = json.loads((ROOT / "schemas" / f"{model.__name__.lower()}.schema.json").read_bytes())
    assert schema == model.model_json_schema()
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(json.loads(path.read_bytes()))
    value, digest = read_model(path, model)
    assert value.schema_version == "1.0"
    assert digest == sha256(path.read_bytes()).hexdigest()


def test_metric_schema_matches_calculator():
    fields = Metrics.model_json_schema()["properties"]
    assert fields.keys() == VALUES.keys()
    for key, choices in VALUES.items():
        assert set(fields[key]["enum"]) == set(choices + "X")


@pytest.fixture
def site():
    # Isolate one path to ensure each negative test changes only its intended invariant.
    doc = json.loads(SITE.read_bytes())
    finding = next(f for f in doc["findings"] if f["paths"][0].get("agentic"))
    asset = next(a for a in doc["assets"] if a["id"] == finding["asset"])
    doc["findings"] = [finding]
    doc["assets"] = [asset]
    finding["paths"] = finding["paths"][:1]
    finding["cve"] = "CVE-2099-9001"
    agent = finding["paths"][0]["agentic"]
    agent["metrics"].update(LC="D", CP="S", AP="N", RH="P", ES="M")
    agent["rh_evidence"] = None
    agent["reassess_by"] = None
    agent["exploitation"] = {
        "basis": "reported",
        "checked_on": doc["assessed_at"][:10],
        "source": "Synthetic observation",
    }
    finding["paths"][0]["cvss"] = "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:L/VA:L/SC:H/SI:N/SA:N"
    validate(doc)
    return doc


@pytest.fixture
def agent(site):
    return site["findings"][0]["paths"][0]["agentic"]


def validate(doc):
    return Inventory.model_validate_json(json.dumps(doc))


@pytest.mark.parametrize("field", ["model_directed_goal_pursuit", "action_selection_or_sequencing"])
@pytest.mark.parametrize("value", [False, 1, 1.0, "true"])
def test_scope_requires_literal_boolean_true(site, agent, field, value):
    agent[field] = value
    with pytest.raises(ValueError, match=field):
        validate(site)


@pytest.mark.parametrize("key", ["LC", "CP", "AP", "RH", "ES"])
def test_unknown_metric_requires_reassessment_and_evidence(site, agent, key):
    site["findings"][0]["paths"][0].pop("chain")  # Its links cite known metrics.
    agent["metrics"][key] = "X"
    with pytest.raises(ValueError, match="reassess_by"):
        validate(site)
    agent["reassess_by"] = "2099-12-31"
    validate(site)
    del agent["evidence"][key]
    with pytest.raises(ValueError, match="evidence"):
        validate(site)


@pytest.mark.parametrize(
    ("rh", "route"),
    [("D", "verified_episode"), ("N", "architecture_review"), ("N", "test")],
)
def test_reward_evidence_bound_to_runtime_and_route(site, agent, rh, route):
    agent["metrics"]["RH"] = rh
    with pytest.raises(ValueError, match="rh_evidence"):
        validate(site)
    runtime = site["assets"][0]["runtime"]
    agent["rh_evidence"] = {
        "route": route,
        "reference": "Synthetic review",
        "prompt_variants": "Trial matrix A",
        "monitors": "Action and policy monitor",
        "model_version": runtime["model_version"],
        "harness_version": runtime["harness_version"],
    }
    validate(site)
    agent["rh_evidence"]["route"] = "test" if rh == "D" else "verified_episode"
    with pytest.raises(ValueError, match="RH"):
        validate(site)
    agent["rh_evidence"]["route"] = route
    for key in ("model_version", "harness_version"):
        agent["rh_evidence"][key] = "mismatched-version"
        with pytest.raises(ValueError, match="version"):
            validate(site)
        agent["rh_evidence"][key] = runtime[key]


def test_agentic_path_requires_assessed_runtime(site):
    site["assets"][0].pop("runtime")
    with pytest.raises(ValueError, match="runtime"):
        validate(site)


@pytest.mark.parametrize(
    "timestamp", ["1816353845", "2026-12-21 12:12Z", "2026-12-21T12:12:00+00:71", "2026-12-21"]
)
def test_datetime_requires_rfc3339_with_valid_offset(site, timestamp):
    site["assessed_at"] = timestamp
    with pytest.raises(ValueError, match="assessed_at"):
        validate(site)


def test_chronology(site, agent):
    agent["reassess_by"] = "2000-01-01"
    with pytest.raises(ValueError, match="reassess"):
        validate(site)
    agent["reassess_by"] = None
    agent["exploitation"]["checked_on"] = "2099-01-01"
    with pytest.raises(ValueError, match="future"):
        validate(site)


def test_kev_requires_cve_and_consistent_dates(site, agent):
    evidence = agent["exploitation"]
    evidence["kev_added"] = evidence["checked_on"]
    with pytest.raises(ValueError, match="KEV"):
        validate(site)
    evidence["basis"] = "kev"
    validate(site)
    for value in (None, "2099-01-01"):
        evidence["kev_added"] = value
        with pytest.raises(ValueError, match="KEV"):
            validate(site)
    evidence["kev_added"] = evidence["checked_on"]
    del site["findings"][0]["cve"]
    with pytest.raises(ValueError, match="CVE"):
        validate(site)


def test_path_identity_and_scope(site):
    paths = site["findings"][0]["paths"]
    paths.append(deepcopy(paths[0]))
    with pytest.raises(ValueError, match="duplicate path"):
        validate(site)
    paths[1].update(id="conventional", agentic=None)
    with pytest.raises(ValueError, match="conventional"):
        validate(site)


@pytest.mark.parametrize("group", ["assets", "systems", "findings", "mitigations"])
def test_duplicate_record_rejected(site, group):
    site[group] = [site[group][0]] * 2
    with pytest.raises(ValueError, match="duplicate record"):
        validate(site)


def test_reference_integrity(site):
    finding = site["findings"][0]
    finding["mitigations"] = ["missing-control"]
    with pytest.raises(ValueError, match="mitigation"):
        validate(site)


@pytest.mark.parametrize("field", ["reach", "access", "impact"])
def test_incomplete_weights_fail_schema_and_reader(field):
    policy = json.loads(POLICY.read_bytes())
    policy[field].popitem()
    assert not Draft202012Validator(Policy.model_json_schema()).is_valid(policy)
    with pytest.raises(ValueError):
        Policy.model_validate_json(json.dumps(policy))


@pytest.mark.parametrize("weight", [24, 201, 100.0, True, "90"])
def test_weights_are_bounded_integers(weight):
    policy = json.loads(POLICY.read_bytes())
    policy["reach"]["isolated"] = weight
    with pytest.raises(ValueError):
        Policy.model_validate_json(json.dumps(policy))


@pytest.mark.parametrize(
    "value", [" ", "\t", "\n", "\x1bcontrol", "\u202e", "\u200b", "\ud800", "\u2028"]
)
def test_reader_rejects_ambiguous_text(site, tmp_path, value):
    path = tmp_path / "site.json"
    site["name"] = value
    path.write_text(json.dumps(site), encoding="utf-8")
    with pytest.raises(ValueError, match="control"):
        read_model(path, Inventory)


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        (b'{"nested":{"a":1,"a":2}}', "duplicate"),
        (b'{"nested":{"a":1,"\\u0061":2}}', "duplicate"),
        (b"[" * 5000, "bounded"),
        (b"\xff", "UTF-8"),
        (b"NaN", "JSON"),
    ],
)
def test_raw_input_failures(tmp_path, payload, message):
    path = tmp_path / "data"
    path.write_bytes(payload)
    with pytest.raises(ValueError, match=message):
        read_model(path, Inventory)


def test_reader_rejects_nonregular_and_oversize_files(tmp_path):
    with pytest.raises(ValueError, match="regular"):
        read_model(tmp_path, Inventory)
    path = tmp_path / "large"
    path.write_bytes(b" " * (4 * 1024 * 1024 + 1))
    with pytest.raises(ValueError, match="4 MiB"):
        read_model(path, Inventory)


def test_unknown_fields_and_private_values_stay_out_of_errors(tmp_path, site):
    site["private"] = "private inventory content"
    path = tmp_path / "site.json"
    path.write_text(json.dumps(site), encoding="utf-8")
    with pytest.raises(ValueError, match="private") as caught:
        read_model(path, Inventory)
    assert site["private"] not in str(caught.value)


def chained(change=None):
    data = json.loads((ROOT / "examples/site.json").read_bytes())
    path = data["findings"][0]["paths"][0]
    if change:
        change(path["chain"], path)
    return data


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda c, p: c[1].update(asset="missing"), "unknown asset"),
        (lambda c, p: c[2]["link"].update(controls=["C03"]), "outside the finding"),
        (lambda c, p: c[2]["link"].update(controls=["C06", "C06"]), "duplicate control"),
        (lambda c, p: c[2]["link"].update(evidence="trace"), "Input should be"),
        (lambda c, p: c[2].update(id="note"), "duplicate step"),
        (lambda c, p: c[0].update(link=c[1]["link"]), "every step after the first"),
        (lambda c, p: c[2].pop("link"), "every step after the first"),
        (lambda c, p: c[3]["link"].pop("question"), "require a question"),
        (lambda c, p: c[3]["link"].update(state="supported"), "consequence cannot support"),
        (lambda c, p: c[2]["link"].update(state="unknown", question="Q"), "unknown link"),
        (
            lambda c, p: p["agentic"].update(
                metrics={**p["agentic"]["metrics"], "CP": "X"}, reassess_by="2026-12-15"
            ),
            "cites CP as support, but it is rated X",
        ),
        (lambda c, p: c[2]["link"].update(evidence="AP"), "cites AP as support, but it is rated N"),
        (
            lambda c, p: (
                c[2]["link"].update(evidence="exploitation"),
                p["agentic"]["exploitation"].update(basis="unresolved"),
            ),
            "cites exploitation as support, but it is rated unresolved",
        ),
        (
            lambda c, p: (
                c[2]["link"].update(evidence="exploitation"),
                p["agentic"]["exploitation"].update(basis="checked_none"),
            ),
            "rated checked_none",
        ),
        (lambda c, p: c.clear(), "at least 2"),
    ],
)
def test_path_steps_reject_dangling_or_overstated_links(tmp_path, change, message):
    path = tmp_path / "site.json"
    path.write_text(json.dumps(chained(change)), encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        read_model(path, Inventory)


def test_agentic_link_needs_an_agentic_path(tmp_path):
    data = chained()
    link = {"verb": "exposes", "state": "supported", "evidence": "LC"}
    data["findings"][1]["paths"][0]["chain"] = [
        {"id": "a", "label": "A"},
        {"id": "b", "label": "B", "link": link},
    ]
    path = tmp_path / "site.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match="does not have"):
        read_model(path, Inventory)
    link["evidence"] = "evidence"
    path.write_text(json.dumps(data), encoding="utf-8")
    assert read_model(path, Inventory)[0].findings[1].paths[0].chain[1].link.verb == "exposes"


def test_path_steps_never_change_a_decision(tmp_path):
    from relay.engine import assess

    data = chained()
    for finding in data["findings"]:
        for path in finding["paths"]:
            path.pop("chain", None)
    source = tmp_path / "site.json"
    source.write_text(json.dumps(data), encoding="utf-8")
    plain, declared = assess(source), assess(ROOT / "examples/site.json")
    for row in declared["findings"]:
        for path in row["paths"]:
            path.pop("chain", None)
    assert (plain["findings"], plain["plans"]) == (declared["findings"], declared["plans"])
