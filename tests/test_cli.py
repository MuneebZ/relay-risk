"""End-to-end CLI checks with the same synthetic site used in the demo."""

import json
from decimal import ROUND_HALF_UP, Decimal
from hashlib import sha256
from pathlib import Path

import pytest

from relay import __version__
from relay.cli import main

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
SITE = EXAMPLES / "site.json"
FEEDS = ("--kev", EXAMPLES / "kev.json", "--epss", EXAMPLES / "epss.csv")


def run(capsys, *args, status=0):
    try:
        code = main([str(arg) for arg in args])
    except SystemExit as exc:  # argparse handles --version and usage errors directly
        code = exc.code
    out, err = capsys.readouterr()
    assert code == status, err
    if status == 2:
        assert err and not out and "Traceback" not in err
        return err
    assert not err
    return out


def report(capsys, *args, status=0):
    return json.loads(run(capsys, "assess", SITE, *FEEDS, "--format", "json", *args, status=status))


def test_version_and_validate(capsys):
    assert run(capsys, "--version").strip() == __version__
    count = len(json.loads(SITE.read_bytes())["findings"])
    assert run(capsys, "validate", SITE, *FEEDS).strip() == f"Validated {count} findings."


def test_repeatable_sorted_report_and_policy_math(capsys):
    args = ("assess", SITE, *FEEDS, "--format", "json")
    first = run(capsys, *args)
    assert run(capsys, *args) == first
    data = json.loads(first)
    assert data["inventory_sha256"] == sha256(SITE.read_bytes()).hexdigest()
    assert data["synthetic"] is True
    rows = data["findings"]
    assert len(rows) == data["total"] > 0
    assert rows == sorted(
        rows,
        key=lambda r: (r["priority"]["band"], -r["priority"]["points"], -r["severity"], r["id"]),
    )
    for row in rows:
        top = row["paths"][0]
        assert row["leading_path"] == top["id"]
        assert row["severity"] == max(p["severity"] for p in row["paths"])
        severity = Decimal(str(row["severity"]))
        expected = severity * 10
        for factor in ("reach", "access", "impact"):
            multiplier = data["policy"][factor][row["asset"][factor]]
            expected *= Decimal(multiplier) / 100
        assert expected.quantize(Decimal("0.1"), rounding=ROUND_HALF_UP) == Decimal(
            str(row["priority"]["points"])
        )


@pytest.mark.parametrize("domain", ["IT", "OT", "IoT"])
def test_domain_restricts_queue_and_recomputes_plans(capsys, domain):
    full = report(capsys)
    data = report(capsys, "--domain", domain)
    expected = [r for r in full["findings"] if r["asset"]["domain"] == domain]
    assert data["findings"] == expected
    assert 0 < len(expected) < data["total"] == full["total"]
    selected_ids = {r["id"] for r in expected}
    allowed = {m for r in expected for m in r["mitigations"]}
    assert {m["id"] for m in data["mitigations"]} == allowed
    for plan in data["plans"]:
        assert set(plan["covered"]) <= selected_ids
        assert set(plan["mitigations"]) <= allowed


def test_filters_union_within_fields_and_intersect_across_fields(capsys):
    rows = report(capsys)["findings"]
    data = report(capsys, "--reach", "internet-facing", "--access", "authenticated")
    assert data["findings"] == [
        r
        for r in rows
        if r["asset"]["reach"] == "internet-facing" and r["asset"]["access"] == "authenticated"
    ]
    assert data["findings"]
    agentic = report(capsys, "--agentic")
    assert agentic["findings"] == [r for r in rows if r["finding_aivss_max"] is not None]
    assert 0 < len(agentic["findings"]) < len(rows)
    both = report(capsys, "--domain", "OT", "--domain", "IoT")
    assert both["findings"] == [r for r in rows if r["asset"]["domain"] in {"OT", "IoT"}]


def test_kev_filter_and_synthetic_feed_values(capsys):
    data = report(capsys, "--kev-only", "--fail-on", "P0", status=1)
    assert data["findings"]
    for row in data["findings"]:
        assert row["cve"] == "CVE-2099-1001"
        assert row["known_exploited"] and row["priority"]["kev_override"]
        assert row["priority"]["band"] == "P0"
        assert row["intel"]["epss"] == 0.032


def test_threshold_applies_after_filtering_and_keeps_report(capsys, tmp_path):
    data = report(capsys)
    policy = data["policy"]
    for factor in ("reach", "access", "impact"):
        policy[factor] = dict.fromkeys(policy[factor], 25)
    policy_path = tmp_path / "low-weights.json"
    policy_path.write_text(json.dumps(policy), encoding="utf-8")
    args = ("--policy", policy_path, "--band", "P3")
    filtered = report(capsys, *args, "--fail-on", "P2")
    assert filtered["findings"]
    assert all(r["priority"]["band"] == "P3" for r in filtered["findings"])
    assert report(capsys, *args, "--fail-on", "P3", status=1) == filtered
    before = {r["id"]: r["paths"] for r in data["findings"]}
    assert all(r["paths"] == before[r["id"]] for r in filtered["findings"])
    assert filtered["policy_sha256"] == sha256(policy_path.read_bytes()).hexdigest()
    assert report(capsys, "--policy", policy_path, "--fail-on", "P2", status=1)["findings"]


def test_empty_intersection_passes_every_threshold(capsys):
    data = report(capsys, "--kev-only", "--band", "P3", "--budget", 0, "--fail-on", "P3")
    assert data["findings"] == data["mitigations"] == []
    assert data["total"] > 0 and data["budget"] == 0
    assert all(p["spent"] == 0 and not p["covered"] for p in data["plans"])


def test_text_and_sarif_reconcile_to_json(capsys):
    data = report(capsys, "--budget", 20)
    text = run(capsys, "assess", SITE, *FEEDS, "--budget", 20)
    assert "SYNTHETIC" in text and "AIVSS" in text and "CVSS-B" in text
    plan = data["plans"][20]
    assert f"{plan['spent']} of 20 effort units" in text
    for action in data["mitigations"]:
        if action["id"] in plan["mitigations"]:
            assert action["verify"] in text
    sarif = json.loads(run(capsys, "assess", SITE, *FEEDS, "--format", "sarif", "--budget", 20))
    assert sarif["version"] == "2.1.0"
    (analysis,) = sarif["runs"]
    assert analysis["properties"]["plans"] == data["plans"]
    rules = {r["id"] for r in analysis["tool"]["driver"]["rules"]}
    assert rules == {"relay/agentic", "relay/component"}
    levels = {"P0": "error", "P1": "error", "P2": "warning", "P3": "note"}
    for result, row in zip(analysis["results"], data["findings"], strict=True):
        assert row["title"] in text
        assert result["properties"]["findingId"] == row["id"]
        assert result["properties"]["paths"] == row["paths"]
        assert result["properties"]["cve"] == row["cve"]
        assert result["properties"]["intel"] == row["intel"]
        # Scanner uploads leave the building. Deployment settings stay in the JSON.
        assert "asset" not in result["properties"]
        assert result["ruleId"] == (
            "relay/agentic" if row["finding_aivss_max"] is not None else "relay/component"
        )
        assert result["level"] == levels[row["priority"]["band"]]


def test_file_written_on_policy_failure_and_never_overwritten(capsys, tmp_path):
    target = tmp_path / "report.json"
    args = ("assess", SITE, *FEEDS, "-o", target)
    assert run(capsys, *args, "--format", "json", "--fail-on", "P3", status=1) == ""
    original = target.read_bytes()
    assert json.loads(original) == report(capsys)
    run(capsys, *args, "--format", "text", status=2)
    assert target.read_bytes() == original


@pytest.mark.parametrize(
    "args",
    [
        ("--budget", -1),
        ("--budget", 21),
        ("--budget", "0.5"),
        ("--domain", "ICS"),
        ("--reach", "authenticated"),
        ("--access", "internet-facing"),
        ("--fail-on", "P4"),
        ("--format", "csv"),
        ("--ag",),
    ],
)
def test_usage_errors(capsys, args):
    run(capsys, "assess", SITE, *args, status=2)


def test_filter_cannot_hide_bad_vectors_or_emit_partial_reports(capsys, tmp_path):
    inv = json.loads(SITE.read_bytes())
    assets = {a["id"]: a for a in inv["assets"]}
    hidden = next(f for f in inv["findings"] if assets[f["asset"]]["domain"] != "IT")
    hidden["paths"][0]["cvss"] = "CVSS:4.0/AV:N"
    source = tmp_path / "inventory.json"
    source.write_text(json.dumps(inv), encoding="utf-8")
    destination = tmp_path / "report.txt"
    err = run(capsys, "assess", source, "--domain", "IT", "--out", destination, status=2)
    assert hidden["id"] in err and not destination.exists()
    run(capsys, "validate", source, status=2)
    run(capsys, "validate", tmp_path / "missing", status=2)
