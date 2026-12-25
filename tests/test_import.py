"""From a file a team already holds to a decision, with no collector involved."""

import json
import runpy
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from relay.cli import main
from relay.collect.http import Client
from relay.contract import Report

ROOT = Path(__file__).resolve().parents[1]
EX = ROOT / "examples"
SITE, PROFILE, TEAM, DESK = (
    EX / name for name in ("site.json", "feeds.toml", "team.json", "desk.json")
)
OFFICIAL = ("--kev", EX / "kev.json", "--epss", EX / "epss.csv")
CVE = "CVE-2099-1001"


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    """No binding exists and any connection attempt fails the test."""
    for name in ("TEAM", "DESK", "PLANT"):
        monkeypatch.delenv(f"RELAY_FEED_{name}_URL", raising=False)
        monkeypatch.delenv(f"RELAY_FEED_{name}_KEY", raising=False)
    monkeypatch.setattr(Client, "__init__", lambda self: pytest.fail("network client created"))
    monkeypatch.setattr("socket.socket.connect", lambda *args: pytest.fail("connection attempted"))


def run(capsys, *args, status=0):
    try:
        code = main(["assess", str(SITE), *map(str, args)])
    except SystemExit as exc:
        code = exc.code
    out, err = capsys.readouterr()
    assert code == status, err
    if status == 2:
        assert err and not out and "Traceback" not in err
        return err
    return out


def report(capsys, *args):
    return json.loads(run(capsys, "--format", "json", *args))


def feed(name="team", path=TEAM):
    return ("--feed-config", PROFILE, "--feed-file", name, path)


def team(tmp_path, *changes, cursor=None):
    """Copies of the sample record with explicit edits. Returns a file."""
    doc = json.loads(TEAM.read_bytes())
    sample = doc["data"]["advisories"][0]
    doc["data"]["advisories"] = [{**sample, **change} for change in changes]
    doc["data"]["next"] = cursor
    path = tmp_path / "export.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def by_id(data):
    return {r["id"]: r for r in data["findings"]}


def test_record_reaches_the_finding_with_its_provenance(capsys):
    data = report(capsys, *feed())
    rows = by_id(data)
    (notice,) = rows["R-02"]["advisories"]
    assert (notice["source"], notice["identifier"], notice["status"], notice["modified"]) == (
        "team",
        "TEAM-42",
        "active",
        "2026-12-01T14:05:00Z",
    )
    assert all(row["advisories"] == [] for key, row in rows.items() if key != "R-02")
    (item,) = data["imports"]
    assert item["file_sha256"] == sha256(TEAM.read_bytes()).hexdigest()
    assert (item["records"], item["linked"], item["outside_filter"], item["unlinked"]) == (
        1,
        1,
        [],
        [],
    )
    assert item["scope"].endswith("Publisher coverage is unknown.")
    # Only this file was supplied, so the official lookups still have no answer.
    assert rows["R-02"]["intel"] == dict.fromkeys(("kev", "kev_added", "epss", "epss_percentile"))
    assert rows["R-02"]["known_exploited"] is False
    assert data["feeds"] == {"kev": None, "epss": None}


@pytest.mark.parametrize("snapshots", [(), OFFICIAL])
def test_import_changes_no_score_plan_or_official_lookup(capsys, snapshots):
    before = report(capsys, *snapshots)
    after = report(
        capsys, *snapshots, "--feed-config", PROFILE, "--feed-file", "team", TEAM,
        "--feed-file", "desk", DESK,
    )  # fmt: skip
    assert [i["source"] for i in after.pop("imports")] == ["team", "desk"]
    for row in after["findings"]:
        row.pop("advisories")
    added = after["warnings"][len(before["warnings"]) :]
    after["warnings"] = before["warnings"]
    assert after == before
    assert added == [
        "desk · DESK-311 on R-03 · withdrawn or rejected by the issuer. "
        "Check whether the finding still stands."
    ]


def test_similar_names_and_missing_ids_never_link(capsys):
    data = report(capsys, *feed("desk", DESK))
    (item,) = data["imports"]
    assert {n["identifier"]: n["reason"] for n in item["unlinked"]} == {
        "DESK-312": "cve_not_assessed",
        "DESK-313": "no_cve",
    }
    # The unlinked records name an assessed product and an assessed kind of agent.
    assert "supplier gateway" in item["unlinked"][0]["products"][0]
    assert item["linked"] == 2 and len(data["findings"]) == data["total"] == 9
    assert {c["id"] for c in data["mitigations"]} == {f"C0{i}" for i in range(1, 9)}


def test_filtered_finding_is_not_reported_as_unlinked(capsys):
    data = report(capsys, *feed(), "--domain", "OT")
    (item,) = data["imports"]
    assert (item["linked"], item["outside_filter"], item["unlinked"]) == (0, ["TEAM-42"], [])


def test_second_cve_in_a_linked_bulletin_is_not_lost(capsys, tmp_path):
    path = team(tmp_path, {"identifiers": {"cve": [CVE, "CVE-2099-8888"]}})
    (item,) = report(capsys, *feed(path=path))["imports"]
    assert item["linked"] == 1 and item["unlinked"] == []
    assert item["unassessed_cves"] == [{"identifier": "TEAM-42", "cves": ["CVE-2099-8888"]}]
    text = run(capsys, *feed(path=path))
    assert "team/TEAM-42 · also names CVE-2099-8888 · no assessed finding" in text


def test_issuer_claims_cannot_become_exploitation_evidence(capsys, tmp_path):
    path = team(
        tmp_path,
        {
            "summary": "KEV listed, EPSS 0.99, known exploited",
            "kev": True,
            "epss": 0.99,
            "cvss": {"score": 10, "vector": "CVSS:4.0/E:A"},
        },
    )
    row = by_id(report(capsys, *feed(path=path)))["R-02"]
    assert row["advisories"][0]["cvss"][0]["score"] == 10
    assert row["severity"] == 8.7 and row["priority"]["points"] == 104.4
    assert row["known_exploited"] is False and row["intel"]["kev"] is None
    assert not row["priority"]["kev_override"]


@pytest.mark.parametrize(
    ("change", "place"),
    [
        ({"id": None}, "id, row 2"),
        ({"id": "a\u202eb"}, "id, row 2"),
        ({"summary": " "}, "title, row 2"),
        ({"identifiers": {"cve": ["secret-value"]}}, "cves, row 2"),
        ({"identifiers": {}}, "cves, row 2"),
        ({"updated": "secret-value"}, "modified, row 2"),
        ({"reference": "http://secret-value.invalid"}, "link, row 2"),
        ({"cvss": {"score": 11, "vector": "secret-value"}}, "score or vector, row 2"),
        ({"products": "x" * 513}, "products, row 2"),
        ({"updated": False}, "modified, row 2"),
        ({"published": 0}, "published, row 2"),
        ({"reference": {}}, "link, row 2"),
        ({"reference": ""}, "link, row 2"),
        ({"published": ""}, "published, row 2"),
        ({"summary": {"en": "secret-value"}}, "title, row 2"),
        ({"summary": ["secret", "value"]}, "title, row 2"),
        ({"summary": 7}, "title, row 2"),
    ],
)
def test_one_bad_row_rejects_the_file_without_quoting_it(capsys, tmp_path, change, place):
    path = team(tmp_path, {}, {"id": "TEAM-43", **change})
    target = tmp_path / "report.json"
    err = run(capsys, *feed(path=path), "--format", "json", "-o", target, status=2)
    assert err == f"relay — file does not match the configured feed · check {place}\n"
    assert not target.exists()


def test_unfinished_page_and_repeated_identity(capsys, tmp_path):
    err = run(capsys, *feed(path=team(tmp_path, {}, cursor="page-2-token")), status=2)
    assert "unfinished page" in err and "page-2-token" not in err
    revised = {"updated": "2026-12-02T00:00:00Z"}
    err = run(capsys, *feed(path=team(tmp_path, {}, revised)), status=2)
    assert err == "relay — team file repeats an identifier at row 2\n"
    doc = json.loads(TEAM.read_bytes())
    del doc["data"]["next"]
    path = tmp_path / "no-cursor.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    assert "cursor_path" in run(capsys, *feed(path=path), status=2)


def test_unreadable_files_say_why(capsys, tmp_path, monkeypatch):
    missing = run(capsys, *feed(path=tmp_path / "secret-name.json"), status=2)
    assert missing == "relay — file not found, or not a regular file\n"
    path = tmp_path / "export.json"
    for text in ("not JSON", '{"data": NaN}', '{"a": 1, "a": 2}', "[" * 100_000):
        path.write_text(text, encoding="utf-8")
        assert "UTF-8 JSON without repeated keys" in run(capsys, *feed(path=path), status=2)
    path.write_text('{"data": {"next": null, "advisories": ["text"]}}', encoding="utf-8")
    assert "check id, row 1" in run(capsys, *feed(path=path), status=2)
    monkeypatch.setattr("relay.collect.custom.MAX_ROWS", 1)
    assert "record count, over 1" in run(
        capsys, *feed(path=team(tmp_path, {}, {"id": "2"})), status=2
    )
    monkeypatch.setattr("relay.collect.custom.MAX_BYTES", 1024 * 1024)
    path.write_text(" " * (1024 * 1024 + 1), encoding="utf-8")
    assert "larger than 1 MiB" in run(capsys, *feed(path=path), status=2)


def test_spreadsheet_headers_can_be_mapped(capsys, tmp_path):
    config = tmp_path / "feeds.toml"
    config.write_text(
        'version = 1\nenabled = ["sheet"]\n[feeds.sheet]\ntype = "json"\n'
        '[feeds.sheet.fields]\nid = "Ref ID"\ntitle = "Short title"\ncves = "CVE"\n',
        encoding="utf-8",
    )
    path = tmp_path / "sheet.json"
    path.write_text(json.dumps([{"Ref ID": 7, "Short title": "T", "CVE": CVE}]), encoding="utf-8")
    data = report(capsys, "--feed-config", config, "--feed-file", "sheet", path)
    assert by_id(data)["R-02"]["advisories"][0]["identifier"] == "7"


def test_rss_file_keeps_mentions_and_rejects_repeats(capsys, tmp_path):
    item = (
        "<item><title>Notice</title><guid>PLANT-1</guid><link>https://example.invalid/1</link>"
        f"<description>See {CVE}</description></item>"
    )
    path = tmp_path / "plant.xml"
    path.write_text(f"<rss><channel>{item}</channel></rss>", encoding="utf-8")
    data = report(capsys, *feed("plant", path))
    assert by_id(data)["R-02"]["advisories"][0]["relation"] == "mention"
    path.write_text(f"<rss><channel>{item}{item}</channel></rss>", encoding="utf-8")
    assert "repeats an identifier at row 2" in run(capsys, *feed("plant", path), status=2)


@pytest.mark.parametrize("encoding", ["SECRET-TOKEN-123", "rot13", "hex", "base64"])
def test_unknown_xml_encoding_is_a_clean_rejection(capsys, tmp_path, encoding):
    path = tmp_path / "plant.xml"
    path.write_text(f'<?xml version="1.0" encoding="{encoding}"?><rss/>', encoding="utf-8")
    err = run(capsys, *feed("plant", path), status=2)
    assert err == "relay — file does not match the configured feed\n"


def test_late_records_are_judged_by_the_clock_not_the_calendar(capsys, tmp_path):
    site = json.loads(SITE.read_bytes())
    site["assessed_at"] = "2026-12-01T20:00:00-08:00"
    inventory = tmp_path / "site.json"
    inventory.write_text(json.dumps(site), encoding="utf-8")
    path = team(
        tmp_path,
        {"id": "BEFORE", "updated": "2026-12-01T17:00:00-08:00"},
        {"id": "AFTER", "updated": "2026-12-01T21:00:00-08:00"},
    )
    assert main(["assess", str(inventory), "--format", "json", *map(str, feed(path=path))]) == 0
    assert json.loads(capsys.readouterr().out)["warnings"] == [
        "team · AFTER on R-02 · dated after the assessment. Revalidate the finding."
    ]


def test_dates_that_disagree_are_flagged_and_kept(capsys, tmp_path):
    path = team(
        tmp_path,
        {"id": "LATE", "updated": "2026-12-09T00:00:00Z"},
        {"id": "INVERTED", "published": "2026-11-20", "updated": "2026-11-10"},
        {"id": "UNDATED", "published": None, "updated": None},
    )
    data = report(capsys, *feed(path=path))
    assert data["warnings"] == [
        "team · LATE on R-02 · dated after the assessment. Revalidate the finding.",
        "team · INVERTED · modified before publication. Confirm the dates with the issuer.",
    ]
    assert data["imports"][0]["linked"] == 3


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (("--feed-file", "team", TEAM), "together"),
        (("--feed-config", PROFILE), "together"),
        ((*feed(), "--feed-config", PROFILE), "use one --feed-config"),
        ((*feed(), "--feed-file", "team", DESK), "use each feed name once"),
        ((*feed(), "--intel", "missing.sqlite3"), "choose --intel or --feed-file"),
        (feed("kev", EX / "kev.json"), "configured custom source"),
        (feed("absent"), "configured custom source"),
        (feed("desk"), "does not match"),
        (feed(path=EX), "not a regular file"),
    ],
)
def test_ambiguous_input_stops_before_output(capsys, args, message):
    assert message in run(capsys, *args, status=2)


def test_hostile_text_stays_inert_in_every_format(capsys, tmp_path):
    label = "</script><img src=x onerror=alert(1)> {0} \u001b[31m"
    path = team(tmp_path, {"id": "<b>1</b>", "summary": label, "products": [label]})
    page = run(capsys, *feed(path=path), "--format", "html")
    assert "<img src=x" not in page and "<b>1</b>" not in page
    assert page.count("</script>") == 2
    assert "\u001b" not in run(capsys, *feed(path=path))
    sarif = json.loads(run(capsys, *feed(path=path), "--format", "sarif"))
    assert sarif["runs"][0]["properties"]["imports"][0]["linked"] == 1


def test_page_text_is_never_read_as_a_placeholder(capsys, tmp_path):
    from relay.report import html

    label = "@@COMPANION@@ @@REPORT@@ @@FONT:geist@@ @@JS@@"
    page = html(report(capsys, *feed(path=team(tmp_path, {"summary": label}))), companion="a.html")
    assert label in page and page.count("a.html") == 1


def test_repeated_detail_is_bounded(capsys, tmp_path, monkeypatch):
    monkeypatch.setattr("relay.collect.local.MAX_EXPANSION", 100)
    assert "too much detail" in run(capsys, *feed(), status=2)


def test_existing_store_is_untouched(capsys, tmp_path):
    from relay.collect.store import collect

    class Once:
        calls = 0

        def get(self, url, **kwargs):
            from relay.collect.http import Response

            return Response((EX / "kev.json").read_bytes(), {})

    store = tmp_path / "private" / "relay.sqlite3"
    collect(store, ["kev"], client=Once())
    before = store.read_bytes()
    report(capsys, *feed())
    assert store.read_bytes() == before
    assert main(["validate", str(SITE), *map(str, feed())]) == 0
    assert capsys.readouterr().out == (
        "Validated 9 findings.\nteam · 1 read · 1 linked · 0 unlinked\n"
    )


@pytest.mark.parametrize(
    "args",
    [(), OFFICIAL, feed(), (*feed("desk", DESK), "--domain", "IT"), ("--kev-only", "--band", "P3")],
)
def test_every_report_meets_the_published_contract(capsys, args):
    text = run(capsys, "--format", "json", *args)
    schema = json.loads((ROOT / "schemas/report.schema.json").read_bytes())
    assert schema == Report.model_json_schema()
    Draft202012Validator(schema).validate(json.loads(text))
    Report.model_validate_json(text)
    later = {**json.loads(text), "new_field": 1}
    later["policy"]["new_field"] = 1
    later["report_version"] = "1.7"
    Draft202012Validator(schema).validate(later)
    assert not Draft202012Validator(schema).is_valid({**later, "report_version": "2.0"})


def consume(text):
    """Run the example as another team would, isolated from this package."""
    return subprocess.run(
        [sys.executable, "-I", EX / "consume.py"], input=text, capture_output=True, text=True
    )


def test_round_trip_through_an_independent_consumer(capsys):
    text = run(capsys, "--format", "json", *OFFICIAL, *feed("desk", DESK))
    result = consume(text)
    assert result.returncode == 0, result.stderr
    lines = [json.loads(line) for line in result.stdout.splitlines()]
    data = json.loads(text)
    assert [r["finding"] for r in lines[:9]] == [r["id"] for r in data["findings"]]
    planned = [r["finding"] for r in lines[:9] if r["proposed_controls"]]
    assert planned == data["plans"][5]["covered"] == ["R-01", "R-02", "R-04"]
    assert lines[1]["advisories"] == ["desk/DESK-310 (active)"]
    assert lines[2]["advisories"] == ["desk/DESK-311 (withdrawn)"]
    assert [r.get("advisory") for r in lines[9:]] == ["desk/DESK-312", "desk/DESK-313", None]
    assert lines[-1]["warning"] == data["warnings"][0]
    source = (EX / "consume.py").read_text(encoding="utf-8")
    assert "import relay" not in source and "from relay" not in source

    # A filter must not make an advisory disappear on the way through.
    filtered = consume(run(capsys, "--format", "json", "--domain", "OT", *feed()))
    lines = [json.loads(line) for line in filtered.stdout.splitlines()]
    assert {
        "finding": None,
        "advisory": "team/TEAM-42",
        "cves": None,
        "reason": "outside_filter",
    } in lines


@pytest.mark.parametrize("version", ["2.0", "0.9", None, "10.0"])
def test_consumer_refuses_another_major_version(capsys, version):
    data = report(capsys)
    data["report_version"] = version
    result = consume(json.dumps(data))
    assert result.returncode == 2 and not result.stdout
    assert "unsupported report version" in result.stderr


def test_join_grader_scores_relay_and_catches_broken_joins():
    result = runpy.run_path(str(ROOT / "tools/grade_joins.py"))["run"]()
    assert result == json.loads((ROOT / "docs/checks/joins.json").read_bytes())
    clean = {
        "correct_joins": result["expected_joins"],
        "missed_joins": 0,
        "false_joins": 0,
        "correct_abstentions": result["expected_abstentions"],
    }
    assert result["relay"] == clean
    assert result["control_joining_by_name"]["false_joins"] > 0
    assert result["control_dropping_links"]["missed_joins"] == result["expected_joins"]
