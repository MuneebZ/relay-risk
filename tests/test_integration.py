"""Cross-layer checks for the decisions shown in the public case study."""

import json
import re
import runpy
from base64 import b64encode
from copy import deepcopy
from hashlib import sha256
from pathlib import Path

import pytest

from relay.engine import Query, assess
from relay.report import html, sarif

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "examples/site.json"
KEV = ROOT / "examples/kev.json"
EPSS = ROOT / "examples/epss.csv"


def example():
    return json.loads(SITE.read_bytes())


def evaluate(tmp_path, doc, **kwargs):
    path = tmp_path / "site.json"
    path.write_text(json.dumps(doc), encoding="utf8")
    return assess(path, **kwargs)


def test_worked_example():
    data = assess(SITE, kev=KEV, epss=EPSS)
    rows = {r["id"]: r for r in data["findings"]}
    r = rows["R-01"]
    assert r["leading_path"] == "retained"
    assert r["paths"][0]["cvss"]["score"] == 5.5
    assert r["finding_aivss_max"] == 8.9
    assert r["priority"]["points"] == 112.1
    assert rows["R-04"]["severity"] == 7.1
    assert rows["R-04"]["paths"][0]["aivss"]["aivss_min"] == 5.5
    assert rows["R-04"]["review"]
    assert data["plans"][5] == {
        "budget": 5,
        "spent": 5,
        "mitigations": ["C03", "C06"],
        "covered": ["R-01", "R-02", "R-04"],
        "p0_covered": 2,
        "points": 280.4,
    }


def test_published_workbench_matches_its_builder():
    build = runpy.run_path(str(ROOT / "tools/build_demo.py"))
    page = build["build"]()
    assert page == (ROOT / "docs/index.html").read_text(encoding="utf8")
    data = build["report"]()
    before = assess(SITE, kev=KEV, epss=EPSS)
    assert data["plans"] == before["plans"]
    assert [i["source"] for i in data["imports"]] == ["team", "desk"]
    # The only difference from a customer's report is the link between the two examples.
    assert page.replace('data-companion="inbox.html"', 'data-companion=""') == html(data)
    with pytest.raises(ValueError, match="plain file name"):
        html(data, companion="https://example.invalid/")


@pytest.mark.parametrize("name", ["index", "inbox"])
def test_published_pages_load_nothing_else(name):
    page = (ROOT / "docs" / f"{name}.html").read_text(encoding="utf8")
    head, _, _ = page.partition("<body")
    policy = re.search('Content-Security-Policy" content="([^"]+)"', head)[1]
    allowed = dict(rule.split(" ", 1) for rule in policy.split("; "))
    assert allowed["default-src"] == allowed["connect-src"] == "'none'"
    assert allowed["font-src"] == "data:"
    assert set(allowed) == {
        "default-src", "script-src", "style-src", "font-src",
        "base-uri", "form-action", "connect-src",
    }  # fmt: skip
    assert "@@" not in page
    assert re.findall(r"url\((?!data:font/woff2;base64,|#(?:wind|sweep)\))", page) == []
    assert not re.search(r"<(?:link|img|iframe|object|embed)\b|\ssrc=|@import", page)


def test_all_paths_and_ties(tmp_path):
    doc = example()
    paths = doc["findings"][0]["paths"]
    paths.append({**deepcopy(paths[0]), "id": "alternate"})
    paths.reverse()
    row = evaluate(tmp_path, doc)["findings"][0]
    assert row["leading_path"] == "alternate"
    assert row["tied_path_ids"] == ["alternate", "retained"]


@pytest.mark.parametrize("snapshot", [True, False])
def test_cve_conflict_even_when_filtered(tmp_path, snapshot):
    doc = example()
    f = doc["findings"][0]
    f["cve"] = "CVE-2099-1001"
    if not snapshot:
        f["paths"][0]["agentic"]["exploitation"].update(basis="kev", kev_added="2026-11-28")
    with pytest.raises(ValueError, match="KEV"):
        evaluate(tmp_path, doc, kev=KEV if snapshot else None, query=Query(domain=("IT",)))


def test_attestation_across_assets(tmp_path):
    doc = example()
    f = doc["findings"][0]
    f["cve"] = "CVE-2099-1001"
    for p in f["paths"]:
        p["agentic"]["exploitation"].update(basis="kev", kev_added="2026-11-28")
    rows = evaluate(tmp_path, doc, query=Query(kev=True))["findings"]
    assert {r["id"] for r in rows} == {"R-01", "R-02"}
    assert all(r["known_exploited"] and r["intel"]["kev"] is None for r in rows)


@pytest.mark.parametrize("budget", [-1, 21, True, 2.5])
def test_numeric_bounds(budget):
    with pytest.raises(ValueError, match="budget"):
        assess(SITE, budget=budget)


def test_export_rejects_markup_as_code(tmp_path):
    doc = example()
    sentinel = "</script><img src=x onerror=alert(7)>{0} @@CSS@@"
    doc["findings"][0]["title"] = sentinel
    data = evaluate(tmp_path, doc)
    page = html(data)
    assert sentinel not in page
    assert "innerHTML" not in page and "eval(" not in page
    assert page.count("</script>") == 2
    payload = page.split('id="data">')[1].split("</script>")[0]
    assert json.loads(payload)["findings"][0]["title"] == sentinel
    for tag in ("script", "style"):
        content = re.search(f"<{tag}>(.*?)</{tag}>", page, re.S)[1]
        digest = b64encode(sha256(content.encode()).digest()).decode()
        assert f"{tag}-src 'sha256-{digest}'" in page
    message = json.loads(sarif(data))["runs"][0]["results"][0]["message"]
    assert sentinel in message["arguments"] and sentinel not in message["text"]


def test_exposure_changes_policy_only(tmp_path):
    doc = example()
    doc["assets"][0].update(access="privileged", reach="isolated")
    row = next(r for r in evaluate(tmp_path, doc)["findings"] if r["id"] == "R-01")
    original = assess(SITE)["findings"][0]
    preview = next(
        s for s in original["scenarios"] if s["access"] == "privileged" and s["reach"] == "isolated"
    )
    assert preview["points"] == row["priority"]["points"] == 79.7
    assert row["paths"] == original["paths"]


@pytest.mark.parametrize(
    ("score", "band"),
    [
        (0.0, "P3"),
        (3.9, "P3"),
        (4.0, "P2"),
        (4.1, "P2"),
        (6.9, "P2"),
        (7.0, "P1"),
        (7.1, "P1"),
        (8.9, "P1"),
        (9.0, "P0"),
        (9.1, "P0"),
        (10.0, "P0"),
    ],
)
def test_inclusive_priority_boundaries(score, band):
    from relay.engine import DEFAULT_POLICY, priority
    from relay.models import Inventory, Policy, read_model

    inventory, _ = read_model(SITE, Inventory)
    policy, _ = read_model(DEFAULT_POLICY, Policy)
    neutral = next(asset for asset in inventory.assets if asset.id == "archive")
    actual = priority(score, neutral, False, policy)
    assert actual["points"] == round(score * 10)
    assert actual["band"] == band


@pytest.mark.parametrize("source", ["catalog", "other-path"])
def test_conflicting_kev_dates(tmp_path, source):
    doc = example()
    finding = doc["findings"][0]
    finding["cve"] = "CVE-2099-1001"
    for p in finding["paths"]:
        p["agentic"]["exploitation"].update(basis="kev", kev_added="2026-11-27")
    if source == "other-path":
        finding["paths"][0]["agentic"]["exploitation"]["kev_added"] = "2026-11-28"
    with pytest.raises(ValueError, match="KEV"):
        evaluate(tmp_path, doc, kev=KEV if source == "catalog" else None)
