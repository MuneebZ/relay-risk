"""Isolated publisher contracts and failure recovery. Never contact external hosts."""

import io
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

import pytest

from relay.cli import main
from relay.collect import http
from relay.collect.http import Client, Response, Unavailable
from relay.collect.sources import (
    RSS,
    SOURCES,
    Window,
    ghsa,
    graphql,
    nvd,
    rss_items,
    window_for,
)
from relay.collect.store import catalog, collect, database
from relay.collect.viewer import render

ROOT = Path(__file__).resolve().parents[1]
EX = ROOT / "examples"
NOW = datetime(2026, 12, 1, 18, tzinfo=UTC)
WIN = Window("2026-12-01T06:00:00Z", "2026-12-01T18:00:00Z", {})
CVE = "CVE-2099-1001"
GH = "GHSA-abcd-1234-efgh"


def rss(desc=CVE, day="01", title="Vendor maintenance"):
    return f"""<rss><channel><item><guid>demo-1</guid><link>https://example.invalid/item</link>
    <title>{title}</title><pubDate>2026-12-{day}T07:00:00Z</pubDate>
    <description>{desc}</description></item></channel></rss>""".encode()


def gh():
    return {
        "ghsa_id": GH,
        "summary": "Test",
        "identifiers": [],
        "cve_id": CVE,
        "published_at": WIN.start,
        "updated_at": WIN.end,
        "cvss_severities": {"cvss_v3": {"vector_string": "CVSS:3.1/test", "score": 7.5}},
        "vulnerabilities": [
            {"package": {"name": "sample", "ecosystem": "pip"}, "vulnerable_version_range": "< 3"}
        ],
    }


def nvdpage(offset=0, total=1, code=CVE):
    c = {
        "id": code,
        "published": WIN.start,
        "lastModified": WIN.end,
        "vulnStatus": "Analyzed",
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {"criteria": "affected", "vulnerable": True},
                            {"criteria": "environment", "vulnerable": False},
                        ]
                    }
                ]
            }
        ],
        "metrics": {
            "cvssMetricV40": [
                {"source": "test", "cvssData": {"vectorString": "CVSS:4.0/test", "baseScore": 5.5}}
            ]
        },
    }
    return {
        "startIndex": offset,
        "totalResults": total,
        "resultsPerPage": 1,
        "vulnerabilities": [{"cve": c}],
    }


class Stub:
    def __init__(self, *answers):
        self.answers = iter(answers)
        self.calls = 0
        self.history = []

    def get(self, url, **kwargs):
        self.history.append((url, kwargs))
        self.calls += 1
        answer = next(self.answers)
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, Response):
            return answer
        return Response(answer if isinstance(answer, bytes) else json.dumps(answer).encode(), {})


@pytest.mark.parametrize("name", RSS)
def test_rss_multiple_mentions(name):
    row = SOURCES[name](Stub(rss(CVE + " CVE-2099-1002 " + CVE)), WIN).notices[0]
    assert row.cves == [CVE, "CVE-2099-1002"]
    assert row.relation == "mention" and row.source == name


def test_revision_order():
    xml = (
        b"<rss><channel>"
        + b"".join(
            rss(day=day, title=day).split(b"<channel>")[1].split(b"</channel>")[0]
            for day in ("03", "01", "02")
        )
        + b"</channel></rss>"
    )
    row = rss_items("msrc", xml)[0]
    assert row.title == "03" and row.modified.startswith("2026-12-03")
    assert row.published.startswith("2026-12-01")


def test_large_kernel_notice(tmp_path):
    path = tmp_path / "data"
    codes = [f"CVE-2099-{i}" for i in range(1000, 3500)]
    collect(path, ["ubuntu"], client=Stub(rss(" ".join(codes))))
    with catalog(path) as cache:
        d = cache.inbox()
        assert d["total"] == 2500
        assert len(json.dumps(d)) < 2_000_000
        assert all(r["records"][0]["cve_count"] == 2500 for r in d["advisories"])


def test_ghsa_pagination_no_foreign_request():
    page1 = Response(
        json.dumps([gh()]).encode(),
        {"link": '<https://example.invalid/path?after=example>; rel="next"'},
    )
    client = Stub(page1, [{**gh(), "ghsa_id": "GHSA-1111-2222-3333", "withdrawn_at": WIN.end}])
    batch = ghsa(client, WIN)
    assert len(batch.notices) == 2 and batch.notices[1].status == "withdrawn"
    assert batch.notices[0].products == ["pip:sample < 3"]
    assert batch.notices[0].cvss[0].score == 7.5
    url = urlsplit(client.history[1][0])
    assert url.hostname == "api.github.com" and parse_qs(url.query)["after"] == ["example"]


def test_graphql_pages_and_partial_data():
    node = {
        "ghsaId": GH,
        "identifiers": [{"type": "CVE", "value": CVE}],
        "summary": "Notice",
        "publishedAt": WIN.start,
        "updatedAt": WIN.end,
        "vulnerabilities": {"nodes": [], "pageInfo": {"hasNextPage": True}},
        "cvssSeverities": {"cvssV4": {"vectorString": "CVSS:4.0/test", "score": 6}},
    }

    def page(nodes, more):
        return {
            "data": {
                "securityAdvisories": {
                    "nodes": nodes,
                    "pageInfo": {"hasNextPage": more, "endCursor": "x"},
                }
            }
        }

    client = Stub(page([node], True), page([], False))
    notice = graphql(client, WIN).notices[0]
    assert client.history[1][1]["query"]["variables"]["after"] == "x"
    assert notice.cves == [CVE] and notice.partial and notice.cvss[0].score == 6
    with pytest.raises(Unavailable):
        graphql(Stub({"errors": [{"message": "partial"}]}), WIN)


def test_nvd_requires_consistent_pages():
    client = Stub(nvdpage(0, 2), nvdpage(1, 2, "CVE-2099-1002"))
    rows = nvd(client, WIN).notices
    assert rows[0].cpes == ["affected"] and rows[0].cvss[0].score == 5.5
    assert "startIndex=1" in client.history[1][0]
    with pytest.raises(ValueError):
        nvd(Stub(nvdpage(0, 2), nvdpage(1, 2)), WIN)
    with pytest.raises(ValueError):
        nvd(Stub(nvdpage(0, 2), nvdpage(1, 3)), WIN)


def test_no_partial_updates_after_page_failure(tmp_path):
    db = tmp_path / "cache"
    first = collect(db, ["nvd"], now=NOW, client=Stub(nvdpage()))
    stub = Stub(nvdpage(0, 2, "CVE-2099-1003"), Unavailable("HTTP 503"), rss())
    next_run = collect(db, ["nvd", "ics"], now=NOW + timedelta(hours=3), client=stub)
    assert next_run["nvd"]["status"] == "failed" and next_run["ics"]["status"] == "ok"
    assert next_run["nvd"]["through"] == first["nvd"]["through"]
    assert parse_qs(urlsplit(stub.history[0][0]).query)["lastModStartDate"] == [
        "2026-12-01T17:55:00Z"
    ]
    with catalog(db) as cache:
        assert cache.warnings()
        groups = cache.inbox()["advisories"]
        assert len(groups) == 1 and groups[0]["sources"] == ["ics", "nvd"]


def test_long_gap_walks_forward():
    w = window_for("2026-11-01T00:00:00Z", NOW, 12, {})
    assert w.end == "2026-11-01T23:55:00Z"


@pytest.mark.parametrize(
    "bad",
    [
        b"<!DOCTYPE rss><rss/>",
        b"<rss>",
        b"<rss><channel/></rss>",
        b"not XML",
        b'<?xml version="1.0" encoding="no-such-code"?><rss/>',
    ],
)
def test_bad_rss_and_conditional_request(tmp_path, bad):
    db = tmp_path / "feed"
    collect(db, ["aws"], client=Stub(Response(rss(), {"etag": "abc"})))
    stub = Stub(Response(b"", {}, True))
    result = collect(db, ["aws"], client=stub)
    assert result["aws"]["status"] == "unchanged"
    assert stub.history[0][1]["validators"]["etag"] == "abc"
    assert collect(db, ["aws"], client=Stub(bad))["aws"]["status"] == "failed"
    with catalog(db) as cache:
        assert cache.inbox()["total"] == 1


def test_snapshots_enrichment_and_offline_cli(tmp_path, capsys):
    db = tmp_path / "data"
    answers = ([gh()], nvdpage(), (EX / "kev.json").read_bytes(), (EX / "epss.csv").read_bytes())
    names = ["ghsa", "nvd", "kev", "epss"]
    for _ in range(2):
        result = collect(db, names, client=Stub(*answers))
        assert all(r["status"] == "ok" for r in result.values())
    with catalog(db) as cache:
        g = cache.inbox(kev_only=True, source=["nvd"], search="sample")["advisories"]
        assert len(g) == 1 and g[0]["sources"] == ["ghsa", "kev", "nvd"]
        assert g[0]["epss"] == 0.032 and g[0]["kev"] is True
    assert main(["assess", str(EX / "site.json"), "--intel", str(db), "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    row = next(r for r in data["findings"] if r["cve"] == CVE)
    assert len(row["advisories"]) == 3 and row["known_exploited"]
    assert row["paths"][0]["cvss"]["score"] == 8.7
    assert main(["inbox", "--store", str(db), "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["total"] == 1
    assert (
        main(["validate", str(EX / "site.json"), "--intel", str(db), "--kev", str(EX / "kev.json")])
        == 2
    )
    collect(db, ["ghsa"], client=Stub([gh()]))
    with catalog(db) as cache:
        assert not cache.paths
        assert cache.inbox()["advisories"][0]["kev"] is None


def test_collected_notice_joins_whole_identifiers_only(tmp_path, capsys):
    db = tmp_path / "data"
    collect(db, ["ics"], client=Stub(rss("CVE-2099-10020 and CVE-2099-1001")))
    assert main(["assess", str(EX / "site.json"), "--intel", str(db), "--format", "json"]) == 0
    rows = json.loads(capsys.readouterr().out)["findings"]
    assert [r["id"] for r in rows if r["advisories"]] == ["R-02"]


def test_catalog_digest_and_bad_input(tmp_path):
    db = tmp_path / "data"
    collect(db, ["kev"], client=Stub((EX / "kev.json").read_bytes()))
    with database(db, write=True) as conn, conn:
        conn.execute("UPDATE sources SET raw=x'00'")
    with pytest.raises(ValueError, match="hash"), catalog(db):
        pass
    assert main(["inbox", "--store", str(tmp_path / "missing")]) == 2
    assert main(["collect", "--every", "0"]) == 2
    assert main(["collect", "--only", "aws", "--exclude", "aws"]) == 2


def test_inert_notice_and_no_id(tmp_path):
    db = tmp_path / "data"
    collect(db, ["ics"], client=Stub(rss("No id", title="&lt;/script&gt;bad")))
    with catalog(db) as cache:
        result = cache.inbox()
    assert result["advisories"][0]["cve"] is None
    view = render(result)
    assert "</script>bad" not in view and view.count("</script>") == 2


def test_http_limits_and_secrets(monkeypatch):
    monkeypatch.setenv("RELAY_GITHUB_TOKEN", "fixture")
    monkeypatch.setenv("RELAY_NVD_KEY", "other")
    sleeps = []
    monkeypatch.setattr(http.time, "sleep", sleeps.append)
    history = []

    class Body(io.BytesIO):
        status = 200
        headers = {}

    def stub(request, timeout):
        history.append(request)
        if len(history) == 1:
            raise HTTPError(request.full_url, 429, "", {"Retry-After": "3"}, None)
        return Body(b"{}")

    client = Client()
    monkeypatch.setattr(client.opener, "open", stub)
    client.get("https://api.github.com/advisories")
    client.get("https://services.nvd.nist.gov/endpoint")
    client.get(RSS["aws"])
    assert 3 in sleeps and history[1].get_header("Authorization") == "Bearer fixture"
    assert history[2].get_header("Apikey") == "other" and not history[2].get_header("Authorization")
    assert "fixture" not in str(history[3].headers) and "other" not in str(history[3].headers)
    with pytest.raises(Unavailable):
        client.get("http://example.invalid")
    with pytest.raises(Unavailable):
        client.get(RSS["aws"], limit=1)


def test_no_token_or_long_retry(monkeypatch):
    monkeypatch.delenv("RELAY_GITHUB_TOKEN", raising=False)
    client = Client()
    with pytest.raises(Unavailable, match="needs"):
        graphql(client, WIN)

    def stub(request, timeout):
        raise HTTPError(request.full_url, 429, "", {"Retry-After": "500"}, None)

    monkeypatch.setattr(client.opener, "open", stub)
    with pytest.raises(Unavailable, match="deferred"):
        client.get(RSS["aws"])
    assert client.calls == 1


def test_monitor_failure_visible_with_redirected_summary(tmp_path, monkeypatch, capsys):
    """Exercise the former workflow command with one malformed vendor feed."""
    db = tmp_path / "catalog"
    seen = []

    def get(self, url, **kwargs):
        self.calls += 1
        seen.append(url)
        if url == RSS["aws"]:
            return Response(rss(title="hidden payload").replace(b"https:", b"http:"), {})
        if url in RSS.values():
            return Response(rss(), {"etag": "private-validator"})
        if url.endswith(".json"):
            return Response((EX / "kev.json").read_bytes(), {})
        if url.endswith(".gz"):
            return Response((EX / "epss.csv").read_bytes(), {})
        if "services.nvd.nist.gov" in url:
            return Response(json.dumps(nvdpage()).encode(), {})
        if url.endswith("/graphql"):
            page = {"nodes": [], "pageInfo": {"hasNextPage": False}}
            return Response(json.dumps({"data": {"securityAdvisories": page}}).encode(), {})
        assert url.startswith("https://api.github.com/advisories?")
        return Response(b"[]", {})

    monkeypatch.setattr(Client, "get", get)
    monkeypatch.setenv("RELAY_GITHUB_TOKEN", "secret-token")
    args = ["--config", str(EX / "monitor.toml"), "--graphql", "--hours", "12"]
    assert main(["collect", *args, "--store", str(db), "--summary"]) == 3
    output = capsys.readouterr()
    assert len(seen) == 12 and RSS["cisco"] not in seen
    assert "|aws|failed|" in output.out and "|ghsa-graphql|ok|" in output.out
    assert output.err == "Incomplete collection for aws\n"
    for private in ("hidden payload", "secret-token", "private-validator", "https://"):
        assert private not in output.out + output.err
    assert main(["inbox", "--store", str(db), "--limit", "1", "--format", "json"]) == 0
    saved = json.loads(capsys.readouterr().out)
    assert saved["sources"]["aws"]["status"] == "failed"
    assert "through" not in saved["sources"]["aws"]
    assert saved["advisories"] and saved["warnings"]
    assert len(seen) == 12


def test_public_inbox_is_frozen_and_offline(monkeypatch, tmp_path):
    import runpy

    def offline(*args, **kwargs):
        pytest.fail("public example attempted network access")

    monkeypatch.setattr(Client, "get", offline)
    build = runpy.run_path(str(ROOT / "tools/build_inbox.py"))["build"]
    page = build()
    assert page == (ROOT / "docs/inbox.html").read_text(encoding="utf-8")
    data = json.loads((EX / "inbox.json").read_text(encoding="utf-8"))
    assert data["snapshot"]["captured"] == "2026-12-24"
    assert data["sources"]["kev"]["metadata"]["count"] == data["total"] == 1867
    assert len({row["id"] for row in data["advisories"]}) == 30
    assert all(row["kev"] is True and row["epss"] is None for row in data["advisories"])
    assert "connect-src 'none'" in page
    altered = tmp_path / "inbox.json"
    altered.write_text('{"advisories":[]}', encoding="utf-8")
    with pytest.raises(ValueError, match="snapshot"):
        build(altered)


def test_repository_does_not_poll_publishers():
    workflows = ROOT / ".github/workflows"
    assert workflows.is_dir()
    for workflow in workflows.glob("*.y*ml"):
        config = workflow.read_text(encoding="utf-8")
        assert "schedule:" not in config and "cron:" not in config
        assert "relay collect" not in config and "RELAY_GITHUB_TOKEN" not in config
