"""Exercise the same operator interfaces as a new integration, using fake credentials."""

import io
import json
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

import pytest

from relay.cli import main
from relay.collect.custom import Configured, read_profile
from relay.collect.http import Client, Endpoint, Response, Unavailable
from relay.collect.sources import Batch, Notice
from relay.collect.store import catalog, collect
from relay.collect.viewer import render

EX = Path(__file__).resolve().parents[1] / "examples"
PROFILE = EX / "feeds.toml"
SAMPLE = EX / "team.json"
XML = b"""<rss><channel><item><title>Review</title><guid>ABC</guid>
<link>https://example.invalid/alert</link><description>CVE-2099-1001</description>
</item></channel></rss>"""
KEY = "demo-token-aaa"
OTHER = "demo-token-bbb"
BASE = "https://team.invalid/journal"


class Fake:
    calls = 0

    def __init__(self, *responses):
        self.responses = iter(responses)
        self.history = []

    def get(self, url, **kwargs):
        self.calls += 1
        self.history.append((url, kwargs))
        response = next(self.responses)
        if isinstance(response, Exception):
            raise response
        if isinstance(response, Response):
            return response
        return Response(response, {})


def page(uid, cursor=None):
    data = json.loads(SAMPLE.read_bytes())
    data["data"]["advisories"][0]["id"] = uid
    data["data"]["next"] = cursor
    return json.dumps(data).encode()


@pytest.fixture
def adapters(monkeypatch):
    monkeypatch.setenv("RELAY_FEED_TEAM_URL", BASE)
    monkeypatch.setenv("RELAY_FEED_TEAM_KEY", KEY)
    monkeypatch.setenv("RELAY_FEED_PLANT_URL", "https://plant.invalid/list")
    monkeypatch.setenv("RELAY_FEED_PLANT_KEY", OTHER)
    return {name: Configured(name, spec) for name, spec in read_profile(PROFILE).feeds.items()}


def test_preview_never_opens_network_or_needs_auth(monkeypatch, capsys):
    monkeypatch.delenv("RELAY_FEED_TEAM_URL", raising=False)
    monkeypatch.setattr(Client, "get", lambda *a, **kw: pytest.fail("network"))
    assert main(["preview-feed", "team", str(SAMPLE), "--config", str(PROFILE)]) == 0
    info = json.loads(capsys.readouterr().out)
    first = info["notices"][0]
    assert (
        first["identifier"] == "TEAM-42"
        and first["cvss"][0]["score"] == 8.7
        and first["products"] == ["supplier gateway < 2.5"]
    )
    assert main(["preview-feed", "team", str(EX / "site.json"), "--config", str(PROFILE)]) == 2
    assert main(["collect", "--config", str(PROFILE), "--check-config"]) == 2
    assert "RELAY_FEED_TEAM_URL" in capsys.readouterr().out
    assert main(["collect", "--config", str(PROFILE), "--exclude", "team", "--check-config"]) == 0
    assert main(["collect", "--only", "bad", "--check-config"]) == 2


def test_cli_private_catalog(tmp_path, monkeypatch, capsys, adapters):
    client = Fake(SAMPLE.read_bytes(), XML)
    monkeypatch.setattr("relay.collect.store.Client", lambda: client)
    db = tmp_path / "db"
    assert (
        main(
            [
                "collect",
                "--store",
                str(db),
                "--config",
                str(PROFILE),
                "--only",
                "team",
                "--only",
                "plant",
            ]
        )
        == 0
    )
    summary = capsys.readouterr().out
    assert set(json.loads(summary)) == {"team", "plant"}
    assert main(["inbox", "--source", "team", "--store", str(db), "--format", "json"]) == 0
    groups = json.loads(capsys.readouterr().out)["advisories"]
    assert len(groups) == 1 and groups[0]["sources"] == ["plant", "team"]
    assert groups[0]["kev"] is None
    assert main(["assess", str(EX / "site.json"), "--intel", str(db), "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    row = next(r for r in report["findings"] if r["id"] == "R-02")
    assert len(row["advisories"]) == 2 and not row["known_exploited"]
    for value in (KEY, OTHER, BASE, "plant.invalid"):
        assert value not in str(report) + summary
        assert value.encode() not in db.read_bytes()


def test_auth_scoped_even_when_host_matches_builtin(monkeypatch, tmp_path, adapters):
    class Stream(io.BytesIO):
        headers = {}
        status = 200

    history = []

    def stub(req, timeout):
        history.append(req)
        return Stream(SAMPLE.read_bytes() if len(history) == 1 else XML)

    monkeypatch.setenv("RELAY_GITHUB_TOKEN", "private-account")
    monkeypatch.setenv("RELAY_FEED_TEAM_URL", "https://api.github.com/testing")
    client = Client()
    monkeypatch.setattr(client.opener, "open", stub)
    status = collect(tmp_path / "db", ["team", "plant"], adapters=adapters, client=client)
    assert all(s["status"] == "ok" for s in status.values())
    assert history[0].get_header("Authorization") == "Bearer " + KEY
    assert history[1].get_header("X-api-key") == OTHER
    assert not history[1].has_header("Authorization") and not history[0].has_header("X-api-key")
    assert "private-account" not in str([r.headers for r in history])


def test_cursor_is_data_and_late_failure_preserves_checkpoint(tmp_path, adapters):
    db = tmp_path / "db"
    cursor = "https://foreign.invalid/?some=true&next=next"
    client = Fake(page("one", cursor), page("two"))
    first = collect(db, ["team"], client=client, adapters=adapters)["team"]
    assert first["received"] == 2
    url = urlsplit(client.history[1][0])
    assert url.hostname == "team.invalid" and url.path == "/journal"
    query = parse_qs(url.query)
    assert query["cursor"] == [cursor] and query["updated_before"] == [first["through"]]
    for fake in (
        Fake(page("three", "c"), Unavailable("HTTP 503")),
        Fake(page("three", "c"), page("four", "c")),
        Fake(page("three", "c"), page("three")),
        Fake(b"{}"),
    ):
        after = collect(db, ["team"], client=fake, adapters=adapters)["team"]
        assert after["status"] == "failed" and after["through"] == first["through"]
        with catalog(db) as cache:
            assert {r.identifier for r in cache.records()} == {"one", "two"}


def test_validators_are_private_and_do_not_cross_endpoint(tmp_path, adapters, monkeypatch):
    db = tmp_path / "db"

    def run(c):
        return collect(db, ["plant"], adapters=adapters, client=c)["plant"]

    assert run(Fake(Response(XML, {"etag": "hidden-per-user-tag"})))["received"] == 1
    repeat = Fake(Response(b"", {}, True))
    assert run(repeat)["status"] == "unchanged"
    assert repeat.history[0][1]["validators"] == {"etag": "hidden-per-user-tag"}
    with catalog(db) as c:
        assert "hidden-per-user-tag" not in render(c.inbox())
    monkeypatch.setenv("RELAY_FEED_PLANT_URL", "https://different.invalid/rss")
    c = Fake(Unavailable("HTTP 500"))
    assert run(c)["hidden"]
    assert not c.history[0][1]["validators"]
    with catalog(db) as cache:
        assert cache.inbox()["total"] == 0
    assert run(Fake(XML.replace(b"ABC", b"XYZ")))["status"] == "ok"
    with catalog(db) as cache:
        assert [r.identifier for r in cache.records()] == ["XYZ"]


@pytest.mark.parametrize(
    "bad",
    [
        "http://host.invalid",
        "file:///test",
        "https://a@host.invalid/path",
        "https://x.invalid/?key=x",
        "https://x.invalid/#f",
        "https://a.invalid:wrong",
        "https://bad.invalid\\p",
        "https://x.invalid/\n",
    ],
)
def test_invalid_endpoint(bad):
    with pytest.raises(Unavailable):
        Endpoint(bad)


def test_block_redirect_and_path_change(monkeypatch):
    client = Client()

    def redirect(req, timeout):
        raise HTTPError(req.full_url, 302, "", {"Location": "https://foreign.invalid/"}, None)

    monkeypatch.setattr(client.opener, "open", redirect)
    endpoint = Endpoint(BASE, {"Authorization": "Bearer " + KEY})
    with pytest.raises(Unavailable, match="HTTP 302"):
        client.get(BASE, binding=endpoint)
    with pytest.raises(Unavailable, match="mismatch"):
        client.get(BASE + "2", binding=endpoint)
    assert client.calls == 1 and KEY not in repr(endpoint)


@pytest.mark.parametrize(
    "before,after",
    [
        ('"X-API-Key"', '"Host"'),
        ('"X-API-Key"', '"X-Forwarded-Host"'),
        ("team", "kev"),
        ("team", "TEAM"),
        ('"bearer"', '"secret"'),
        ("cursor_path", "unknown_field"),
        ('type = "json"', 'secret = "hidden"'),
        ('"updated_after"', '"cursor"'),
        ("version = 1", "version = 2"),
        ('id = "id"', 'id = "bad..field"'),
        ("spacing_seconds = 3", "spacing_seconds = 0"),
    ],
)
def test_misconfigured_or_unsafe_profile(before, after, tmp_path):
    path = tmp_path / "profile"
    path.write_text(PROFILE.read_text(encoding="utf8").replace(before, after), encoding="utf8")
    with pytest.raises(ValueError, match="invalid feed profile") as err:
        read_profile(path)
    assert "hidden" not in str(err.value)


def test_missing_or_reflected_secret_isolated(tmp_path, monkeypatch, adapters):
    db = tmp_path / "db"
    reflected = page(KEY)
    result = collect(db, ["team", "plant"], client=Fake(reflected, XML), adapters=adapters)
    assert result["team"]["status"] == "failed" and result["plant"]["status"] == "ok"
    assert KEY not in str(result) and KEY.encode() not in db.read_bytes()
    monkeypatch.delenv("RELAY_FEED_TEAM_KEY")
    result = collect(db, ["team", "plant"], client=Fake(XML), adapters=adapters)
    assert result["team"]["requests"] == 0 and "RELAY_FEED_TEAM_KEY" in result["team"]["error"]


def test_operator_adapter_and_no_override(tmp_path):
    db = tmp_path / "db"

    def own(client, window):
        return Batch([Notice(source="own", identifier="1", title="Review", link="")])

    assert collect(db, ["own"], adapters={"own": own})["own"]["received"] == 1
    with pytest.raises(ValueError):
        collect(db, ["kev"], adapters={"kev": own})
    assert collect(db, ["alias"], adapters={"alias": own})["alias"]["status"] == "failed"


def test_json_root_public_sample(monkeypatch, tmp_path):
    spec = read_profile(EX / "public.toml").feeds["redhat"]
    monkeypatch.setenv("RELAY_FEED_REDHAT_URL", BASE)
    raw = [
        {
            "CVE": "CVE-2099-1001",
            "bugzilla_description": "Test",
            "resource_url": "https://example.invalid/1",
            "public_date": "2026-12-22",
            "affected_packages": None,
        }
    ]
    client = Fake(json.dumps(raw).encode())
    result = collect(
        tmp_path / "db", ["redhat"], adapters={"redhat": Configured("redhat", spec)}, client=client
    )
    assert result["redhat"]["received"] == 1 and client.history[0][0] == BASE + "?per_page=20"


def test_two_operator_keys_same_host_distinct_paths(monkeypatch, tmp_path, adapters):
    monkeypatch.setenv("RELAY_FEED_PLANT_URL", "https://team.invalid/other")
    client = Fake(SAMPLE.read_bytes(), XML)
    collect(tmp_path / "db", ["team", "plant"], client=client, adapters=adapters)
    assert client.history[0][1]["binding"].headers == {"Authorization": "Bearer " + KEY}
    assert client.history[1][1]["binding"].headers == {"X-API-Key": OTHER}


def test_summary_partial_and_validation(tmp_path, monkeypatch, capsys, adapters):
    client = Fake(Unavailable("HTTP 503"), XML)
    monkeypatch.setattr("relay.collect.store.Client", lambda: client)
    db = tmp_path / "db"
    assert (
        main(
            [
                "collect",
                "--store",
                str(db),
                "--config",
                str(PROFILE),
                "--only",
                "team",
                "--only",
                "plant",
                "--summary",
            ]
        )
        == 3
    )
    status = capsys.readouterr().out
    assert "HTTP 503" in status and KEY not in status and OTHER not in status
    assert main(["inbox", "--source", "not-a-feed", "--store", str(db)]) == 2


def test_vendor_opt_in_and_omit(monkeypatch, capsys):
    monkeypatch.delenv("RELAY_GITHUB_TOKEN", raising=False)
    assert main(["collect", "--check-config"]) == 0
    first = capsys.readouterr().out
    assert len(first.splitlines()) == 6 and "cisco" not in first
    assert (
        main(
            [
                "collect",
                "--config",
                str(EX / "monitor.toml"),
                "--include",
                "cisco",
                "--exclude",
                "nvd",
                "--check-config",
            ]
        )
        == 0
    )
    selected = capsys.readouterr().out
    assert "cisco" in selected and "nvd" not in selected and "ubuntu" in selected
