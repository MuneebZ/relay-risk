"""Snapshot import tests use synthetic CVEs and no network."""

import gzip
import hashlib
import json
from pathlib import Path

import pytest

from relay import feeds
from relay.feeds import load_feeds

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
KEV = EXAMPLES / "kev.json"
EPSS = EXAMPLES / "epss.csv"
HEADER = b"#model_version:v2026.06.15,score_date:2026-12-01T12:00:20Z\ncve,epss,percentile\n"
ROW = b"CVE-2099-1001,0.032,0.883\n"
EMPTY = {"kev": None, "kev_added": None, "epss": None, "epss_percentile": None}


def test_synthetic_snapshots_preserve_provenance_and_join_by_id():
    snapshots = load_feeds(KEV, EPSS)
    assert snapshots.lookup("CVE-2099-1001") == {
        "kev": True,
        "kev_added": "2026-11-28",
        "epss": 0.032,
        "epss_percentile": 0.883,
    }
    assert snapshots.lookup("CVE-2099-1002") == {
        "kev": False,
        "kev_added": None,
        "epss": 0.234,
        "epss_percentile": 0.974,
    }
    for key, path, count in [("kev", KEV, 1), ("epss", EPSS, 6)]:
        assert snapshots.metadata[key] == {
            "date": "2026-12-01",
            "version": "demo.2026.12.01",
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "count": count,
        }
    assert snapshots.lookup("CVE-2099-10010") == {**EMPTY, "kev": False}
    assert snapshots.lookup(None) == EMPTY
    assert load_feeds().lookup("CVE-2099-1001") == EMPTY
    assert load_feeds().metadata == {"kev": None, "epss": None}


def test_zero_probabilities_and_scientific_notation_in_gzip(tmp_path):
    data = HEADER + b"CVE-2099-1001,0,4e-05\nCVE-2099-1002,1.0,1\n"
    snapshot = tmp_path / "snapshot"
    snapshot.write_bytes(gzip.compress(data, mtime=0))
    indexes = load_feeds(epss=snapshot)
    assert indexes.lookup("CVE-2099-1001") == {
        **EMPTY,
        "epss": 0.0,
        "epss_percentile": 0.00004,
    }
    assert indexes.lookup("CVE-2099-1002")["epss"] == 1.0
    assert indexes.metadata["epss"]["sha256"] == hashlib.sha256(snapshot.read_bytes()).hexdigest()


@pytest.mark.parametrize(
    "cve", ["CVE-2099-100", "cve-2099-1001", "CVE-2099-1001\n", "CVE-2099-１００１"]
)
def test_exact_canonical_cve_required(cve):
    with pytest.raises(ValueError, match="CVE"):
        load_feeds().lookup(cve)


@pytest.mark.parametrize(
    "content",
    [
        b"[]",
        KEV.read_bytes().replace(b'"count": 1', b'"count": 1, "count": 1'),
        KEV.read_bytes().replace(b'"count": 1', b'"count": 1, "unexpected": NaN'),
        b"[" * 5000,
        b"\xff",
        b"{}",
    ],
)
def test_malformed_kev_is_rejected(tmp_path, content):
    path = tmp_path / "catalog"
    path.write_bytes(content)
    with pytest.raises(ValueError, match="KEV"):
        load_feeds(kev=path)


@pytest.mark.parametrize(
    "patch",
    [
        {"count": True},
        {"count": 2},
        {"dateReleased": "2026-02-30T12:00:00Z"},
        {"dateReleased": "2026-12-01T12:00:00+00:75"},
        {"catalogVersion": "<script>"},
        {"count": 0, "vulnerabilities": []},
    ],
)
def test_invalid_metadata_rejected(tmp_path, patch):
    path = tmp_path / "catalog"
    path.write_text(json.dumps({**json.loads(KEV.read_bytes()), **patch}), encoding="utf-8")
    with pytest.raises(ValueError, match="KEV"):
        load_feeds(kev=path)


@pytest.mark.parametrize(
    "patch",
    [
        {},
        {"cveID": "CVE-2099-1001 "},
        {"dateAdded": "2026-12-02"},
        {"dateAdded": 123},
        {"dueDate": "2026-15-01"},
        {"vendorProject": None},
    ],
)
def test_duplicate_or_invalid_extra_row_rejects_whole_catalog(tmp_path, patch):
    path = tmp_path / "catalog"
    catalog = json.loads(KEV.read_bytes())
    catalog["count"] = 2
    row = dict(catalog["vulnerabilities"][0])
    if patch:
        row.update(cveID="CVE-2099-1002")
    catalog["vulnerabilities"].append({**row, **patch})
    path.write_text(json.dumps(catalog), encoding="utf-8")
    with pytest.raises(ValueError, match="KEV"):
        load_feeds(kev=path)


@pytest.mark.parametrize(
    "content",
    [
        HEADER,
        ROW,
        HEADER + ROW * 2,
        HEADER.replace(b"percentile", b"probability") + ROW,
        HEADER.replace(b"-12-", b"-13-") + ROW,
        HEADER + b"\xff",
        HEADER + ROW + b"CVE-2099-1002,1.00000000000000000001,0.1\n",
        HEADER + b"CVE-2099-1001,0.1,0.2,extra\n",
        HEADER + b"CVE-2099-1001,-1,0.2\n",
        HEADER + b"CVE-2099-1001,NaN,0.2\n",
        HEADER + b"CVE-2099-1001,0,1.1\n",
        HEADER + b"CVE-2099-1001,0,1e9999\n",
        HEADER + b'CVE-2099-1001,0,"0.2\n',
        HEADER + b"A" * 257,
        gzip.compress(HEADER + ROW)[:-1],
        b"\x1f\x8b12345",
    ],
)
def test_invalid_epss_rejects_whole_snapshot(tmp_path, content):
    path = tmp_path / "snapshot"
    path.write_bytes(content)
    with pytest.raises(ValueError, match="EPSS"):
        load_feeds(kev=KEV, epss=path)


def test_size_and_row_budgets(tmp_path, monkeypatch):
    compressed = tmp_path / "snapshot"
    compressed.write_bytes(gzip.compress(EPSS.read_bytes()))
    monkeypatch.setattr(feeds, "_EPSS_LIMIT", compressed.stat().st_size)
    for path in (EPSS, compressed):
        with pytest.raises(ValueError, match="EPSS"):
            load_feeds(epss=path)
    monkeypatch.setattr(feeds, "_EPSS_LIMIT", EPSS.stat().st_size)
    monkeypatch.setattr(feeds, "_EPSS_ROWS", 5)
    with pytest.raises(ValueError, match="EPSS"):
        load_feeds(epss=EPSS)


def test_missing_and_nonregular_inputs_fail(tmp_path):
    with pytest.raises(ValueError, match="KEV"):
        load_feeds(kev=tmp_path / "missing")
    with pytest.raises(ValueError, match="EPSS"):
        load_feeds(epss=tmp_path)


@pytest.mark.parametrize("quoted", [False, True])
@pytest.mark.parametrize("compressed", [False, True])
def test_verified_catalog_subset_equals_full_parser(tmp_path, quoted, compressed):
    path = tmp_path / "scores"
    data = EPSS.read_bytes()
    if quoted:
        data = data.replace(b"CVE-2099-1001", b'"CVE-2099-1001"')
    path.write_bytes(gzip.compress(data) if compressed else data)
    all_scores = load_feeds(epss=path)
    wanted = {"CVE-2099-1001", "CVE-2099-1003", "CVE-2099-5555"}
    subset = load_feeds(epss=path, wanted=wanted, verified_epss=all_scores.metadata["epss"])
    assert subset.metadata == all_scores.metadata
    assert all(subset.lookup(code) == all_scores.lookup(code) for code in wanted)
    with pytest.raises(ValueError):
        load_feeds(epss=path, wanted=wanted, verified_epss={"sha256": "wrong"})
