"""Read local CISA KEV and FIRST EPSS snapshots. Never infer asset applicability."""

from __future__ import annotations

import csv
import gzip
import hashlib
import io
import json
import re
import zlib
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import date, datetime
from decimal import Decimal
from pathlib import Path
from typing import BinaryIO

_KEV_LIMIT = 8 * 1024 * 1024
_EPSS_LIMIT = 32 * 1024 * 1024
_EPSS_ROWS = 800_000
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
_VERSION = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}")
_NUMBER = re.compile(r"[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]{1,2})?")
_METADATA = re.compile(r"#model_version:([^,]+),score_date:(.+)")
_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?(?:Z|[+-](?:[01][0-9]|2[0-3]):?[0-5][0-9])"
)
Meta = dict[str, str | int]
Forecast = tuple[float, float]


@dataclass(frozen=True, slots=True, repr=False)
class Feeds:
    """Separate missing evidence from a negative KEV lookup and from zero EPSS."""

    _kev: dict[str, str] | None
    _epss: dict[str, Forecast]
    metadata: dict[str, Meta | None]

    def lookup(self, cve: str | None) -> dict[str, bool | str | float | None]:
        listed = added = probability = percentile = None
        if cve is not None:
            _check_cve(cve)
            if self._kev is not None:
                listed = cve in self._kev
                added = self._kev.get(cve)
            probability, percentile = self._epss.get(cve, (None, None))
        return {
            "kev": listed,
            "kev_added": added,
            "epss": probability,
            "epss_percentile": percentile,
        }


def _read(path: Path, limit: int) -> bytes:
    if not path.is_file():
        raise ValueError("expected a regular snapshot file")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("snapshot exceeds size limit")
    return raw


def _check_cve(value: str) -> None:
    if not isinstance(value, str) or not _CVE.fullmatch(value):
        raise ValueError("invalid CVE identifier")


def _metadata(raw: bytes, version: str, timestamp: str, count: int) -> Meta:
    if not isinstance(version, str) or not _VERSION.fullmatch(version):
        raise ValueError("invalid snapshot version")
    if not isinstance(timestamp, str) or not _TIMESTAMP.fullmatch(timestamp):
        raise ValueError("invalid snapshot timestamp")
    return {
        "date": datetime.fromisoformat(timestamp).date().isoformat(),
        "version": version,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "count": count,
    }


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj = dict(pairs)
    if len(pairs) != len(obj):
        raise ValueError("duplicate JSON key")
    return obj


def _reject_constant(_: str) -> None:
    raise ValueError("invalid JSON number")


def _load_kev(path: Path) -> tuple[dict[str, str], Meta]:
    raw = _read(path, _KEV_LIMIT)
    data = json.loads(
        raw.decode("utf-8-sig"), object_pairs_hook=_unique, parse_constant=_reject_constant
    )
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise ValueError("expected a KEV catalog")
    rows = data["vulnerabilities"]
    count = data.get("count")
    if type(count) is not int or count != len(rows) or not rows:
        raise ValueError("empty catalog or incorrect KEV count")
    meta = _metadata(raw, data.get("catalogVersion"), data.get("dateReleased"), count)
    index: dict[str, str] = {}
    fields = ("vendorProject", "product", "vulnerabilityName", "shortDescription", "requiredAction")
    for row in rows:
        if not isinstance(row, dict) or any(not isinstance(row.get(k), str) for k in fields):
            raise ValueError("missing KEV advisory fields")
        cve = row.get("cveID")
        _check_cve(cve)
        if cve in index:
            raise ValueError("duplicate KEV entry")
        for field in ("dateAdded", "dueDate"):
            value = row.get(field)
            if not isinstance(value, str) or date.fromisoformat(value).isoformat() != value:
                raise ValueError("invalid KEV date")
        if row["dateAdded"] > meta["date"]:
            raise ValueError("KEV entry postdates catalog")
        index[cve] = row["dateAdded"]
    return index, meta


def _lines(stream: BinaryIO) -> Iterator[str]:
    # Limit both physical lines and expanded bytes, even for compressed inputs.
    total = 0
    while line := stream.readline(257):
        total += len(line)
        if total > _EPSS_LIMIT or len(line) > 256:
            raise ValueError("EPSS snapshot or row exceeds size limit")
        yield line.decode("ascii")


def _probability(field: str) -> float:
    # The official CSV can use scientific notation for small percentiles.
    if len(field) > 32 or not _NUMBER.fullmatch(field) or Decimal(field) > 1:
        raise ValueError("invalid EPSS fraction")
    return float(field)


def _load_epss(
    path: Path, *, verified: Meta | None = None, wanted: set[str] | None = None
) -> tuple[dict[str, Forecast], Meta]:
    raw = _read(path, _EPSS_LIMIT)
    source = io.BytesIO(raw)
    index: dict[str, Forecast] = {}
    compressed = raw.startswith(b"\x1f\x8b")
    with gzip.GzipFile(fileobj=source, mode="rb") if compressed else source as stream:
        lines = _lines(stream)
        # A local catalog has already checked every field and duplicate at ingestion.
        # Recheck the exact bytes. Stream past unrelated rows without allocating
        # a Python dictionary entry and two floats for every CVE in the world.
        if verified is not None and wanted is not None:
            if hashlib.sha256(raw).hexdigest() != verified["sha256"]:
                raise ValueError("snapshot hash mismatch")
            keys = {key.encode("ascii") for key in wanted}
            total = 0
            while keys and (line := stream.readline(257)):
                total += len(line)
                if total > _EPSS_LIMIT or len(line) > 256:
                    raise ValueError("unexpected stored EPSS size")
                if b'"' in line:  # Legal quoted CSV needs the full CSV parser.
                    return _load_epss(path)
                key, _, rest = line.partition(b",")
                if key in keys:
                    score, rank = rest.decode("ascii").rstrip("\r\n").split(",")
                    index[key.decode("ascii")] = (_probability(score), _probability(rank))
                    keys.remove(key)
            return index, verified
        header = _METADATA.fullmatch(next(lines, "").rstrip("\r\n"))
        reader = csv.reader(lines, strict=True)
        if not header or next(reader, None) != ["cve", "epss", "percentile"]:
            raise ValueError("expected EPSS metadata and CSV header")
        for row in reader:
            if len(row) != 3 or len(index) >= _EPSS_ROWS:
                raise ValueError("invalid EPSS column or row count")
            cve, score, percentile = row
            _check_cve(cve)
            if cve in index:
                raise ValueError("duplicate EPSS entry")
            index[cve] = _probability(score), _probability(percentile)
    if not index:
        raise ValueError("empty EPSS snapshot")
    return index, _metadata(raw, header[1], header[2], len(index))


def load_feeds(
    kev: Path | None = None,
    epss: Path | None = None,
    *,
    verified_epss: Meta | None = None,
    wanted: set[str] | None = None,
) -> Feeds:
    """Build exact-match indexes, rejecting a malformed input as a whole."""
    try:
        catalog, kev_meta = _load_kev(kev) if kev is not None else (None, None)
    except (ValueError, OSError, RecursionError) as exc:
        raise ValueError("Invalid KEV snapshot. Check the catalog, count and dates.") from exc
    try:
        forecasts, epss_meta = (
            _load_epss(epss, verified=verified_epss, wanted=wanted)
            if epss is not None
            else ({}, None)
        )
    except (ValueError, OSError, EOFError, csv.Error, zlib.error) as exc:
        raise ValueError("Invalid EPSS snapshot. Check the header, rows and gzip data.") from exc
    return Feeds(catalog, forecasts, {"kev": kev_meta, "epss": epss_meta})
