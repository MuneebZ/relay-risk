"""One local SQLite file. Only a completed source window advances its cursor."""

import json
import re
import sqlite3
from collections import defaultdict
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from http.client import HTTPException
from pathlib import Path
from tempfile import TemporaryDirectory
from xml.etree.ElementTree import ParseError

from defusedxml.common import DefusedXmlException

from ..feeds import load_feeds
from .http import Client, Unavailable
from .sources import SOURCES, Adapter, Notice, stamp, window_for

API = {"ghsa", "ghsa-graphql", "nvd"}
SCHEMA = """
CREATE TABLE IF NOT EXISTS sources (
    name TEXT PRIMARY KEY, info TEXT NOT NULL, raw BLOB
);
CREATE TABLE IF NOT EXISTS notices (
    source TEXT, identifier TEXT, seen TEXT, record TEXT,
    PRIMARY KEY(source,identifier)
);
PRAGMA user_version=1;
"""


@contextmanager
def database(path: Path, *, write=False):
    if write:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not path.exists():
            path.touch(mode=0o600, exist_ok=False)
    elif not path.is_file():
        raise ValueError("no catalog found, run relay collect first")
    uri = path.resolve().as_uri() + ("?mode=rw" if write else "?mode=ro")
    db = sqlite3.connect(uri, uri=True, timeout=5)
    try:
        db.execute("PRAGMA trusted_schema=OFF")
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if write and version == 0 and not db.execute("SELECT 1 FROM sqlite_master").fetchone():
            db.executescript(SCHEMA)
        elif version != 1:
            raise ValueError("unsupported catalog, use a dedicated Relay file")
        if not write:
            db.execute("BEGIN")
        yield db
    finally:
        db.close()


def _states(db):
    return {name: json.loads(info) for name, info in db.execute("SELECT name,info FROM sources")}


def _save(db, name, info):
    db.execute(
        "INSERT INTO sources(name,info) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET info=excluded.info",
        (name, json.dumps(info, separators=(",", ":"))),
    )


def _public(states):
    # Validators can contain opaque per-customer identifiers. Keep them local.
    result = {
        name: {k: v for k, v in info.items() if k not in {"validators", "identity"}}
        for name, info in states.items()
        if info["enabled"]
    }
    if "cisco" in result:
        result["cisco"]["attribution"] = "Cisco Systems, Inc."
    return result


def collect(
    path: Path,
    names,
    *,
    hours=12,
    client=None,
    now=None,
    adapters: dict[str, Adapter] | None = None,
):
    adapters = adapters or {}
    if any(name in SOURCES or not re.fullmatch(r"[a-z][a-z0-9_]{0,39}", name) for name in adapters):
        raise ValueError("invalid adapter name")
    registry = {**SOURCES, **adapters}
    if not names or set(names) - registry.keys() or not 1 <= hours <= 24:
        raise ValueError("choose known sources and an initial window of 1–24 hours")
    now = (now or datetime.now(UTC)).replace(microsecond=0)
    client = client or Client()
    with database(path, write=True) as db:
        states = _states(db)
        # The selected set is also the active set for subsequent offline reads.
        with db:
            for name, info in states.items():
                if name not in names:
                    _save(db, name, {**info, "enabled": False})
        for name in dict.fromkeys(names):
            info = {**states.get(name, {}), "enabled": True, "attempt": stamp(now)}
            calls = client.calls
            adapter = registry[name]
            incremental = name in API or getattr(adapter, "incremental", False)
            try:
                identity = adapter.identity() if hasattr(adapter, "identity") else None
                replaced = info.get("identity") != identity
                previous = {} if replaced else info
                if replaced and info.get("success"):
                    info["hidden"] = True
                else:
                    info.pop("hidden", None)
                window = window_for(
                    previous.get("through") if incremental else None,
                    now,
                    hours,
                    previous.get("validators", {}),
                )
                batch = adapter(client, window)
                if name not in SOURCES and (
                    batch.snapshot or batch.metadata or any(n.source != name for n in batch.notices)
                ):
                    raise ValueError("adapter returned foreign evidence")
                if sum(max(1, len(n.cves)) for n in batch.notices) > 100_000:
                    raise ValueError("too many bulletin references")
                # Bound repeated detail in JSON and HTML when one large notice
                # is associated with many CVEs.
                if (
                    sum(
                        (len(n.cves) - 1) * len(n.model_dump_json(exclude={"cves"}))
                        for n in batch.notices
                        if len(n.cves) > 1
                    )
                    > 32 * 1024 * 1024
                ):
                    raise ValueError("too many repeated advisory details")
                if batch.unchanged and not previous.get("success"):
                    raise ValueError("no previous snapshot")
                if batch.metadata and batch.metadata["date"] < info.get("metadata", {}).get(
                    "date", ""
                ):
                    raise ValueError("snapshot date went backwards")
            except (
                Unavailable,
                ValueError,
                KeyError,
                TypeError,
                IndexError,
                AttributeError,
                ParseError,
                DefusedXmlException,
                HTTPException,
                OSError,
                OverflowError,
                RecursionError,
            ) as exc:
                # Parser exceptions can contain untrusted content. Do not log bodies.
                msg = str(exc) if isinstance(exc, Unavailable) else "invalid or incomplete response"
                info.update(status="failed", error=msg, requests=client.calls - calls)
                with db:
                    _save(db, name, info)
                continue
            with db:
                if replaced:
                    info = {"enabled": True, "attempt": stamp(now), "identity": identity}
                    db.execute("DELETE FROM notices WHERE source=?", (name,))
                if not batch.unchanged:
                    # Snapshot membership is authoritative only for KEV. Keep recent
                    # RSS articles when they drop off a publisher's short rolling feed.
                    if name == "kev":
                        db.execute("DELETE FROM notices WHERE source=?", (name,))
                    db.executemany(
                        "INSERT OR REPLACE INTO notices VALUES(?,?,?,?)",
                        (
                            (name, n.identifier, stamp(now), n.model_dump_json())
                            for n in batch.notices
                        ),
                    )
                    info.update(
                        validators=batch.validators,
                        metadata=batch.metadata,
                        received=batch.metadata.get("count", len(batch.notices)),
                    )
                if name not in {"kev", "epss"}:
                    if batch.unchanged:
                        # The server still offers this snapshot. Do not age out its records.
                        db.execute(
                            "UPDATE notices SET seen=? WHERE source=? AND seen>=?",
                            (stamp(now), name, info["success"]),
                        )
                    db.execute(
                        "DELETE FROM notices WHERE source=? AND seen<?",
                        (name, stamp(now - timedelta(days=30))),
                    )
                info.update(
                    status="unchanged" if batch.unchanged else "ok",
                    error=None,
                    requests=client.calls - calls,
                    success=stamp(now),
                    through=window.end if incremental else stamp(now),
                )
                _save(db, name, info)
                if batch.snapshot:
                    db.execute("UPDATE sources SET raw=? WHERE name=?", (batch.snapshot, name))
        return _public(_states(db))


class Catalog:
    def __init__(self, db, folder):
        self.states = _public(_states(db))
        self.paths = {}
        for name, raw in db.execute("SELECT name,raw FROM sources WHERE raw IS NOT NULL"):
            if name not in self.states or name not in {"kev", "epss"}:
                continue
            if sha256(raw).hexdigest() != self.states[name]["metadata"]["sha256"]:
                raise ValueError("snapshot hash mismatch")
            path = Path(folder) / name
            path.write_bytes(raw)
            self.paths[name] = path
        self.db = db

    def warnings(self):
        warnings = []
        now = datetime.now(UTC)
        for name, info in self.states.items():
            if info.get("hidden"):
                warnings.append(f"{name} configuration changed. Prior rows hidden.")
            if info["status"] == "failed":
                warnings.append(f"{name} failed. Last success · {info.get('success', 'never')}")
            through = info.get("through")
            if through and now - datetime.fromisoformat(through) > timedelta(hours=24):
                warnings.append(f"{name} coverage more than 24 hours behind · {through}")
            if (
                name == "epss"
                and info.get("metadata")
                and (now.date() - datetime.fromisoformat(info["metadata"]["date"]).date()).days > 2
            ):
                warnings.append("EPSS snapshot more than two calendar days old.")
        return warnings

    def records(self):
        for source, raw in self.db.execute(
            "SELECT source,record FROM notices ORDER BY source,identifier"
        ):
            if source in self.states and not self.states[source].get("hidden"):
                yield Notice.model_validate_json(raw)

    def feeds(self, cves):
        return load_feeds(
            **self.paths, verified_epss=self.states.get("epss", {}).get("metadata"), wanted=cves
        )

    def inbox(self, *, source=None, kev_only=False, search="", limit=None):
        groups = defaultdict(list)
        for notice in self.records():
            # The group key identifies the CVE. Repeating a full list of k IDs
            # in each of k groups would grow quadratically on kernel bulletins.
            row = notice.model_dump(exclude={"cves"})
            row["cve_count"] = len(notice.cves)
            for key in notice.cves or [
                notice.identifier
                if notice.source in {"ghsa", "ghsa-graphql"}
                else f"{notice.source}/{notice.identifier}"
            ]:
                groups[key].append(row)
        feeds = self.feeds({key for key, items in groups.items() if items[0]["cve_count"]})
        results = []
        for key, items in groups.items():
            code = key if items[0]["cve_count"] else None
            intel = feeds.lookup(code)
            if source and not (
                any(r["source"] in source for r in items)
                or ("epss" in source and intel["epss"] is not None)
            ):
                continue
            if kev_only and not intel["kev"]:
                continue
            if (
                search
                and search.casefold()
                not in (
                    key
                    + " "
                    + " ".join(
                        " ".join([i["title"], i["identifier"], *i["products"], *i["cpes"]])
                        for i in items
                    )
                ).casefold()
            ):
                continue
            # Keep issuer-specific ratings, rejection state and product assertions intact.
            items.sort(
                key=lambda i: (i["modified"] or i["published"] or "", i["source"]), reverse=True
            )
            results.append(
                {
                    "id": key,
                    "cve": code,
                    "updated": items[0]["modified"] or items[0]["published"],
                    "sources": sorted({i["source"] for i in items}),
                    "records": items,
                    **intel,
                }
            )
        results.sort(key=lambda r: (r["updated"] or "", r["id"]), reverse=True)
        return {
            "schema_version": "1.0",
            "sources": self.states,
            "warnings": self.warnings(),
            "total": len(results),
            "advisories": results[:limit],
        }

    def attach(self, report):
        index = defaultdict(list)
        for row in report["findings"]:
            if row["cve"]:
                index[row["cve"]].append(row)
            row["advisories"] = []
        for notice in self.records():
            for cve in notice.cves:
                for row in index.get(cve, ()):
                    row["advisories"].append(notice.model_dump())
        report["collection"] = self.states
        report["warnings"].extend(self.warnings())
        return report


@contextmanager
def catalog(path):
    with database(path) as db, TemporaryDirectory() as folder:
        yield Catalog(db, folder)
