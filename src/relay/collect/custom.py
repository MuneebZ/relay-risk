"""Operator-defined GET feeds. Configuration is data, never a plugin loader."""

import json
import os
import re
import tomllib
from hashlib import sha256
from pathlib import Path
from typing import Annotated, Literal, Self
from urllib.parse import urlencode, urlsplit
from xml.etree.ElementTree import ParseError

from defusedxml.common import DefusedXmlException
from pydantic import Field, model_validator

from ..models import Record
from .http import Client, Endpoint, Unavailable
from .sources import (
    DEFAULT,
    SOURCES,
    Batch,
    Notice,
    Rating,
    Window,
    clean,
    cve_id,
    rss_items,
    timestamp,
)

FieldPath = Annotated[
    str, Field(pattern=r"^[a-zA-Z0-9_@/-]+([. ][a-zA-Z0-9_@/-]+)*$", max_length=150)
]
Param = Annotated[str, Field(pattern=r"^[a-zA-Z0-9_.-]{1,64}$")]
MAX_BYTES = 8 * 1024 * 1024
MAX_ROWS = 20_000
INVALID = (
    ValueError,
    TypeError,
    LookupError,  # Missing keys and unknown XML encodings.
    AttributeError,
    ParseError,
    DefusedXmlException,
    RecursionError,
    OverflowError,
)


class Mismatch(ValueError):
    """Says where a file departs from its mapping, without repeating its content."""


class Fields(Record):
    id: FieldPath
    title: FieldPath
    link: FieldPath | None = None
    cves: FieldPath | None = None
    published: FieldPath | None = None
    modified: FieldPath | None = None
    products: FieldPath | None = None
    cpes: FieldPath | None = None
    score: FieldPath | None = None
    vector: FieldPath | None = None
    status: FieldPath | None = None


class Feed(Record):
    type: Literal["json", "rss"]
    auth: Literal["none", "bearer", "header"] = "none"
    header: str | None = None
    spacing_seconds: int = Field(default=2, ge=1, le=120)
    params: dict[Param, str] = Field(default_factory=dict, max_length=20)
    items: FieldPath | None = None
    fields: Fields | None = None
    since_param: Param | None = None
    until_param: Param | None = None
    cursor_param: Param | None = None
    cursor_path: FieldPath | None = None

    @model_validator(mode="after")
    def consistent(self) -> Self:
        if (self.header is not None) != (self.auth == "header"):
            raise ValueError("header auth requires a header name")
        if self.header is not None:
            # Do not let a config change routing, caching or connection semantics.
            if not re.fullmatch(
                r"(?i)(?:x-[a-z0-9_-]{1,60}|api[-_]?key|auth[-_]?key|(?:private-|api-)?token|authorization|key)",
                self.header,
            ) or self.header.lower().startswith(
                ("x-forwarded", "x-original", "x-rewrite", "x-http-method", "x-proxy")
            ):
                raise ValueError("unsupported API header")
        if (self.type == "json") != bool(self.fields):
            raise ValueError("only JSON uses a field map")
        if self.fields and bool(self.fields.score) != bool(self.fields.vector):
            raise ValueError("score and vector must be paired")
        if bool(self.cursor_param) != bool(self.cursor_path) or (
            self.until_param and not self.since_param
        ):
            raise ValueError("incomplete pagination or time window")
        if self.type == "rss" and (self.items or self.cursor_param or self.since_param):
            raise ValueError("RSS needs a single snapshot")
        keys = [
            *self.params,
            *filter(None, (self.cursor_param, self.since_param, self.until_param)),
        ]
        if len(set(keys)) != len(keys) or len(urlencode(self.params)) > 2048:
            raise ValueError("invalid query mapping")
        return self


class Profile(Record):
    version: Literal[1]
    enabled: list[str] = Field(min_length=1, max_length=64)
    feeds: dict[str, Feed] = Field(default_factory=dict, max_length=50)

    @model_validator(mode="after")
    def known(self) -> Self:
        if any(not re.fullmatch(r"[a-z][a-z0-9_]{0,39}", n) or n in SOURCES for n in self.feeds):
            raise ValueError("use a unique lower-case feed name")
        if set(self.enabled) - SOURCES.keys() - self.feeds.keys() or len(self.enabled) != len(
            set(self.enabled)
        ):
            raise ValueError("unknown or repeated source")
        return self


def read_profile(path: Path | None):
    if path is None:
        return Profile(version=1, enabled=DEFAULT)
    try:
        if not path.is_file() or path.stat().st_size > 65536:
            raise ValueError
        with path.open("rb") as file:
            return Profile.model_validate(tomllib.load(file))
    except (ValueError, TypeError, RecursionError, OverflowError) as exc:
        # A TOML diagnostic can contain the whole line, including an accidental key.
        fields = (
            exc.errors(include_input=False, include_url=False)[0]["loc"]
            if hasattr(exc, "errors")
            else ()
        )
        # Show schema field names only.
        where = [
            f
            for f in fields
            if f in Feed.model_fields or f in Profile.model_fields or f in Fields.model_fields
        ]
        raise ValueError(
            "invalid feed profile"
            + (" near " + ".".join(where) if where else "")
            + " — compare it with examples/feeds.toml"
        ) from None


def _field(obj, path, default=None):
    if path is None:
        return default
    for key in path.split("."):
        if obj is None:
            return None
        obj = obj[key]
    return obj


def _values(value):
    if value is None:
        return []
    items = value if isinstance(value, list) else [value]
    if len(items) > 128 or any(
        not isinstance(v, str) or len(v) > 512 or not v.strip() for v in items
    ):
        raise ValueError("invalid field list")
    return [clean(v) for v in items]


def _identifier(value):
    if type(value) not in (str, int) or len(str(value)) > 512 or clean(str(value)) != str(value):
        raise ValueError("invalid identifier")
    if not str(value):
        raise ValueError("empty identifier")
    return str(value)


def _title(value):
    title = clean(value)
    if not title:
        raise ValueError("empty title")
    return title


def _typed(value, strict):
    """A one-off file must say null for a missing value. Other blanks are ambiguous."""
    if strict and value is not None and not (isinstance(value, str) and value.strip()):
        raise ValueError("expected text or null")
    return value


def _link(value):
    link = value or ""
    if link:
        u = urlsplit(link)
        if (
            u.scheme != "https"
            or not u.hostname
            or u.username is not None
            or len(link) > 2048
            or not link.isprintable()
        ):
            raise ValueError("invalid link")
    return link


def _status(value):
    if value not in ("active", "withdrawn", "rejected"):
        raise ValueError("invalid status")
    return value


def _record(name, fields, obj, strict):
    def read(key, convert, default=None):
        try:
            return convert(_field(obj, getattr(fields, key), default))
        except INVALID:
            raise Mismatch("score or vector" if key == "score" else key) from None

    def ratings(_):
        score, vector = _field(obj, fields.score), _field(obj, fields.vector)
        if score is None and vector is None:
            return []
        if (
            isinstance(score, bool)
            or not isinstance(vector, str)
            or not vector
            or len(vector) > 512
        ):
            raise ValueError("invalid CVSS")
        return [Rating(issuer=name, score=score, vector=clean(vector))]

    return Notice(
        source=name,
        identifier=read("id", _identifier),
        title=read("title", lambda value: _title(_typed(value, strict))),
        link=read("link", lambda value: _link(_typed(value, strict))),
        cves=read("cves", lambda value: sorted({cve_id(v) for v in _values(value)})),
        products=read("products", _values),
        cpes=read("cpes", _values),
        published=read("published", lambda value: timestamp(_typed(value, strict))),
        modified=read("modified", lambda value: timestamp(_typed(value, strict))),
        status=read("status", _status, "active"),
        cvss=read("score", ratings),
    )


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate key")
    return obj


def _constant(_):
    raise ValueError("invalid JSON number")


def parse(name, spec, raw, *, strict=False):
    """Map one page. `strict` reads a one-off file, which has no history to fall back on."""
    if len(raw) > MAX_BYTES:
        raise ValueError("page too large")
    if spec.type == "rss":
        return rss_items(name, raw, merge=not strict), None
    try:
        data = json.loads(
            raw, object_pairs_hook=_unique, parse_constant=_constant if strict else None
        )
    except INVALID:
        raise Mismatch("that it is UTF-8 JSON without repeated keys") from None
    try:
        items = _field(data, spec.items, data)
        cursor = _field(data, spec.cursor_path)
    except INVALID:
        raise Mismatch("items or cursor_path") from None
    if not isinstance(items, list):
        raise Mismatch("items")
    if len(items) > MAX_ROWS:
        raise Mismatch(f"the record count, over {MAX_ROWS}")
    if cursor is not None and (not isinstance(cursor, str) or len(cursor) > 2048):
        raise Mismatch("cursor_path")
    rows = []
    for number, item in enumerate(items, 1):
        try:
            rows.append(_record(name, spec.fields, item, strict))
        except Mismatch as exc:
            raise Mismatch(f"{exc}, row {number}") from None
    return rows, cursor


def load(profile, name, path, *, label, strict=False):
    """Read one local file through its mapping. Report the place, never the content."""
    if name not in profile.feeds:
        raise ValueError("choose a configured custom source")
    if not path.is_file():
        raise ValueError(f"{label} not found, or not a regular file")
    with path.open("rb") as sample:
        raw = sample.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError(f"{label} is larger than {MAX_BYTES // 1048576} MiB")
    try:
        rows, cursor = parse(name, profile.feeds[name], raw, strict=strict)
        return raw, rows, cursor
    except INVALID as exc:
        where = f" · check {exc}" if isinstance(exc, Mismatch) else ""
        raise ValueError(f"{label} does not match the configured feed{where}") from None


def preview(profile, name, path):
    _, rows, cursor = load(profile, name, path, label="sample")
    return {
        "source": name,
        "count": len(rows),
        "more_pages": bool(cursor),
        "notices": [r.model_dump() for r in rows],
    }


def binding(name, spec):
    prefix = "RELAY_FEED_" + name.upper()
    url = os.getenv(prefix + "_URL", "")
    if not url:
        raise Unavailable("set " + prefix + "_URL")
    headers = {}
    if spec.auth != "none":
        key = os.getenv(prefix + "_KEY", "")
        if (
            not key
            or not key.isascii()
            or not key.isprintable()
            or len(key) > 4096
            or key != key.strip()
        ):
            raise Unavailable("check " + prefix + "_KEY")
        if spec.auth == "bearer":
            headers["Authorization"] = "Bearer " + key
        else:
            headers[spec.header] = key
    return Endpoint(url, headers, spec.spacing_seconds)


class Configured:
    def __init__(self, name, spec):
        self.name, self.spec = name, spec
        self.incremental = bool(spec.since_param)

    def identity(self):
        # Invalidate cursors and rows on a change of mapping or endpoint.
        url = os.getenv("RELAY_FEED_" + self.name.upper() + "_URL", "")
        return sha256((self.spec.model_dump_json() + "\0" + url).encode()).hexdigest()

    def __call__(self, client: Client, window: Window) -> Batch:
        spec = self.spec
        endpoint = binding(self.name, spec)
        params = dict(spec.params)
        if self.incremental:
            params[spec.since_param] = window.start
            if spec.until_param:
                params[spec.until_param] = window.end
        cacheable = not self.incremental and not spec.cursor_param
        batch = Batch()
        seen, identifiers = set(), set()
        total = 0
        for _ in range(50):
            url = endpoint.url + ("?" + urlencode(params) if params else "")
            res = client.get(
                url,
                binding=endpoint,
                validators=window.validators if cacheable else None,
                limit=MAX_BYTES,
            )
            if res.unchanged:
                if not cacheable or not window.validators:
                    raise ValueError("unexpected 304")
                return Batch(unchanged=True)
            total += len(res.body)
            if total > 32 * 1024 * 1024:
                raise ValueError("feed too large")
            if cacheable:
                batch.validators = {
                    k: v
                    for k, v in res.headers.items()
                    if k in ("etag", "last-modified") and v.isprintable() and len(v) <= 1024
                }
            rows, cursor = parse(self.name, spec, res.body)
            if len(rows) + len(batch.notices) > MAX_ROWS:
                raise ValueError("feed too large")
            secret = (
                os.getenv("RELAY_FEED_" + self.name.upper() + "_KEY") if endpoint.headers else None
            )
            if secret and (
                secret in str(batch.validators)
                or (cursor and secret in cursor)
                or secret.encode() in res.body
                or any(secret in str(n.model_dump()) or secret in n.model_dump_json() for n in rows)
            ):
                raise Unavailable("credential reflected in feed")
            for n in rows:
                if n.identifier in identifiers:
                    raise ValueError("duplicate advisory")
                identifiers.add(n.identifier)
            batch.notices.extend(rows)
            if not cursor:
                return batch
            if cursor in seen:
                break
            seen.add(cursor)
            params[spec.cursor_param] = cursor
        raise Unavailable("incomplete custom feed window")
