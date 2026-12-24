"""Built-in, fixed-origin adapters. One batch represents a complete sync window."""

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from html import unescape
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal
from urllib.parse import parse_qs, urlencode, urlsplit

from defusedxml import ElementTree
from pydantic import BaseModel, ConfigDict, Field

from ..feeds import load_feeds
from .http import Client, Response, Unavailable

RSS = {
    "ics": "https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml",
    "alerts": "https://www.cisa.gov/cybersecurity-advisories/alerts.xml",
    "msrc": "https://api.msrc.microsoft.com/update-guide/rss",
    "cisco": "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml",
    "paloalto": "https://security.paloaltonetworks.com/rss.xml",
    "fortinet": "https://filestore.fortinet.com/fortiguard/rss/ir.xml",
    "ubuntu": "https://ubuntu.com/security/notices/rss.xml",
    "aws": "https://aws.amazon.com/security/security-bulletins/rss/feed/",
}
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MIRROR = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
EPSS = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
CVE = re.compile(r"\bCVE-[0-9]{4}-[0-9]{4,19}\b", re.I)
MAX_PAGES = 50


class Rating(BaseModel):
    model_config = ConfigDict(allow_inf_nan=False)
    score: float = Field(ge=0, le=10)
    vector: str
    issuer: str


class Notice(BaseModel):
    source: str
    identifier: str = Field(min_length=1, max_length=1024)
    title: str = Field(min_length=1, max_length=512)
    link: str
    published: str | None = None
    modified: str | None = None
    status: Literal["active", "withdrawn", "rejected"] = "active"
    relation: Literal["record", "mention"] = "record"
    cves: list[str] = Field(default_factory=list)
    products: list[str] = Field(default_factory=list)
    cpes: list[str] = Field(default_factory=list)
    cvss: list[Rating] = Field(default_factory=list)
    partial: bool = False


@dataclass
class Batch:
    notices: list[Notice] = field(default_factory=list)
    validators: dict = field(default_factory=dict)
    unchanged: bool = False
    snapshot: bytes | None = None
    metadata: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Window:
    start: str
    end: str
    validators: dict


Adapter = Callable[[Client, Window], Batch]


def stamp(dt):
    return dt.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def timestamp(value):
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        dt = parsedate_to_datetime(value)
    return stamp(dt if dt.tzinfo else dt.replace(tzinfo=UTC))


def clean(value):
    return " ".join("".join(c if c.isprintable() else " " for c in value).split())[:512]


def cve_id(text):
    if not CVE.fullmatch(text):
        raise ValueError("invalid CVE")
    return text.upper()


def rss_items(name, raw, *, merge=True):
    channel = ElementTree.fromstring(raw, forbid_dtd=True).find("channel")
    if channel is None or not 0 < len(channel.findall("item")) <= 20000:
        raise ValueError("empty or invalid RSS")
    latest = {}
    rows = []
    for item in channel.findall("item"):
        title = clean(item.findtext("title") or "")
        url = item.findtext("link") or ""
        identifier = clean(item.findtext("guid") or url)
        if (
            urlsplit(url).scheme != "https"
            or not urlsplit(url).hostname
            or urlsplit(url).username is not None
            or len(url) > 2048
            or not url.isprintable()
        ):
            raise ValueError("invalid RSS link")
        published = timestamp(item.findtext("pubDate"))
        # Only index identifiers. A CVE reference in prose does not establish applicability.
        content = unescape(item.findtext("description") or "")
        ids = sorted({s.upper() for s in CVE.findall(" ".join([title, identifier, url, content]))})
        if len(ids) > 4096:
            raise ValueError("oversized bulletin")
        row = Notice(
            source=name,
            identifier=identifier,
            title=title,
            link=url,
            published=published,
            relation="mention",
            cves=ids,
        )
        if not merge:
            # A one-off file has no revision history. Its reader rejects repeats.
            rows.append(row)
            continue
        previous = latest.get(identifier)
        if previous:
            dates = [v for v in (previous.published, previous.modified, published) if v]
            if (previous.modified or previous.published or "") > (published or ""):
                row = previous
            if dates:
                row.modified = max(dates)
                row.published = min(dates)
        latest[identifier] = row
    return list(latest.values()) if merge else rows


def _snapshot(name, raw):
    # Reuse the strict offline readers and save the exact bytes they accepted.
    with TemporaryDirectory() as folder:
        file = Path(folder) / name
        file.write_bytes(raw)
        meta = load_feeds(**{name: file}).metadata[name]
    batch = Batch(snapshot=raw, metadata=meta)
    if name == "kev":
        for v in json.loads(raw)["vulnerabilities"]:
            batch.notices.append(
                Notice(
                    source=name,
                    identifier=v["cveID"],
                    cves=[v["cveID"]],
                    title=clean(v["vulnerabilityName"]),
                    products=[clean(v["vendorProject"] + " " + v["product"])],
                    link="https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext="
                    + v["cveID"],
                    published=v["dateAdded"],
                )
            )
    return batch


def snapshot_adapter(name, url) -> Adapter:
    def poll(client, window):
        endpoint = url
        try:
            response = client.get(
                url, validators=window.validators if window.validators.get("url") == url else None
            )
        except Unavailable:
            if name != "kev":
                raise
            endpoint = MIRROR
            response = client.get(
                endpoint,
                validators=window.validators if window.validators.get("url") == endpoint else None,
            )
        if response.unchanged:
            return Batch(unchanged=True)
        batch = (
            Batch(rss_items(name, response.body)) if name in RSS else _snapshot(name, response.body)
        )
        batch.validators = {
            "url": endpoint,
            **{
                key: response.headers[key]
                for key in ("etag", "last-modified")
                if key in response.headers
            },
        }
        return batch

    return poll


def parse_nvd(c):
    code = cve_id(c["id"])
    products = set()
    cpes = set()
    for vendor in c.get("affected", []):
        for product in vendor.get("affectedData", []):
            value = clean((product.get("vendor") or "") + " " + (product.get("product") or ""))
            if value:
                products.add(value)
    for config in c.get("configurations", []):
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                if match.get("vulnerable") is True and match.get("criteria"):
                    cpes.add(match["criteria"])
    ratings = []
    for key, metrics in c.get("metrics", {}).items():
        if key.startswith("cvssMetric"):
            for m in metrics:
                v = m["cvssData"]
                ratings.append(
                    Rating(vector=v["vectorString"], score=v["baseScore"], issuer=m["source"])
                )
    desc = next((d["value"] for d in c.get("descriptions", []) if d["lang"] == "en"), code)
    return Notice(
        source="nvd",
        identifier=code,
        title=clean(desc) or code,
        cves=[code],
        published=timestamp(c["published"]),
        modified=timestamp(c["lastModified"]),
        status="rejected" if c.get("vulnStatus") == "Rejected" else "active",
        link="https://nvd.nist.gov/vuln/detail/" + code,
        products=sorted(products)[:128],
        cpes=sorted(cpes)[:256],
        partial=len(cpes) > 256 or len(products) > 128,
        cvss=ratings,
    )


def nvd(client: Client, window: Window) -> Batch:
    batch = Batch()
    start = 0
    total = None
    for _ in range(MAX_PAGES):
        params = urlencode(
            {
                "lastModStartDate": window.start,
                "lastModEndDate": window.end,
                "startIndex": start,
                "resultsPerPage": 1000,
            }
        )
        page = json.loads(
            client.get("https://services.nvd.nist.gov/rest/json/cves/2.0?" + params).body
        )
        if page["startIndex"] != start or (total is not None and page["totalResults"] != total):
            raise ValueError("unstable pagination")
        total = page["totalResults"]
        records = page["vulnerabilities"]
        if len(records) != page["resultsPerPage"] or start + len(records) > total:
            raise ValueError("incomplete NVD page")
        batch.notices.extend(parse_nvd(r["cve"]) for r in records)
        start += len(records)
        if start == total:
            if len({n.identifier for n in batch.notices}) != total:
                raise ValueError("overlapping results")
            return batch
        if not records:
            break
    raise Unavailable("incomplete NVD window")


def parse_ghsa(row):
    graphql = "ghsaId" in row
    code = row["ghsaId" if graphql else "ghsa_id"]
    if not re.fullmatch("GHSA-[a-z0-9-]{14}", code):
        raise ValueError("invalid GHSA")
    ids = {cve_id(i["value"]) for i in row["identifiers"] if i["type"] == "CVE"}
    if row.get("cve_id"):
        ids.add(cve_id(row["cve_id"]))
    vulns = row.get("vulnerabilities") or []
    partial = False
    if graphql:
        partial = vulns["pageInfo"]["hasNextPage"]
        vulns = vulns["nodes"]
    products = set()
    for v in vulns:
        pkg = v["package"]
        versions = v.get("vulnerableVersionRange") or v.get("vulnerable_version_range") or ""
        products.add(clean(f"{pkg['ecosystem']}:{pkg['name']} {versions}"))
    ratings = []
    for score in (
        row.get("cvss_severities") or row.get("cvssSeverities") or {"base": row.get("cvss")}
    ).values():
        if score and (vector := score.get("vector_string") or score.get("vectorString")):
            ratings.append(Rating(score=score["score"], vector=vector, issuer="GitHub"))
    return Notice(
        source="ghsa-graphql" if graphql else "ghsa",
        identifier=code,
        title=clean(row["summary"]),
        link="https://github.com/advisories/" + code,
        cves=sorted(ids),
        products=sorted(products)[:128],
        published=timestamp(row["publishedAt" if graphql else "published_at"]),
        modified=timestamp(row["updatedAt" if graphql else "updated_at"]),
        status="withdrawn" if row.get("withdrawn_at") or row.get("withdrawnAt") else "active",
        cvss=ratings,
        partial=partial or len(products) > 128,
    )


def next_cursor(response: Response):
    for link in response.headers.get("link", "").split(","):
        if 'rel="next"' in link:
            match = re.search("<([^>]+)>", link)
            if not match:
                raise ValueError("invalid Link")
            # Never forward authentication to an address from a response header.
            return parse_qs(urlsplit(match[1]).query)["after"][0]
    return None


def ghsa(client, window):
    batch = Batch()
    params = {
        "type": "reviewed",
        "modified": window.start + ".." + window.end,
        "per_page": 100,
        "sort": "updated",
        "direction": "asc",
    }
    for _ in range(MAX_PAGES):
        response = client.get("https://api.github.com/advisories?" + urlencode(params))
        page = json.loads(response.body)
        if not isinstance(page, list):
            raise ValueError("invalid GHSA page")
        batch.notices.extend(parse_ghsa(row) for row in page)
        cursor = next_cursor(response)
        if not cursor:
            return batch
        if cursor == params.get("after"):
            break
        params["after"] = cursor
    raise Unavailable("incomplete GitHub window")


QUERY = """query($start:DateTime!,$after:String){
 securityAdvisories(first:50,classifications:[GENERAL],updatedSince:$start,after:$after,orderBy:{field:UPDATED_AT,direction:ASC}){
   pageInfo{hasNextPage endCursor}
   nodes{ghsaId summary publishedAt updatedAt withdrawnAt identifiers{type value}
     cvssSeverities{cvssV3{score vectorString} cvssV4{score vectorString}}
     vulnerabilities(first:50){pageInfo{hasNextPage} nodes{package{ecosystem name} vulnerableVersionRange}}
   }
 }
}"""


def graphql(client, window):
    batch = Batch()
    cursor = None
    for _ in range(MAX_PAGES):
        body = {"query": QUERY, "variables": {"start": window.start, "after": cursor}}
        doc = json.loads(client.get("https://api.github.com/graphql", query=body).body)
        if doc.get("errors"):
            raise Unavailable("GraphQL returned errors")
        page = doc["data"]["securityAdvisories"]
        for node in page["nodes"]:
            if timestamp(node["updatedAt"]) > window.end:
                return batch
            batch.notices.append(parse_ghsa(node))
        if not page["pageInfo"]["hasNextPage"]:
            return batch
        after = page["pageInfo"]["endCursor"]
        if not after or after == cursor:
            break
        cursor = after
    raise Unavailable("incomplete GraphQL window")


SOURCES: dict[str, Adapter] = {
    "ghsa": ghsa,
    "ghsa-graphql": graphql,
    "nvd": nvd,
    **{
        name: snapshot_adapter(name, url) for name, url in {**RSS, "kev": KEV, "epss": EPSS}.items()
    },
}
DEFAULT = ["ghsa", "nvd", "ics", "alerts", "kev", "epss"]


def window_for(last_success, now, hours, validators):
    start = (
        datetime.fromisoformat(last_success) - timedelta(minutes=5)
        if last_success
        else now - timedelta(hours=hours)
    )
    if start >= now:
        raise ValueError("invalid source clock")
    end = min(now, start + timedelta(hours=24))
    return Window(stamp(start), stamp(end), validators)
