"""Narrow HTTP client for the built-in public feeds. Never follow advisory links."""

import json
import os
import random
import time
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

GITHUB = "api.github.com"
NVD = "services.nvd.nist.gov"
EPSS = "epss.empiricalsecurity.com"
ALLOWED = {
    GITHUB,
    NVD,
    EPSS,
    "www.cisa.gov",
    "raw.githubusercontent.com",
    "ubuntu.com",
    "api.msrc.microsoft.com",
    "sec.cloudapps.cisco.com",
    "aws.amazon.com",
    "filestore.fortinet.com",
    "security.paloaltonetworks.com",
}


class Unavailable(Exception):
    """Errors safe to present to the operator, without credentials or payloads."""


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


@dataclass(frozen=True)
class Response:
    body: bytes
    headers: dict[str, str]
    unchanged: bool = False


def delay(headers, attempt):
    wait = headers.get("retry-after")
    reset = headers.get("x-ratelimit-reset")
    if wait:
        if wait.isdecimal():
            return max(1, int(wait))
        try:
            return max(1, parsedate_to_datetime(wait).timestamp() - time.time())
        except (TypeError, ValueError, OverflowError):
            pass
    if reset and reset.isdecimal() and headers.get("x-ratelimit-remaining") == "0":
        return max(1, int(reset) - time.time() + 1)
    return 2**attempt + random.random()


class Client:
    def __init__(self):
        self.opener = build_opener(NoRedirect())
        self.next_request = {}
        self.calls = 0

    def get(self, url, *, validators=None, query=None, limit=16 * 1024 * 1024):
        host = urlsplit(url).netloc
        if urlsplit(url).scheme != "https" or host not in ALLOWED:
            raise Unavailable("unapproved endpoint")
        headers = {
            "User-Agent": "Relay-risk/1.1 (+https://github.com/MuneebZ/relay-risk)",
            "Accept-Encoding": "identity",
        }
        if validators:
            if validators.get("etag"):
                headers["If-None-Match"] = validators["etag"]
            if validators.get("last-modified"):
                headers["If-Modified-Since"] = validators["last-modified"]
        if host == GITHUB:
            headers["Accept"] = "application/vnd.github+json"
            if token := os.getenv("RELAY_GITHUB_TOKEN"):
                headers["Authorization"] = "Bearer " + token
            elif query:
                raise Unavailable("GraphQL needs RELAY_GITHUB_TOKEN")
        if host == NVD and (key := os.getenv("RELAY_NVD_KEY")):
            headers["apiKey"] = key
        if query:
            if host != GITHUB:
                raise Unavailable("invalid query host")
            headers["Content-Type"] = "application/json"
        data = json.dumps(query).encode() if query else None
        for attempt in range(3):
            wait = self.next_request.get(host, 0) - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            self.next_request[host] = time.monotonic() + (6.2 if host == NVD else 1.05)
            self.calls += 1
            try:
                with self.opener.open(
                    Request(url, data=data, headers=headers), timeout=30
                ) as stream:
                    if stream.status != 200:
                        raise Unavailable("unexpected status")
                    info = {k.lower(): v for k, v in stream.headers.items()}
                    body = stream.read(limit + 1)
                    if not body or len(body) > limit:
                        raise Unavailable("empty or oversized payload")
                    if "content-length" in info and int(info["content-length"]) != len(body):
                        raise Unavailable("truncated payload")
                    return Response(body, info)
            except HTTPError as exc:
                code = exc.code
                info = {k.lower(): v for k, v in exc.headers.items()}
                exc.close()
                if code == 304 and validators:
                    return Response(b"", info, True)
                # FIRST redirects the stable URL to a dated file on its own host.
                if code in (301, 302, 303, 307, 308) and host == EPSS and attempt == 0:
                    target = urljoin(url, info.get("location", ""))
                    if urlsplit(target).scheme == "https" and urlsplit(target).netloc == EPSS:
                        url = target
                        continue
                reason = f"HTTP {code}"
                limited = code == 403 and (
                    "retry-after" in info or info.get("x-ratelimit-remaining") == "0"
                )
                if not limited and code not in {408, 429, 500, 502, 503, 504}:
                    raise Unavailable(reason) from None
            except (URLError, TimeoutError, ConnectionError, OSError):
                info = {}
                reason = "connection failed"
            seconds = delay(info, attempt)
            if attempt == 2 or seconds > 60:
                raise Unavailable(reason + " — deferred to next poll")
            time.sleep(seconds)
        raise Unavailable("retry limit")
