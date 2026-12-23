"""Build a small, entirely fictional inbox for the public demo, without networking."""

import json
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory

from relay.collect.http import Response
from relay.collect.store import catalog, collect
from relay.collect.viewer import render


class FixtureClient:
    calls = 0

    def get(self, url, **kwargs):
        self.calls += 1
        if "api.github.com" in url:
            return Response(
                json.dumps(
                    [
                        {
                            "ghsa_id": "GHSA-demo-demo-demo",
                            "cve_id": "CVE-2099-1001",
                            "summary": "Training fixture · Supplier records cross tenant boundaries",
                            "identifiers": [],
                            "vulnerabilities": [
                                {
                                    "package": {"ecosystem": "demo", "name": "supplier-gateway"},
                                    "vulnerable_version_range": "< 2.5",
                                }
                            ],
                            "updated_at": "2026-12-01T12:00:00Z",
                            "published_at": "2026-11-28T12:00:00Z",
                        }
                    ]
                ).encode(),
                {},
            )
        if "ics-advisories" in url:
            return Response(
                b"""<rss><channel><item><title>Training fixture - alarm profile restore</title>
              <link>https://example.invalid/plant</link><guid>demo-ics</guid>
              <description>CVE-2099-1003</description><pubDate>Sun, 29 Nov 2026 11:00:00 GMT</pubDate>
              </item></channel></rss>""",
                {},
            )
        filename = "kev.json" if url.endswith(".json") else "epss.csv"
        return Response((Path("examples") / filename).read_bytes(), {})


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / "fixture.db"
        status = collect(
            path,
            ["kev", "epss", "ghsa", "ics"],
            client=FixtureClient(),
            now=datetime(2026, 12, 1, 16, tzinfo=UTC),
        )
        assert all(s["status"] == "ok" for s in status.values())
        with catalog(path) as cache:
            result = cache.inbox()
        result["synthetic"] = True
        result["warnings"] = [
            "Synthetic training data only. Sources, dates and identifiers in this preview illustrate the format."
        ]
        Path("docs/inbox.html").write_text(render(result), encoding="utf8")
