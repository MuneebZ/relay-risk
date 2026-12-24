"""Attach advisory files a team already holds. No endpoint, key, store or checkpoint."""

import json
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256

from .custom import load
from .join import by_cve, matches
from .sources import Notice

MAX_EXPANSION = 32 * 1024 * 1024
SHOWN = 5


@dataclass(frozen=True)
class Export:
    source: str
    notices: list[Notice]
    file_sha256: str
    mapping_sha256: str


def read_exports(profile, files):
    """Validate every file before anything is scored or written."""
    names = [name for name, _ in files]
    if len(set(names)) != len(names):
        raise ValueError("use each feed name once. Two files for one feed are ambiguous")
    return [_read(profile, name, path) for name, path in files]


def _read(profile, name, path):
    raw, rows, cursor = load(profile, name, path, label="file", strict=True)
    if cursor:
        raise ValueError(f"{name} file is an unfinished page. Export every record into one file")
    seen = set()
    for number, notice in enumerate(rows, 1):
        if notice.identifier in seen:
            raise ValueError(f"{name} file repeats an identifier at row {number}")
        seen.add(notice.identifier)
    mapping = profile.feeds[name].model_dump_json().encode()
    return Export(name, rows, sha256(raw).hexdigest(), sha256(mapping).hexdigest())


def attach(report, exports, assessed):
    """Add advisories to a finished report. Scores, plans and official lookups are done.

    `assessed` holds every CVE in the inventory, including findings a filter removed.
    """
    index = by_cve(report["findings"])
    report["imports"] = []
    size = 0
    for export in exports:
        linked = 0
        outside, unlinked, unassessed, related = [], [], [], []
        for notice in export.notices:
            if not assessed.intersection(notice.cves):
                reason = "cve_not_assessed" if notice.cves else "no_cve"
                unlinked.append({"reason": reason, **notice.model_dump()})
                continue
            # A bulletin can name one CVE you assessed and another you did not.
            if others := [cve for cve in notice.cves if cve not in assessed]:
                unassessed.append({"identifier": notice.identifier, "cves": others})
            rows = matches(index, notice)
            related.append((notice, [row["id"] for row in rows]))
            # Count escaped characters, which is what a report or page will hold.
            size += len(json.dumps(notice.model_dump())) * len(rows)
            if size > MAX_EXPANSION:
                raise ValueError(f"{export.source} file repeats too much detail across findings")
            for row in rows:
                row["advisories"].append(notice.model_dump())
            if rows:
                linked += 1
            else:
                outside.append(notice.identifier)
        total = len(export.notices)
        report["imports"].append(
            {
                "source": export.source,
                "scope": f"{total} {'record' if total == 1 else 'records'} in one supplied file. "
                "Publisher coverage is unknown.",
                "file_sha256": export.file_sha256,
                "mapping_sha256": export.mapping_sha256,
                "records": total,
                "linked": linked,
                "outside_filter": outside,
                "unlinked": unlinked,
                "unassessed_cves": unassessed,
            }
        )
        report["warnings"].extend(_warnings(export, related, report["assessed_at"]))
    return report


def _warnings(export, related, assessed_at):
    cutoff = datetime.fromisoformat(assessed_at)

    def late(notice):
        when = notice.modified or notice.published
        return bool(when) and datetime.fromisoformat(when) > cutoff

    checks = [
        (
            [n for n in related if n[0].status != "active"],
            "withdrawn or rejected by the issuer. Check whether the finding still stands.",
        ),
        (
            [n for n in related if late(n[0])],
            "dated after the assessment. Revalidate the finding.",
        ),
        (
            [
                (n, [])
                for n in export.notices
                if n.published and n.modified and n.modified[:10] < n.published[:10]
            ],
            "modified before publication. Confirm the dates with the issuer.",
        ),
    ]
    for notices, text in checks:
        if notices:
            names = ", ".join(
                notice.identifier + (f" on {' and '.join(ids[:SHOWN])}" if ids else "")
                for notice, ids in notices[:SHOWN]
            )
            more = f" and {len(notices) - SHOWN} more" if len(notices) > SHOWN else ""
            yield f"{export.source} · {names}{more} · {text}"
