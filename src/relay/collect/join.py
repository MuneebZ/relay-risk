"""The only rule that links an advisory to a finding. The CVE identifiers must be equal."""

from collections import defaultdict


def by_cve(findings):
    """Index findings by CVE and give each one an empty list of advisories."""
    index = defaultdict(list)
    for row in findings:
        row["advisories"] = []
        if row["cve"]:
            index[row["cve"]].append(row)
    return index


def matches(index, notice):
    """Titles, products and CPEs never create a match. They only help a reviewer."""
    return [row for cve in notice.cves for row in index.get(cve, ())]
