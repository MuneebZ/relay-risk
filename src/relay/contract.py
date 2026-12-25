"""The report other tools read. Version 1 may gain fields. It never changes or drops one.

These models describe output. The engine does not depend on them, and a consumer needs
neither Python nor this package. Ignore any field you do not recognise.
"""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from .collect.sources import Notice
from .models import Access, Agentic, Asset, Band, Mitigation, Policy, Reach, Step, System


class Open(BaseModel):
    model_config = ConfigDict(extra="allow")


def _open(schema):
    """Input records forbid unknown fields. A report may gain them, so its schema must not."""
    if isinstance(schema, dict):
        return {k: _open(v) for k, v in schema.items() if (k, v) != ("additionalProperties", False)}
    return [_open(v) for v in schema] if isinstance(schema, list) else schema


class Severity(Open):
    base: float
    score: float
    nomenclature: str
    vector: str


class AgenticScore(Open):
    vector: str
    effect_class: str
    aivss_min: float
    aivss_max: float = Field(description="Used for triage, including when evidence is missing.")
    x_metrics: list[str] = Field(description="Metrics with insufficient evidence.")
    evidence_incomplete: bool
    rationale: str


class Path(Open):
    id: str
    description: str
    evidence: str
    severity: float
    cvss: Severity
    aivss: AgenticScore | None
    agentic: Agentic | None
    chain: list[Step] = Field(
        default_factory=list, description="Steps the assessor declared. Not a network map."
    )


class Factors(Open):
    reach: int
    access: int
    impact: int


class Priority(Open):
    band: Band
    points: float = Field(description="Local ordering only. Not a severity or a probability.")
    factors: Factors
    kev_override: bool


class Scenario(Priority):
    reach: Reach
    access: Access


class Intel(Open):
    kev: bool | None = Field(
        description="Lookup in the supplied KEV snapshot. Null means no snapshot or no CVE."
    )
    kev_added: str | None
    epss: float | None = Field(description="Null means no forecast. Context only.")
    epss_percentile: float | None


class Finding(Open):
    id: str
    title: str
    category: str
    cve: str | None
    consequence: str
    asset: Asset
    system: System
    priority: Priority
    severity: float
    finding_aivss_max: float | None
    leading_path: str
    tied_path_ids: list[str]
    paths: list[Path]
    mitigations: list[str] = Field(description="Alternatives. Each addresses the whole finding.")
    review: list[str] = Field(description="Open evidence questions.")
    intel: Intel
    known_exploited: bool = Field(
        description="True from the snapshot or from an assessor's attested KEV evidence. "
        "False with a null intel.kev means nobody checked."
    )
    kev_date: str | None
    scenarios: list[Scenario]
    advisories: list[Notice] = Field(
        default_factory=list,
        description="Absent without --feed-file or --intel. Publisher records with the same CVE. They never change a score or a plan.",
    )


class Plan(Open):
    budget: int
    spent: int
    mitigations: list[str]
    covered: list[str] = Field(
        description="Covered if each control works as described. Not a completed fix."
    )
    p0_covered: int
    points: float


class Unlinked(Notice):
    reason: Literal["no_cve", "cve_not_assessed"]


class Unassessed(Open):
    identifier: str
    cves: list[str]


class Import(Open):
    source: str
    scope: str
    file_sha256: str
    mapping_sha256: str
    records: int = Field(description="Linked, outside the filter and unlinked, together.")
    linked: int
    outside_filter: list[str] = Field(
        description="Identifiers linked only to findings that a filter left out."
    )
    unlinked: list[Unlinked]
    unassessed_cves: list[Unassessed] = Field(
        description="CVEs in otherwise linked records that no finding has."
    )


class Snapshot(Open):
    date: str
    version: str
    sha256: str
    count: int


class Report(Open):
    report_version: Annotated[str, StringConstraints(pattern=r"^1\.[0-9]+$")]
    tool: Literal["Relay"]
    version: str = Field(description="Relay version that wrote the report.")
    name: str
    synthetic: bool
    assessor: str
    assessed_at: str
    inventory_sha256: str
    policy_sha256: str
    policy: Policy
    feeds: dict[Literal["kev", "epss"], Snapshot | None]
    warnings: list[str]
    query: dict[str, bool | list[str]]
    total: int = Field(description="Findings in the inventory before filters.")
    findings: list[Finding] = Field(
        description="Findings in scope, in order of work. Sort by band before points."
    )
    mitigations: list[Mitigation]
    plans: list[Plan] = Field(description="One plan for each budget from 0 to 20.")
    budget: int
    imports: list[Import] = Field(default_factory=list, description="Absent without --feed-file.")

    @classmethod
    def model_json_schema(cls, *args, **kwargs):
        return _open(super().model_json_schema(*args, **kwargs))
