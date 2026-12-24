"""Versioned interchange models. Each finding concerns one deployment."""

import json
import re
import unicodedata
from datetime import date, datetime
from hashlib import sha256
from pathlib import Path
from typing import Annotated, Literal, Self, TypeVar

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    field_validator,
    model_validator,
)

from .cvss4 import ExploitBasis

Domain = Literal["IT", "OT", "IoT"]
Reach = Literal["internet-facing", "internal-only", "isolated"]
Access = Literal["none", "authenticated", "privileged", "physical"]
Impact = Literal["standard", "essential", "safety"]
Band = Literal["P0", "P1", "P2", "P3"]
ID = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,47}$")]
Text = Annotated[str, StringConstraints(min_length=1, max_length=512)]
Name = Annotated[str, StringConstraints(min_length=1, max_length=100)]
CVE = Annotated[str, StringConstraints(pattern=r"^CVE-[0-9]{4}-[0-9]{4,19}$")]


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)


class System(Record):
    id: ID
    name: Name
    purpose: Text


class Runtime(Record):
    agent: Name
    agent_version: Name
    model: Name
    model_version: Name
    harness: Name
    harness_version: Name
    runtime_config: Text
    deployment_config: Text


class Asset(Record):
    id: ID
    system: ID
    name: Name
    kind: Literal["model", "pipeline", "api", "agent", "edge", "controller", "service"]
    version: Name
    owner: Name
    domain: Domain
    reach: Reach
    access: Access
    impact: Impact
    runtime: Runtime | None = None


class Metrics(Record):
    LC: Literal["D", "I", "M", "N", "X"]
    CP: Literal["C", "S", "N", "X"]
    AP: Literal["L", "C", "N", "X"]
    RH: Literal["D", "P", "N", "X"]
    ES: Literal["W", "M", "N", "X"]


class Evidence(Record):
    LC: Text
    CP: Text
    AP: Text
    RH: Text
    ES: Text


class RewardEvidence(Record):
    route: Literal["test", "architecture_review", "verified_episode"]
    reference: Text
    prompt_variants: Text
    monitors: Text
    model_version: Name
    harness_version: Name


class Exploitation(Record):
    basis: ExploitBasis
    checked_on: date
    source: Text
    kev_added: date | None = None


class Agentic(Record):
    model_directed_goal_pursuit: Literal[True]
    action_selection_or_sequencing: Literal[True]
    rationale: Text
    reference: Text
    metrics: Metrics
    evidence: Evidence
    rh_evidence: RewardEvidence | None = None
    reassess_by: date | None = None
    exploitation: Exploitation

    @field_validator("model_directed_goal_pursuit", "action_selection_or_sequencing", mode="before")
    @classmethod
    def explicit_true(cls, value):
        if value is not True:
            raise ValueError("both agentic scope conditions must be true")
        return value

    @model_validator(mode="after")
    def require_evidence(self) -> Self:
        if "X" in self.metrics.model_dump().values() and not self.reassess_by:
            raise ValueError("unknown metrics require reassess_by")
        if self.metrics.RH in ("N", "D") and self.rh_evidence is None:
            raise ValueError("RH N or D requires rh_evidence")
        if self.rh_evidence:
            if self.metrics.RH == "D" and self.rh_evidence.route != "verified_episode":
                raise ValueError("RH D requires a verified episode")
            if self.metrics.RH == "N" and self.rh_evidence.route == "verified_episode":
                raise ValueError("RH N requires a test or architecture review")
        return self


# Fields on the same finding and path that a declared link may cite.
Basis = Literal[
    "description",
    "evidence",
    "consequence",
    "reach",
    "access",
    "rationale",
    "exploitation",
    "LC",
    "CP",
    "AP",
    "RH",
    "ES",
]


class Link(Record):
    """How a step follows from the one before it, and which assessed field says so."""

    verb: Annotated[str, StringConstraints(min_length=1, max_length=40)]
    state: Literal["supported", "possible", "unknown"]
    evidence: Basis
    question: Text | None = None
    controls: list[ID] = Field(default_factory=list, max_length=16)

    @model_validator(mode="after")
    def honest(self) -> Self:
        if self.state != "supported" and not self.question:
            raise ValueError("possible and unknown links require a question")
        if self.state == "supported" and self.evidence == "consequence":
            raise ValueError("a consequence cannot support a link. Use possible")
        if self.state == "unknown" and self.controls:
            raise ValueError("a control cannot act on an unknown link")
        if len(set(self.controls)) != len(self.controls):
            raise ValueError("duplicate control on a link")
        return self


class Step(Record):
    id: ID
    label: Annotated[str, StringConstraints(min_length=1, max_length=60)]
    detail: Annotated[str, StringConstraints(min_length=1, max_length=160)] | None = None
    asset: ID | None = None
    link: Link | None = None


class AssessmentPath(Record):
    id: ID
    description: Text
    cvss: Annotated[str, StringConstraints(min_length=1, max_length=256)]
    evidence: Text
    agentic: Agentic | None = None
    chain: list[Step] | None = Field(default=None, min_length=2, max_length=8)

    @model_validator(mode="after")
    def connected(self) -> Self:
        """Every link must point at evidence that exists on this path."""
        steps = self.chain or []
        if len({s.id for s in steps}) != len(steps):
            raise ValueError("duplicate step id")
        if any((s.link is None) != (i == 0) for i, s in enumerate(steps)):
            raise ValueError("every step after the first requires a link")
        for step in steps[1:]:
            link = step.link
            if link.evidence in ("rationale", "exploitation", *Metrics.model_fields):
                if not self.agentic:
                    raise ValueError(
                        f"step {step.id} cites {link.evidence}, which this path does not have"
                    )
                # X means nobody knows and N means the effect is absent.
                rating = getattr(self.agentic.metrics, link.evidence, None)
                basis = self.agentic.exploitation.basis
                if link.state == "supported" and (
                    rating in ("X", "N")
                    or (link.evidence == "exploitation" and basis in ("unresolved", "checked_none"))
                ):
                    raise ValueError(
                        f"step {step.id} cites {link.evidence} as support, "
                        f"but it is rated {rating or basis}"
                    )
        return self


class Mitigation(Record):
    id: ID
    name: Name
    action: Text
    verify: Text
    effort: int = Field(ge=1, le=20)


class Finding(Record):
    id: ID
    title: Name
    asset: ID
    category: Name
    cve: CVE | None = None
    consequence: Text
    paths: list[AssessmentPath] = Field(min_length=1, max_length=12)
    mitigations: list[ID] = Field(min_length=1, max_length=16)

    @model_validator(mode="after")
    def consistent_scope(self) -> Self:
        if len({p.id for p in self.paths}) != len(self.paths):
            raise ValueError("duplicate path id")
        if len(set(self.mitigations)) != len(self.mitigations):
            raise ValueError("duplicate mitigation reference")
        if len({p.agentic is None for p in self.paths}) != 1:
            raise ValueError("split conventional and agentic paths into separate findings")
        return self


class Inventory(Record):
    schema_version: Literal["1.0"]
    name: Name
    synthetic: bool
    assessor: Name
    assessed_at: AwareDatetime
    systems: list[System] = Field(min_length=1, max_length=100)
    assets: list[Asset] = Field(min_length=1, max_length=500)
    findings: list[Finding] = Field(max_length=500)
    mitigations: list[Mitigation] = Field(max_length=16)

    @field_validator("assessed_at", mode="before")
    @classmethod
    def iso_timestamp(cls, value):
        if not isinstance(value, str) or not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.][0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])",
            value,
        ):
            raise ValueError("expected ISO timestamp with seconds and UTC offset")
        return datetime.fromisoformat(value)

    @model_validator(mode="after")
    def coherent(self) -> Self:
        for group in (self.systems, self.assets, self.findings, self.mitigations):
            if len({item.id for item in group}) != len(group):
                raise ValueError("duplicate record id")
        systems = {s.id for s in self.systems}
        assets = {a.id: a for a in self.assets}
        controls = {c.id for c in self.mitigations}
        for asset in self.assets:
            if asset.system not in systems:
                raise ValueError(f"{asset.id} has no matching system")
        for f in self.findings:
            if f.asset not in assets or not set(f.mitigations) <= controls:
                raise ValueError(f"{f.id} refers to an unknown asset or mitigation")
            for p in f.paths:
                for step in p.chain or []:
                    if step.asset and step.asset not in assets:
                        raise ValueError(f"{f.id}/{p.id} step {step.id} has an unknown asset")
                    if step.link and not set(step.link.controls) <= set(f.mitigations):
                        raise ValueError(
                            f"{f.id}/{p.id} step {step.id} has a control outside the finding"
                        )
                if a := p.agentic:
                    runtime = assets[f.asset].runtime
                    if not runtime:
                        raise ValueError(f"{f.id} requires runtime details")
                    rh = a.rh_evidence
                    if rh and (rh.model_version, rh.harness_version) != (
                        runtime.model_version,
                        runtime.harness_version,
                    ):
                        raise ValueError(f"{f.id} has mismatched reward evidence versions")
                    e = a.exploitation
                    if e.checked_on > self.assessed_at.date():
                        raise ValueError(f"{f.id} uses future exploitation evidence")
                    if e.basis == "kev":
                        if not f.cve or not e.kev_added or e.kev_added > e.checked_on:
                            raise ValueError(f"{f.id} needs a CVE and valid KEV date")
                    elif e.kev_added:
                        raise ValueError("kev_added requires a KEV basis")
                    if a.reassess_by and a.reassess_by < self.assessed_at.date():
                        raise ValueError(f"{f.id} reassessment precedes assessment")
        return self


Weight = Annotated[int, Field(ge=25, le=200)]


class Policy(Record):
    schema_version: Literal["1.0"]
    version: ID
    reach: dict[Reach, Weight] = Field(min_length=3, max_length=3)
    access: dict[Access, Weight] = Field(min_length=4, max_length=4)
    impact: dict[Impact, Weight] = Field(min_length=3, max_length=3)
    expedite_kev: bool

    @model_validator(mode="after")
    def complete(self) -> Self:
        if (len(self.reach), len(self.access), len(self.impact)) != (3, 4, 3):
            raise ValueError("policy requires a weight for every reach, access and impact")
        return self


def _unique(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError("duplicate JSON key")
        result[k] = v
    return result


def _check_text(value):
    if isinstance(value, str):
        if not value.strip() or any(
            unicodedata.category(c) in {"Cc", "Cs", "Cf", "Zl", "Zp"} for c in value
        ):
            raise ValueError("blank strings, control and format characters are prohibited")
    elif isinstance(value, dict):
        for key, item in value.items():
            _check_text(key)
            _check_text(item)
    elif isinstance(value, list):
        for item in value:
            _check_text(item)


T = TypeVar("T", bound=Record)


def _drop_steps(doc):
    try:
        for finding in doc["findings"]:
            for path in finding["paths"]:
                path.pop("chain", None)
    except (AttributeError, KeyError, TypeError):
        pass  # The model reports a malformed document.


def read_model(path: Path, cls: type[T], *, steps: bool = True) -> tuple[T, str]:
    """Check raw JSON before Pydantic so duplicate keys cannot silently win."""
    if not path.is_file():
        raise ValueError("expected regular JSON file")
    with path.open("rb") as stream:
        data = stream.read(4_194_305)
    if len(data) > 4_194_304:
        raise ValueError("JSON exceeds 4 MiB")
    try:
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=_unique)
        _check_text(doc)
        if not steps:
            _drop_steps(doc)
        # Use one parse tree. Strict JSON validation permits ISO date strings.
        model = cls.model_validate_json(json.dumps(doc, allow_nan=False))
    except ValidationError as exc:
        issue = exc.errors(include_input=False, include_context=False, include_url=False)[0]
        where = ".".join(str(k)[:60] for k in issue["loc"]) or cls.__name__
        raise ValueError(f"{where} — {issue['msg']}") from None
    except (RecursionError, UnicodeError, json.JSONDecodeError):
        raise ValueError("expected bounded UTF-8 JSON") from None
    return model, sha256(data).hexdigest()
