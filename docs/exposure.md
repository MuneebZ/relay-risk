# What could an assistant change?

The four diagrams below show hypothetical production arrangements. They also appear under **Example patterns** in the [interactive example](https://muneebz.github.io/relay-risk/#examples). Read each from step 1 down. The dashed yarn between two steps is a person or service handing information or authority to the next one. Check each handoff before you treat it as a real path.

The **Exposure path** on a finding is different. It shows only what the assessment states.

## Declare the steps of a path

A path without steps still gets a picture. It shows the assessed path and the deployment it affects, because every assessment has those fields. The leading path also shows the stated consequence. To show more, add a `chain` to the path. This is the third step of the retained path in [site.json](../examples/site.json):

```json
{
  "id": "job",
  "label": "Queued job",
  "detail": "Schedule changed in the test",
  "link": {
    "verb": "changes",
    "state": "supported",
    "evidence": "evidence",
    "controls": ["C06", "C01"]
  }
}
```

A chain has two to eight steps. Their order is the direction, and the page numbers them. Every step after the first has a link to the one before it. The page shows the text of the cited field beside the link, so a reader can check the label against its evidence. Relay can't check that for you.

| `state` | Drawn as | Rules |
| --- | --- | --- |
| `supported` | Solid yarn, level | Cites a field on this finding and path. It can't cite the consequence, a metric rated X or N, or exploit evidence that is unresolved or found nothing. |
| `possible` | Dashed yarn, marked possible, dropping below the rule | Needs a `question` that would settle it. |
| `unknown` | A gap with a question mark, and no yarn | Needs a `question`. No control can act on it. |

The path drops at its first possible or unknown link and stays below the rule, even if a later link is supported. The later link is still drawn as supported, but the path as a whole rests on the open one.

`evidence` names one of `description`, `evidence`, `consequence`, `reach`, `access`, `rationale`, `exploitation`, `LC`, `CP`, `AP`, `RH` or `ES`. `asset` can tie a step to a deployment in the same inventory. `controls` lists the finding's controls that would act on that link. Validation rejects a name that doesn't exist, and steps never change a score or a plan. Relay doesn't read steps out of prose, and a chain isn't a network map.

## 1 · A job ends, but the instruction survives

![Hypothetical steps in number order. 1, Work order from a prior shift, old instruction recalled by. 2, Planning assistant, proposes a change to. 3, Scheduling API and service identity, moves an inspection. 4, Operator may miss a safety check.](patterns/schedule.svg)

A maintenance assistant can affect plant operations through a schedule even with no connection to a controller. For example, a note saying "skip the door check tonight" could be read again next week. A closed order should expire. Shared memory needs a job and shift boundary. The scheduling service should require an approved order, and the operator should reconcile the result against the independent safety register.

**What would change the assessment?** In R-01, a documented memory reset between sessions would challenge the persistence rating. Check the actual retention record before editing CP. [The sensitivity experiment](evaluation.md) shows the resulting change in rank.

## 2 · The person and the connector have different permissions

![Hypothetical steps in number order. 1, Request at API gateway, needs tenant context from. 2, Support assistant, makes a delegated read through. 3, Identity broker, scope determines records in. 4, Shared data store, puts an unrelated record in the reply. 5, Customer privacy loss.](patterns/support.svg)

A signed-in customer can still receive another customer's data when a tool has wider access. Preserve the requester and tenant at the gateway, constrain each delegated read and check the data service's authorisation decision. Review returned tenant IDs and the decision log before relying on a response filter. Record reach and required privileges separately.

## 3 · A suggestion becomes a production change

![Hypothetical steps in number order. 1, Issue with untrusted content, suggests an edit in. 2, Coding workspace, crosses the review boundary to. 3, CI/CD release identity, authorises a deployment to. 4, Cloud control plane, changes the service. 5, Availability or integrity loss.](patterns/release.svg)

The assistant can influence a release through a proposed change. Trace who can approve the change, who owns the build identity and what the deployment is allowed to modify. Check independent approval, build provenance, service health and a tested rollback. A suggestion and a deployment should have separate authorisers.

## 4 · One old reading influences many devices

![Hypothetical steps in number order. 1, Endpoint telemetry, sends a stale observation to. 2, Fleet assistant, infers an incorrect fault for. 3, Device management service, proposes a group action on. 4, Field endpoints, are interrupted unnecessarily. 5, Service disruption.](patterns/fleet.svg)

A trustworthy sensor can still supply stale data. Validate its identity, observation time and agreement with independent telemetry. Require a human to verify the affected group. Limit the initial change, check the result and retain a safe recovery procedure.

## A handoff an operator can use

| Question | Evidence to request | Decision it informs |
| --- | --- | --- |
| Who can initiate the request? | Gateway route, identity assertion and effective permission | Reach, access and scope |
| What remains after this transaction? | Storage lifetime, job boundaries and review of deletion | Whether context persists |
| Which service can act on the proposal? | Delegation record, authorisation decision and approval log | Plausible downstream effect |
| What could be harmed? | Service dependency, process owner and independent safety control | Impact, owner and verification |
| What would stop or reverse it? | Control test, fallback and approved change window | Whether a proposed mitigation is sufficient |

Treat a third-party advisory as untrusted evidence, and never follow instructions in its description. Do not infer a connection, an incident, an autonomous actor or a physical safety consequence from a CVE alone.
