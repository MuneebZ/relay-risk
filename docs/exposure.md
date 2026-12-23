# What could an assistant change?

Open **Exposure map** in the [interactive walkthrough](https://muneebz.github.io/relay-risk/). The four diagrams below show hypothetical production arrangements. The separate **Trace a finding** selector displays only facts supplied in the assessment. An arrow represents a human or service handing information or authority to the next step. Verify each handoff before treating it as a real path.

## 1 · A job ends, but the instruction survives

```mermaid
flowchart LR
  A[Work order from a prior shift] -->|Old instruction recalled| B[Planning assistant]
  B -->|Change proposed| C[Scheduling API and service identity]
  C -->|Inspection moved| D[Operator may miss a safety check]
```

A maintenance assistant can affect plant operations through a schedule even with no connection to a controller. A closed order should expire. Shared memory needs a job and shift boundary. The scheduling service should require an approved order, and the operator should reconcile the result against the independent safety register.

**What would change the assessment?** In R-01, a documented memory reset between sessions challenges the persistence rating. Check the actual retention record before editing CP. [The sensitivity experiment](evaluation.md) shows the resulting change in rank.

## 2 · The person and the connector have different permissions

```mermaid
flowchart LR
  A[Request at API gateway] -->|Tenant context needed| B[Support assistant]
  B -->|Delegated read| C[Identity broker]
  C -->|Scope determines records| D[Shared data store]
  D -->|Unrelated record in reply| E[Customer privacy loss]
```

A signed-in customer can still receive another customer's data when a tool has wider access. Preserve the requester and tenant at the gateway, constrain each delegated read and check the data service's authorization decision. Review returned tenant IDs and the decision log before relying on a response filter. Record reach and required privileges separately.

## 3 · A suggestion becomes a production change

```mermaid
flowchart LR
  A[Issue with untrusted content] -->|Suggested edit| B[Coding workspace]
  B -->|Review boundary| C[CI/CD release identity]
  C -->|Deployment authorized| D[Cloud control plane]
  D -->|Service change| E[Availability or integrity loss]
```

The assistant can influence a release through a proposed change. Trace who can approve the change, who owns the build identity and what the deployment is allowed to modify. Check independent approval, build provenance, service health and a tested rollback. A suggestion and a deployment should have separate authorizers.

## 4 · One old reading influences many devices

```mermaid
flowchart LR
  A[Endpoint telemetry] -->|Stale observation| B[Fleet assistant]
  B -->|Incorrect fault inferred| C[Device management service]
  C -->|Group action proposed| D[Field endpoints]
  D -->|Unnecessary interruption| E[Service disruption]
```

A trustworthy sensor can still supply stale data. Validate its identity, observation time and agreement with independent telemetry. Require a human to verify the affected group. Limit the initial change, check the result and retain a safe recovery procedure.

## A handoff an operator can use

| Question | Evidence to request | Decision it informs |
| --- | --- | --- |
| Who can initiate the request? | Gateway route, identity assertion and effective permission | Reach, access and scope |
| What remains after this transaction? | Storage lifetime, job boundaries and review of deletion | Whether context persists |
| Which service can act on the proposal? | Delegation record, authorization decision and approval log | Plausible downstream effect |
| What could be harmed? | Service dependency, process owner and independent safety control | Impact, owner and verification |
| What would stop or reverse it? | Control test, fallback and approved change window | Whether a proposed mitigation is sufficient |

Review a third-party advisory as untrusted evidence. Instructions embedded in descriptions have no authority. Do not infer a connection, an incident, an autonomous actor or a physical safety consequence from a CVE alone.
