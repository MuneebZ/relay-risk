# Security policy and threat model

Relay is an offline decision aid. Protect the inventory, operating assumptions, raw evidence, report integrity and the people who act on a plan. Only the 1.x line is maintained here. Use GitHub private vulnerability reporting when available. Otherwise open a minimal issue requesting a private channel without operational details, customer data, secrets or reproduction material.

| Boundary | Failure | Defense | Residual risk |
| --- | --- | --- | --- |
| Inventory and rules | Coercion, duplicate keys, spoofed input, missing references | Bounded UTF-8 JSON, strict fields, duplicate and control character checks, explicit versions, cross-record validation | A valid assessment can be false. Verify scope, evidence dates and authorization separately. |
| Advisory files | Poisoned snapshots, oversized gzip, ambiguous CVEs | Local files only, bounded rows and expansion, exact identifiers, provenance digests, KEV conflict checks | A digest identifies bytes. It does not authenticate the publisher or prove asset applicability. |
| Scoring and planning | Missing evidence treated as low, repeated credit, weights overwhelm severity | Explicit X, upper-bound triage, unique coverage, separate policy values, independent fixtures | Heuristics can encode bias. An omitted finding stays invisible. Require human and site safety review. |
| Report viewer | Active markup in a title, remote requests, accidental exposure | Escape less-than characters in embedded JSON, DOM text nodes, a hash-based CSP and no external libraries | Anyone with the file can read all embedded rows. Filters hide rows visually. Altered HTML can change its own policy. |
| File system and automation | Output overwrite, path races, excessive resource use | Exclusive file creation, regular input files, size limits, bounded planner, no network calls in assessment | Use a trusted private directory, isolated account and resource limits. The tool has no file encryption, authentication or path sandbox. |
| Builds | Dependency or CI compromise | Locked dependencies, pinned checkout and Python actions, read-only CI permissions, no production secrets | Review lock changes and verify releases independently. Installation may require internet access. |

## Operating procedure

Use synthetic examples for demos. Put real data in a private directory outside the checkout with restrictive permissions such as `umask 077` on Unix. Use `--out` for a new file. Shell redirection can truncate existing files. Keep reports, runtime settings and logs out of source control. Never include tokens, hidden prompts, raw personal data or sensitive process recipes in evidence fields.

Verify provenance before opening a supplied HTML report. Prefer regenerating it locally from reviewed JSON. Check shell exit status and expected scope. Discard partial files after I/O errors. Reconcile old snapshots, missing assessments and provisional classes manually.

Relay does not connect to controllers, validate physical safety, execute remediations or approve changes. Require site authorization, independent verification, a tested rollback and an appropriate maintenance window. Follow the site's incident and safety procedures for urgent hazards.
