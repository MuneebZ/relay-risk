# Security policy and threat model

Relay separates a connected advisory collector from offline assessment and review. Protect the inventory, operating assumptions, raw evidence, report integrity and the people who act on a plan. Only the 1.x line is maintained here. Use GitHub private vulnerability reporting when available. Otherwise open a minimal issue requesting a private channel without operational details, customer data, secrets or reproduction material.

| Boundary | Failure | Defense | Residual risk |
| --- | --- | --- | --- |
| Endpoint and key binding | A credential reaches the wrong publisher or a redirect | Trusted per-source HTTPS URL and environment key, restricted auth headers, fixed origin and path, no custom redirects, no dynamic imports or evaluated mapping expressions | Review TOML, endpoint, DNS and proxy configuration together. A permitted server can observe its key and return sensitive responses. Use egress controls, a least-privileged account and separate stores for separate scopes. |
| Malformed or hostile feed | Embedded instructions, oversized input, cursor loops, content injection | Bounded downloads and windows, XML entity and DTD protection, encoded cursor values, normalized text, rejected incomplete batches | A valid advisory can be false, incomplete or include sensitive links. Never act on embedded instructions. Use process resource limits and inspect content before sharing. |
| Feed freshness | An outage looks like a clean bill of health | Per-source transactions, last good data, coverage timestamps, digest checks and stale warnings | Polling cannot restore missed short-lived RSS entries. Review warnings and publisher dates before relying on a decision. |
| Inventory and rules | Coercion, duplicate keys, spoofed input, missing references | Bounded UTF-8 JSON, strict fields, duplicate and control character checks, explicit versions, cross-record validation | A valid assessment can be false. Verify scope, evidence dates and authorization separately. |
| Advisory files | Poisoned snapshots, oversized gzip, ambiguous CVEs | Local validation, bounded rows and expansion, exact identifiers, provenance digests, KEV conflict checks | A digest identifies bytes. It does not authenticate the publisher or prove asset applicability. |
| Scoring and planning | Missing evidence treated as low, repeated credit, weights overwhelm severity | Explicit X, upper-bound triage, unique coverage, separate policy values, independent fixtures | Heuristics can encode bias. An omitted finding stays invisible. Require human and site safety review. |
| Report viewer | Active markup in a title, remote requests, accidental exposure | Escape less-than characters in embedded JSON, DOM text nodes, a hash-based CSP and no external libraries | Anyone with the file can read all embedded rows. Filters hide rows visually. Altered HTML can change its own policy. |
| File system and automation | Output overwrite, path races, excessive resource use | Exclusive file creation, regular input files, size limits, bounded planner, no network calls in assessment | Use a trusted private directory, isolated account and resource limits. The tool has no file encryption, authentication or path sandbox. |
| Builds | Dependency or CI compromise | Locked dependencies, pinned checkout and Python actions, read-only CI permissions, no production secrets | Review lock changes and verify releases independently. Installation may require internet access. |

## Collector isolation

Keep the collector away from production control networks. Built-ins contact fixed publisher hosts. Custom URLs are trusted administrator inputs and may include an internal service. Relay does not impose a public-IP policy or isolate Python adapters. Only allow the specific egress routes required. Protect environment variables, credential managers and proxy settings. Each custom URL and key pair shares one name. Do not put secrets in URLs, query fields, TOML or logs. A changed token may represent a different tenant. Always give that tenant a fresh store.

Use a private directory with one writer. A catalog is an unencrypted local database with potentially restricted publisher content, customer-specific identifiers and cache validators. Treat it as trusted input. SHA-256 detects accidental snapshot changes. An attacker who can alter the database and the digest can alter results. Protect backups and quiesce the writer before transfer. Disabling or expiring notices is not guaranteed erasure. Never load an arbitrary downloaded database or a Python adapter from an untrusted source.

The inbox displays external links only for allowed built-in HTTPS hosts on non-synthetic data. Opening a link contacts the publisher and reveals the reader’s network address. Other references remain text. Verify destinations independently. The repository has no feed collection workflow. The static inbox is built from a digest-pinned public export without credentials. Keep customer integrations in a private deployment. See [source operations](docs/collection.md) and [publisher terms](docs/intelligence.md).

## Operating procedure

Use the supplied fixtures or the reviewed public CISA excerpt for demos. Put operational data in a private directory outside the checkout with restrictive permissions such as `umask 077` on Unix. Use `--out` for a new file. Shell redirection can truncate existing files. Keep reports, runtime settings and logs out of source control. Never include tokens, hidden prompts, raw personal data or sensitive process recipes in evidence fields.

Verify provenance before opening a supplied HTML report. Prefer regenerating it locally from reviewed JSON. Check shell exit status and expected scope. Discard partial files after I/O errors. Reconcile old snapshots, missing assessments and provisional classes manually.

Relay does not connect to controllers, validate physical safety, execute remediations or approve changes. Require site authorization, independent verification, a tested rollback and an appropriate maintenance window. Follow the site's incident and safety procedures for urgent hazards.
