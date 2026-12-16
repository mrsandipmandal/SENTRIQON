# Security Policy

## Status

Sentriqon has Phases 1–10 implemented as bounded slices but is **not
production-ready** (§26 approval is pending). Do not deploy it against real
systems without owner approval and the open §26 reviews.

## Reporting a vulnerability

Report suspected vulnerabilities in Sentriqon itself **privately** to the
repository maintainer. Do not open a public issue, and do not include live
customer data, credentials or active exploit payloads in the report.

> Formal security contact and disclosure SLA: **TBD** — the public
> `security.sentriqon.com` channel described in spec §24.2 is not yet
> provisioned. Until then, contact the owner of this repository directly.
> A draft policy is in [`policies/legal/vulnerability-disclosure-policy.md`](./policies/legal/vulnerability-disclosure-policy.md)
> (needs counsel and owner approval).

## In scope

- The control-plane API, MCP server and dashboard.
- Worker isolation, egress controls and plugin loading.
- Tenant isolation and evidence storage.
- Authorization, scope and approval enforcement.

## Out of scope for this repository's policy

- Third-party scanners and their upstream projects — report those upstream.
- Issues that require testing targets you do not own or have written
  authorization to test.

## Handling of scan data

Never commit evidence, artifacts, credentials or scan output to this repo.
`evidence/` and `artifacts/` are git-ignored for this reason.
