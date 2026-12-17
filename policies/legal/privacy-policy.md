# Privacy Policy (DRAFT — not legal advice)

**Status: DRAFT for qualified counsel review. Not effective and not
published.** Last prepared 2026-12-15. The owner must fill every `[bracketed]`
fact and have counsel approve the text before use.

## Scope

This policy describes how Sentriqon (`[legal entity]`, `[address]`, contact
`[privacy contact]`) handles personal data when a customer uses the Sentriqon
security testing platform and its API, MCP server, dashboard and reports.

## Data we process

- **Account and tenant data**: names, email addresses, roles and hashed API
  credentials of customer users.
- **Authorization and scope records**: target names, ownership evidence
  references and approval records supplied by the customer.
- **Scan data and evidence**: findings, redacted evidence excerpts, hashes,
  tool/version provenance and uploaded artifacts supplied by the customer.
- **Audit records**: who started, approved, changed or refused a scan.
- **Operational logs**: service health and error events, kept minimal and
  without secret values or plaintext credentials.

We do not send scan data or evidence to an AI model: no AI provider is
connected in this version. We do not use customer scan data for advertising.

## Why we process it

- To provide the security testing service the customer requests.
- To enforce authorization, scope, approval and egress controls.
- To keep an audit trail and protect the service.
- To meet legal obligations and respond to authorized requests.

## Retention

The customer tenant controls evidence retention (`evidence_retention_days`).
When set, expired artifacts are purged by the operator-run purge command and
rows are marked purged; audit records and finding metadata stay for the
tenant's audit history unless a contract or law requires otherwise. By
default evidence is retained for 365 days (ADR-0027) and purged after that
period; the customer tenant may choose a different period (1-3650 days) or
request deletion.

## Subprocessors and transfers

`[list hosting provider, region, subprocessors; currently none configured]`.

## Security

API keys are stored as salted hashes. External credentials are stored as
secret-manager references, not plaintext. Evidence is redacted and hashed.
No system is perfectly secure; the service is not yet approved for
production under spec §26.

## Customer rights and contact

The customer is the controller for its target and scan data; Sentriqon acts
as processor unless a contract says otherwise. Requests to access, correct,
export or delete data go to `[privacy contact]`. The customer should contact
its own users for data inside scan results.

## Changes

We will post updates with a new date and notify customers of material
changes. This draft is not effective until counsel approval and publication.
