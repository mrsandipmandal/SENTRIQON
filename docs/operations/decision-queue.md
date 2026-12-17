# Owner-decision queue

Status as of 2026-12-17. Each item waits for an owner decision. After the
decision the same steps apply: decision ADR -> migration/config -> code ->
tests -> the four gates. No item here is built or claimed before its
decision is recorded. Decisions closed on 2026-12-17 are in ADR-0027.

| Order | Item | Question for the owner | What gets built after the decision | Status |
|---|---|---|---|---|
| 1 | Real payment charging | Which provider, keys, webhook, refund policy | Not needed: owner does not sell or rent; billing stays ledger-only (ADR-0028) | Closed: not needed (owner: no selling or renting) |
| 2 | Remote object storage | S3/GCS, credentials, encryption policy | Remote backend behind `ArtifactStorage` | Open ("not now") |
| 3 | Encryption at rest and KMS | Method and key-rotation owner | Encryption layer and key management | Closed: OS/disk-level encryption, keys managed by host owner (ADR-0027) |
| 4 | Production deployment shape | Topology, non-owner PostgreSQL role, enrollment model | Production compose/helm files and deploy note | Closed: systemd services, non-owner `sentriqon_app`, units in `deploy/systemd/`, note `docs/operations/deployment.md` (ADR-0027) |
| 5 | Monitoring and alerting | Stack and on-call owner | `/metrics`, `/readyz`, sample alerts in `docs/operations/monitoring.md` (ADR-0028); external stack and on-call stay the host operator's choice | Closed: built in ADR-0028 |
| 6 | Plugin signing key | Key owner and rotation | `scripts/plugin_signing.py` keygen/sign/verify, `SENTRIQON_PLUGIN_PUBLIC_KEY`, operator-owned key and rotation (ADR-0028); no production key issued | Closed: tooling built in ADR-0028; operator owns key |
| 7 | Assignment notifications | Channel and message content | Opt-in webhook in `services/notifications.py` (`SENTRIQON_NOTIFICATION_WEBHOOK_URL`), id-only payload (ADR-0028) | Closed: built in ADR-0028, disabled by default |
| 8 | Multi-step remediation approval | Who approves, how many steps | Approval state machine | Closed: two steps, `security_lead` then `tenant_admin` (ADR-0027) |
| 9 | Concrete retention periods | Per-tenant/engagement durations | Default values and policy enforcement | Closed: default 365 days, never empty, per-tenant 1..3650 (ADR-0027) |
| 10 | Independent review and pen-test | Reviewer/tester engagement | Signed review and recorded result | Open (no answer yet) |
| 11 | Legal review | Counsel and security contact channel | Updated and published documents | Open (no answer yet) |
| 12 | §26 production approval | Owner signature after the rows above close | Final release marking | Open ("not now") |

Already closed by owner decision (ADR-0020, ADR-0025): license AGPLv3,
deployment as MCP, no AI provider, no identity provider (OIDC/SAML/MFA
dropped), keep-forever default retention (superseded by the 365-day default
in ADR-0027), no Burp/Nessus, whole-process Local Agent, stdio MCP client
shape.
