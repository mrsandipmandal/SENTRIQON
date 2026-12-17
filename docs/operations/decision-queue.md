# Owner-decision queue

Status as of 2026-12-17. Each item waits for an owner decision. After the
decision the same steps apply: decision ADR -> migration/config -> code ->
tests -> the four gates. No item here is built or claimed before its
decision is recorded.

| Order | Item | Question for the owner | What gets built after the decision |
|---|---|---|---|
| 1 | Real payment charging | Which provider, keys, webhook, refund policy | Provider adapter and webhook route (`services/payments_provider.py`, ADR-0027) |
| 2 | Remote object storage | S3/GCS, credentials, encryption policy | Remote backend behind `ArtifactStorage` |
| 3 | Encryption at rest and KMS | Method and key-rotation owner | Encryption layer and key management |
| 4 | Production deployment shape | Topology, non-owner PostgreSQL role, enrollment model | Production compose/helm files and deploy note |
| 5 | Monitoring and alerting | Stack and on-call owner | Metrics, alerts, dashboard |
| 6 | Plugin signing key | Key owner and rotation | Key distribution and policy |
| 7 | Assignment notifications | Channel and message content | Outbound notification code |
| 8 | Multi-step remediation approval | Who approves, how many steps | Approval state machine |
| 9 | Concrete retention periods | Per-tenant/engagement durations | Default values and policy enforcement |
| 10 | Independent review and pen-test | Reviewer/tester engagement | Signed review and recorded result |
| 11 | Legal review | Counsel and security contact channel | Updated and published documents |
| 12 | §26 production approval | Owner signature after the rows above close | Final release marking |

Already closed by owner decision (ADR-0020, ADR-0025): license AGPLv3,
deployment as MCP, no AI provider, no identity provider (OIDC/SAML/MFA
dropped), keep-forever default retention, no Burp/Nessus, whole-process
Local Agent, stdio MCP client shape.
