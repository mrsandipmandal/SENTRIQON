# Threat Model (initial)

Status: **Phase 2 draft.** This is a starting abuse-case register, not a
completed threat model. Rows 1, 3, 4, 5, 6 and 10 have partial Phase 1–2
implementations (see the last column); the rest are still design-only.

What actually exists today: ownership challenge + authorization records,
append-only audit events, tenant filters in the service layer, scope-bound
rate/concurrency/duration budgets, an in-process egress guard that re-resolves
DNS and blocks metadata/loopback/private addresses (private only via
`allow_private` in `lab`/`local`), and evidence redaction with SHA-256 hashing.

What does not: proxy/firewall egress, PostgreSQL RLS, signed job manifests,
sandboxed workers, Local Agent mTLS.

## Assets

- Tenant records, authorizations, scopes and approvals.
- Evidence blobs and findings (may contain sensitive customer data).
- Test credentials and secret-manager references.
- Scanner workers and plugin supply chain.
- Audit trail integrity.

## Trust boundaries

1. MCP/HTTP client → control-plane API/MCP gateway.
2. Control plane → job dispatcher → workers.
3. Workers → customer target (egress gateway).
4. Cloud worker → customer Local Agent (mTLS, outbound only).
5. Plugin package → worker runtime.

## Abuse cases (STRIDE)

| # | Category | Abuse case | Mitigation (spec ref) |
|---|---|---|---|
| 1 | Spoofing | Attacker registers a target they do not own | Ownership challenge, authorization record (§8.1) |
| 2 | Tampering | Forged scan job or plugin digest | Signed manifests, pinned digests (§9.4, §14.2) |
| 3 | Repudiation | Operator denies starting a scan | Append-only audit events (§16.4) |
| 4 | Information disclosure | Cross-tenant finding/evidence access | RLS + `tenant_id` filters, isolation tests (§12, §16.1) |
| 5 | Denial of service | Unbounded scan/load against a target | Rate/concurrency/duration budgets, stop conditions (§8.5) |
| 6 | Elevation of privilege | Scope escape via redirect/DNS/SSRF | Egress proxy, re-resolve before connect, block metadata IPs (§8.3) |
| 7 | Info disclosure | Worker exfiltrates data to the Internet | Egress allowlist only (§9.4) |
| 8 | Tampering | Prompt injection drives AI to overstate a finding | Evidence-linked AI, no AI-only confirmation (§10.4) |
| 9 | Spoofing | Fake Local Agent enrollment | One-time invite + mTLS (§14.2) |
| 10 | Info disclosure | Secrets in logs/prompts/reports | Redaction, hashed API keys, secret refs (§16.2) |

## Open questions

- Coverage of third-party services (CDN/SaaS) authorization boundaries (§8.1).
- Retention and deletion vs. legal hold (§12.2).
- Incident procedure for worker compromise and cross-tenant access (§16.4).
