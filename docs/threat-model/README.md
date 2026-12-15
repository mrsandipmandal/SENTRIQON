# Threat Model (review-ready draft)

Status: **updated 2026-12-15 for §26 preparation. Owner/independent review and
approval are still pending.** This is a STRIDE/abuse-case register with the
implemented controls and their test evidence. It is not an approved threat
model and must not be cited as one.

## What exists today

- Ownership challenge + engagement authorization + scope + plan approval gate.
- Worker revalidation before every adapter run.
- Append-only audit events and tenant-isolated queries (service filter plus
  PostgreSQL row-level security keyed on the API-key tenant).
- In-process egress guard: allowlist, DNS re-resolution before connect,
  metadata/loopback/link-local blocking, private only with
  `env=lab/local + allow_private`; host-side proxy re-checks every CONNECT and
  absolute HTTP request for network tools.
- Sandboxed file tools (`bwrap` + `systemd-run` scope, memory/work-dir/time
  bounds), plugin manifest signature check, restore drills and runbooks.
- Evidence redaction and SHA-256 hashing, secret-manager references
  (`env://`, `vault://`) resolved only in the worker.
- Adversarial security suite at `tests/security/test_security_controls.py`,
  beside the existing unit/contract/integration suites.

## What is not built (open, not claimed)

- Encryption at rest for the database and artifact files. Host disk/database
  encryption and key management are deployment decisions; no application-level
  KMS envelope is implemented.
- Remote object storage (S3/GCS), notification delivery, payment provider,
  independent human pen-test, and the §26 production approval.
- Formal independent security architecture review and legal review.

## Assets

- Tenant records, authorizations, scopes and approvals.
- Evidence blobs and findings (may contain sensitive customer data).
- Test credentials and secret-manager references.
- Scanner workers and plugin supply chain.
- Audit trail integrity.

## Trust boundaries

1. MCP/HTTP client → control-plane API/MCP gateway.
2. Control plane → job queue/worker process.
3. Workers → customer target (egress guard + scoped proxy).
4. Local deployment → worker host (Local Agent runs the whole worker process).
5. Plugin package → worker runtime.

## Abuse cases (STRIDE) and evidence

| # | Category | Abuse case | Mitigation | Evidence |
|---|---|---|---|---|
| 1 | Spoofing | Attacker registers or tests a target they do not own | Ownership challenge, engagement authorization, gate before scan creation and worker revalidation | `tests/unit/test_scan_gate.py`, `tests/integration/test_api_flow.py`, `tests/integration/test_scan_worker.py` |
| 2 | Tampering | Forged scan job or plugin digest | Narrow start contract (`extra=forbid`), immutable `JobSpec`, plugin Ed25519 manifest check, unsigned refused in production | `tests/security/test_security_controls.py`, `tests/unit/test_pdf_and_mcp.py` |
| 3 | Repudiation | Operator denies starting a scan | Append-only audit events for register/verify/approve/start/refusal | `tests/integration/test_api_flow.py` |
| 4 | Information disclosure | Cross-tenant finding/scan/report/artifact access | Service-layer `tenant_id` filter, PostgreSQL RLS, 404 on foreign IDs | `tests/integration/test_api_flow.py`, `tests/integration/test_security_controls.py`, `tests/integration/test_rls_postgres.py` |
| 5 | Denial of service | Unbounded scan/load against a target | Rate/concurrency/duration/data budgets; automatic stop conditions; monthly and per-minute scan caps | `tests/security/test_security_controls.py`, `tests/unit/test_network.py`, `tests/integration/test_quota_flow.py` |
| 6 | Elevation of privilege | Scope escape via redirect, DNS rebind, SSRF, metadata, userinfo | Egress guard checks every hop and resolved address; proxy pins DNS; loopback/metadata blocked even in lab scope | `tests/security/test_security_controls.py`, `tests/unit/test_egress.py`, `tests/unit/test_proxy.py` |
| 7 | Info disclosure | Worker exfiltrates data to the Internet | Allowlist-only egress; file tools sandboxed with no network; network tools only via scoped proxy; Nmap raw-socket refusal | `tests/unit/test_egress.py`, ADR-0014, ADR-0020 |
| 8 | Tampering | Prompt injection drives AI to overstate a finding | No AI provider wired (`na`, ADR-0020); deterministic evidence-grounded intelligence only | ADR-0020, `tests/unit/test_intelligence.py` |
| 9 | Spoofing | Unauthorized client uses API/MCP | Salted API-key hashes, role checks, MCP tenant binding per call; unknown/empty keys 401 | `tests/security/test_security_controls.py`, `tests/integration/test_interfaces.py` |
| 10 | Info disclosure | Secrets in logs/reports/evidence | Redaction + hashing, hashed API keys, literal secret rejected 422, secret refs only | `tests/unit/test_redaction.py`, `tests/security/test_security_controls.py`, `tests/unit/test_secrets_and_retention.py` |
| 11 | Tampering | Stored artifact swapped on disk | Intake SHA-256 re-verified before parsing; mismatch reported as `artifact_tampered` | `tests/unit/test_artifacts.py`, `tests/unit/test_desktop_artifacts.py` |
| 12 | Info disclosure | Evidence kept beyond policy | Tenant retention setting + purge script marks rows purged and deletes bytes | `tests/unit/test_secrets_and_retention.py`, `tests/integration/test_quota_flow.py`, `scripts/run_retention.py` |

## Open review questions

- Coverage of third-party services (CDN/SaaS) authorization boundaries (§8.1).
- Retention and deletion vs. legal hold (§12.2).
- Encryption-at-rest key management and decision owner.
- Incident procedure validation through a live tabletop exercise.
- Independent review sign-off for the threat model and security architecture.
