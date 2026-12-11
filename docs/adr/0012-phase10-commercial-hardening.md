# ADR-0012: Phase 10 — Commercial Hardening (bounded slice)

- **Status:** Accepted (provisional where noted)
- **Date:** 2026-12-11
- **Phase:** 10 (Commercial Hardening)
- **Spec refs:** §12.1, §13, §16.1, §16.2, §17, §18.2, §22, §25

## Context

Phase 10 asks for Local Agent, multi-tenant scale, billing-ready quotas,
SSO, and operations. Exit needs a pen-test of Sentriqon itself, restore
drills, tenant isolation tests, and release gates (§22).

None of that fits one offline slice: SSO waits on the identity provider
decision (§25), the Local Agent waits on its scope decision (§25), and a
pen-test and restore drill are human/ops work, not code. This slice takes
the parts that are safe in code now: a per-tenant monthly scan quota at
the gate, quota status read, and API-key rotation (§16.2).

Before this phase:
- No quota existed. `start_scan` checked gate rules only.
- API keys could be issued at bootstrap, never rotated or revoked by API.

## Decision

1. **Quota column.** `tenants.max_scans_per_month` (nullable). `None`
   means no cap. Valid range 1 to 100000. No billing table yet: the count
   is usage, not money.
2. **Quota check runs last in `start_scan`.** Order: idempotent replay
   returns first (uses no quota), then approved plan, verified target,
   active scope, valid approval, active authorization, then quota.
   Rationale: a refused request must not leak quota state, and a replay
   must never be refused for quota. Quota only refuses (`429
   quota_exceeded`); it never allows a scan the gate would refuse.
3. **Counting rule.** Scans created in the current UTC month for this
   tenant (`Scan.created_at` in [month start, next month start)). UTC
   only. SQLite drops tzinfo, so compares go through `db.base.as_utc`.
   Counting uses the database count, tenant filtered. The check locks
   the tenant row (`SELECT ... FOR UPDATE`) before counting. The lock
   serializes starts for one tenant to commit on PostgreSQL, so a
   second start counts the first scan. SQLite ignores the clause; it
   admits one writer at a time, but its shared test connection does
   not prove the lock. No threaded race test is kept.
4. **Quota read.** `GET /tenant/quota` (read roles) returns cap, used,
   remaining, period start. `PUT /tenant/quota` (admin roles) sets or
   clears the cap. Both write an audit event on set (`tenant.quota.set`).
5. **Key rotation.** `POST /credentials/{id}/rotate` (admin roles) issues
   a new credential for the same user and role, revokes the old one, and
   returns the plaintext key once. Rotating a revoked key is refused.
   `POST /credentials/{id}/revoke` is idempotent. Both write audit events.
   Plaintext is never stored (§12.2 unchanged).
6. **MCP contract.** `QuotaStatusOutput` mirrors the REST quota shape.
   Read-only. No set or rotation tool is offered to MCP clients.
7. **No future phases are finalized here.** SSO/OIDC, SAML, MFA, Local
   Agent, row-level security, billing charges, and pen-test/restore
   drills stay open. See gaps below.

## Consequences and known gaps

- No SSO, SAML, or MFA. API keys remain the only login (§16.2 pending
  §25 decision 4).
- No Local Agent. Loopback stays blocked in production (§8.3 unchanged).
- No PostgreSQL row-level security. Isolation stays service-layer
  filtering plus cross-tenant tests (§16.1 partial).
- No billing charge, invoice, or payment. Quota is a usage cap only.
- No rate limit per minute. Only a monthly scan count cap.
- No pen-test of Sentriqon itself and no restore drill were run here.
  Release gates §18.2 (SBOM, container scan, migration tests) are not
  claimed by this slice.
- SQLite `create_all` still replaces migrations (§12 note, unchanged).
- With the row lock on PostgreSQL, a second concurrent start waits,
  then sees the first scan in its count. SQLite ignores the clause;
  the threaded race test was removed (it crashed the shared SQLite
  test connection). Race is proven on PostgreSQL only, not here.

## Tests

- Unit: quota window math, cap set/clear bounds, rotate/revoke rules,
  cross-tenant credential reads return 404.
- Integration: cap blocks the next scan with 429; replay at the cap still
  returns the old scan; refusal order (bad approval at cap gives the gate
  error, not 429); quota status over HTTP; rotated-out key gets 401;
  revoked key gets 401; non-admin rotation is refused.
- Contract: `QuotaStatusOutput` shape; forbid-unknown-field behaviour.
