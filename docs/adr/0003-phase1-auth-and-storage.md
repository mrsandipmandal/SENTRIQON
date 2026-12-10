# ADR-0003: Phase 1 auth, storage and tenancy

- **Status:** Accepted (provisional where noted)
- **Date:** 2026-12-10
- **Phase:** 1 (Core Platform)
- **Spec refs:** §3.1, §12, §16, §22, §25.4

## Context

Phase 1 must prove the enforcement gate (verified target + valid scope +
approval) and tenant isolation before any scanner exists. We need identity and
storage now, but the spec leaves the identity provider open (§25.4) and no
email/OIDC infrastructure is provisioned.

## Decision

1. **API-key authentication for machine/MCP clients.** Keys are generated once,
   stored only as salted PBKDF2-HMAC-SHA256 hashes, and carry a single
   tenant-bound role. `X-API-Key` resolves to a `Principal(tenant_id, role)`.
   OIDC is still the intended user-login mechanism; this decision **does not**
   choose an IdP and is superseded when OIDC lands.
2. **Portable SQLAlchemy 2 models.** PostgreSQL remains the production system of
   record (`SENTRIQON_DATABASE_URL`); SQLite is supported for local dev and
   tests so the gate can be exercised without infrastructure.
3. **Schema creation via `Base.metadata.create_all` in Phase 1.** Alembic is a
   dependency but no migration exists yet. A reviewed initial migration is
   required before any persistent/production deployment (Phase 2 gate).
4. **Tenant filtering in the repository/service layer**, not only routes. Every
   tenant-owned query filters `tenant_id`; cross-tenant reads return `404`
   rather than leaking existence. PostgreSQL row-level security is deferred but
   required before multi-tenant production (§16.1).
5. **UTC normalisation at the boundary.** SQLite drops `tzinfo` on round-trip;
   `db.base.as_utc` normalises before any time comparison so Postgres and SQLite
   behave identically.

## Consequences

- The gate is testable end-to-end today without a database server.
- OIDC, Alembic migrations and PostgreSQL RLS are explicit follow-ups, not
  silently skipped.
- API keys are long-lived in this phase; rotation and revocation fields exist
  (`revoked_at`) but rotation UX is Phase 10.
