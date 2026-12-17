# Data model

Status: **Phases 1-10 implemented** in `apps/api/sentriqon_api/db/models.py`.

## Tables

Identity: `tenants`, `users`, `memberships`, `api_credentials`.

Targets and authorization: `targets`, `scopes`, `authorization_records`.

Execution: `scan_plans`, `approvals`, `scans`.

Discovery: `target_assets` (API operations, GraphQL fields, gRPC methods, WebSocket
contracts), `auth_profiles` (secret references only).

Scanner output: `tool_runs`, `findings`, `finding_evidence`, `reports`.

Lifecycle (Phase 9): `remediations`, `retests`; `findings` also carries
`assignee_id` and `due_at`. See ADR-0011.

Quota (Phase 10): `tenants.max_scans_per_month` caps created scans per
UTC month at the gate. See ADR-0012.

Audit: `audit_events`.

Tables for asset inventory, retest, quotas, threat intel and commercial billing
from spec §12 are in the same model and baseline migration.

## Rules baked into the models

- Every tenant-owned table carries an indexed `tenant_id`; services always
  filter by it and cross-tenant reads raise `NotFound` (404) rather than leaking
  existence.
- API credentials store only `salt_hex` + `key_hash_hex` (PBKDF2), never the key.
- Scan plans start `awaiting_approval`; a `scans` row can only be created through
  the gate in `services/scans.py`, and the worker re-validates before executing.
- `scans` has `UNIQUE(tenant_id, idempotency_key)` so replays do not duplicate.
- `scopes.allow_private` defaults to `False` and may only be set for `lab`/`local`
  environments; loopback is never allowed by it.
- `tool_runs` pins `plugin_id`, `plugin_version` and `ruleset_version` per
  adapter execution, so a finding can always be traced to the tool that made it.
- `findings` are unique per `(tenant_id, scan_id, fingerprint)`; severity and
  confidence are stored as constrained vocabulary values.
- `finding_evidence` stores the redacted excerpt and its SHA-256, separate from
  the finding, so evidence can be retained or purged independently (§10.3).
- `target_assets` is unique per `(tenant_id, target_id, kind, name)`; inventory
  ingest updates in place instead of duplicating operations.
- `auth_profiles.secret_ref` is a secret-manager reference and nothing else. A
  literal credential is refused at the service layer; `scan_plans.auth_profile_id`
  records which reference an authenticated plan uses.
- All timestamps are stored UTC; use `db.base.as_utc` before comparing.

## Foundation (ADR-0021, ADR-0022)

- Schema comes only from Alembic migrations in `migrations/versions/`
  (baseline `acbcfb66823f`, tenant RLS `b7c1d9e2a450`); app code never
  calls `create_all`.
- PostgreSQL row-level security: `tenant_isolation` on every tenant table,
  keyed on `app.current_tenant`; application connections must use a
  non-owner role.
- Artifact bytes live in object storage (`services/storage.py`, local
  filesystem today; remote S3/GCS stays open). Retention expiry is set at
  ingest from `tenants.evidence_retention_days` (default 365 days, ADR-0027)
  and expired bytes are purged by `scripts/run_retention.py` (`services/retention.py`).
- Remediation approval is two ordered steps: `proposed` -> `lead_approved`
  (`security_lead`) -> `approved` (`tenant_admin`) (ADR-0027).

## Not yet done

- Remote object storage (S3/GCS): open until a deployment needs it.
- Assignment notifications and monitoring: open product decisions.
- Asset inventory beyond contracts (live GraphQL introspection, gRPC reflection,
  gateway exports) and `scan_steps` (§12.1).
