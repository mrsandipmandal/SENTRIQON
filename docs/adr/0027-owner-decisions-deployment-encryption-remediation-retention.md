# ADR-0027: Owner decisions - systemd deployment, disk-level encryption, two-step remediation approval, 365-day retention

- **Status:** Implemented and verified 2026-12-17. §26 production approval is
  still NOT claimed.
- **Date:** 2026-12-17
- **Phase:** Owner-decision follow-up on the remaining-work plan
- **Spec refs:** §12.1, §25.5, §26, ADR-0011, ADR-0014, ADR-0018, ADR-0020,
  ADR-0021, ADR-0026

## Context

The remaining-work plan listed 12 owner decisions in
`docs/operations/decision-queue.md`. On 2026-12-17 the owner answered four of
them and left the rest open. This ADR records the four answers and the code,
tests and docs built from them.

Owner answers:

| Item | Answer |
|---|---|
| Encryption at rest and KMS (queue 3) | OS / disk-level encryption |
| Production deployment shape (queue 4) | systemd services |
| Multi-step remediation approval (queue 8) | Two steps: `security_lead`, then `tenant_admin` |
| Concrete retention period (queue 9) | 365 days |

Declined for now (queue 1, 2, 5, 6, 7): real payment charging, remote object
storage, monitoring stack, plugin signing key, and notifications. The owner
asked "payment kano lagbe?" for item 1 and picked "not now" for currency and
pricing; the ledger and invoice flow work without a provider and remain
unchanged. Items 10-12 (independent review/pen-test, legal review, §26
approval) got no answer and stay open.

## Decisions

1. **Encryption at rest is OS / disk-level.** The host owner encrypts the
   PostgreSQL data volume and `/var/lib/sentriqon` with the operating system
   or disk encryption and manages the keys. The application adds no
   application-level encryption layer, no KMS client and no key-rotation
   code. This is a deployment prerequisite in
   `docs/operations/deployment.md`; nothing in code claims more.
2. **Production shape is systemd services.** New units in `deploy/systemd/`:
   - `sentriqon-migrate.service` - oneshot `alembic upgrade head` with the
     migration-owner URL;
   - `sentriqon-api.service` - uvicorn on `127.0.0.1:8000`, non-root
     `User=sentriqon`, `EnvironmentFile=/etc/sentriqon/sentriqon.env`,
     hardening (`NoNewPrivileges`, `ProtectSystem=strict`,
     `ReadWritePaths=/var/lib/sentriqon`); it never runs the worker;
   - `sentriqon-retention.service` + `.timer` - daily purge;
   - `sentriqon-billing.service` + `.timer` - first of month invoice run;
   - worker user units `deploy/systemd/user/sentriqon-worker.{service,timer}`
     calling `scripts/run_worker.py --once` every 30 s. User units are used
     because the sandbox calls `systemd-run --user` (ADR-0014); the doc notes
     `loginctl enable-linger sentriqon`.

   The API and worker connect as the non-owner role `sentriqon_app`
   (ADR-0021/ADR-0026). Migration `e8f0a1b2c3d4` also grants `SELECT` on
   `alembic_version` to `sentriqon_app` so the startup `upgrade_head()` check
   works at head on PostgreSQL; DDL stays with the owner role.

   `tests/unit/test_deploy_units.py` checks the unit files and timers. No
   host was provisioned and no service was started from this repo.
3. **Remediation approval has two ordered steps.** New service function
   `services/findings.py::approve_remediation` and route
   `POST /api/v1/findings/{finding_id}/remediations/{remediation_id}/approve`
   (roles `security_lead` or `tenant_admin`). State machine:

   `proposed` --(security_lead)--> `lead_approved` --(tenant_admin)--> `approved`

   - A role calling out of order gets 400 `remediation_step_out_of_order`.
   - Approving an already approved remediation gets 400
     `remediation_already_decided`.
   - Other roles get 403 `insufficient_role` from the route dependency.
   - An unknown remediation or cross-tenant id gets 404.
   - Each step writes an audit event `remediation.approve` with
     `from`, `to` and `role`.
   - Approval is a record only: nothing is deployed, committed or pushed.
     The finding status and the existing `fix_in_progress` transition are
     unchanged.

   Test: `tests/integration/test_remediation_flow.py::test_remediation_two_step_approval_lead_then_admin`.
4. **Evidence retention default is 365 days.**
   - `tenants.evidence_retention_days` becomes `NOT NULL` with default 365
     (migration `e8f0a1b2c3d4_retention_default_365.py`, revises
     `c4f1a2b3d4e5`). Existing NULL (keep forever) rows are backfilled to
     365.
   - `services/retention.py::set_retention_days` refuses `None` (400
     `invalid_retention`); the allowed range stays 1..3650 days for per-tenant
     overrides. `RetentionSetIn.evidence_retention_days` is a required
     integer; clearing returns 422.
   - `retention_expiry_for` always returns an expiry; artifact ingest records
     `retention_expires_at` from it. `scripts/run_retention.py` purges
     expired bytes as before.

   This supersedes the "keep forever" default noted in ADR-0020 decision 5
   and ADR-0021; per-tenant override remains.

## Consequences

- Four decision-queue items are closed: 3, 4, 8, 9.
- Still open and not claimed: payment provider (item 1), remote object
  storage (2), monitoring/alerting (5), plugin signing key (6),
  notifications (7), independent review and human pen-test (10), legal
  counsel review (11), and the §26 production approval (12).
- No host was provisioned, no services were installed, no key was issued,
  and no §26 approval is claimed.
