# ADR-0021: Database, storage, and secret foundation

- **Status:** Implemented 2026-12-12 (lab slice)
- **Date:** 2026-12-12
- **Phase:** Remaining work, Phase 2 (database and storage foundation)
- **Spec refs:** §12.1, §12.2, §25.5, ADR-0003, ADR-0018, ADR-0020

## Context

ADR-0020 recorded the owner decisions. The schema was still created
by ``create_all`` at startup, tenant isolation rested only on
service-layer filters, artifact bytes were written by direct path
code, and retention had no single storage path. This ADR records the
Phase 2 foundation that closes those gaps without deciding anything
the owner has not decided.

## Decisions

1. **Migrations are the only schema path.** ``migrations/versions``
   holds a baseline revision that creates every table and index from
   the current model metadata, then the tenant-RLS revision.
   ``create_app``, ``scripts/run_worker.py``, and
   ``scripts/bootstrap.py`` run ``alembic upgrade head`` through
   ``db/migrate.py`` and never call ``create_all``. A fresh database
   reaches the current schema only through migrations. The earlier
   Phase 10 column migration was folded into the baseline; a
   deployment that stamped it must update its ``alembic_version`` row
   to the baseline revision after confirming its schema matches the
   models, because the old revision no longer exists.
2. **PostgreSQL RLS is defence in depth, keyed on the tenant.**
   Migration ``b7c1d9e2a450`` enables row-level security on every
   tenant-owned table with one ``tenant_isolation`` policy:
   ``tenant_id = current_setting('app.current_tenant', true)`` for
   both ``USING`` and ``WITH CHECK``. The application sets that
   setting transaction-locally (``db/session.set_tenant``): the API
   dependency ``authenticated_session`` sets it right after the API
   key is verified, and the worker sets it per scan. With no setting,
   no tenant row is visible (fail closed). The service-layer tenant
   filter stays authoritative and unchanged; RLS only adds a second
   wall. This keys on the tenant bound from the authenticated API
   key, not on an external identity, so it does not contradict the
   "no identity provider" decision in ADR-0020.
3. **Application role constraint.** RLS does not apply to superusers
   or to the table owner. Production connections must use a
   non-superuser, non-owner role (e.g. ``sentriqon_app``); migrations
   run as the owner. A deployment that connects as the owner gets no
   RLS protection and must not claim it. This is a deployment
   requirement, recorded here so it is not silently lost.
4. **Object storage is an interface with a local implementation.**
   ``services/storage.py`` defines ``ArtifactStorage``
   (``put``/``get``/``exists``/``delete``) over tenant-scoped keys.
   ``LocalStorage`` is the filesystem implementation for local and
   MCP deployments: atomic writes (temp file, fsync, rename), mode
   ``0o600``, path-escape refusal, idempotent deletes. Artifact
   ingest, reads, the worker path resolver, and the retention purge
   all go through the interface. A remote object store (S3/GCS) can
   implement the same protocol later; that choice stays open
   (ADR-0020) and no cloud code is added here.
5. **Retention stays per-tenant configuration; no period is
   invented.** The expiry is still computed per artifact at ingest
   from ``tenants.evidence_retention_days`` (``None`` = keep
   forever), and the purge deletes bytes through the storage
   interface. ADR-0020 leaves the concrete durations open; this ADR
   does not set them. There is no per-engagement retention column
   today (no engagement table exists); when engagements exist, the
   same per-artifact expiry mechanism can read their setting first.
6. **Secret resolution is worker-side only.** ``security/secrets.py``
   resolves ``env://VAR`` and ``vault://path#field`` references at
   run time in the worker; the API process never resolves secrets.
   A literal credential (no ``://``) is still refused at profile
   creation with 422 ``secret_ref_required``, and unsupported schemes
   with 422 ``secret_ref_unsupported_scheme``. A failed resolution
   fails the scan; it never continues unauthenticated.

## Still open (not decided here)

- AI provider: `na` (ADR-0020). No model is wired.
- Concrete evidence retention durations: owner sets them per tenant
  (``evidence_retention_days``); no global default is invented.
- Burp/Nessus licensing and API access: none sought (ADR-0020).
- MCP client choice: the stdio shape is the supported surface
  (ADR-0020); no specific desktop IDE is certified.

## Consequences

- ``alembic check`` is clean on a migrated database; schema drift is
  a failing check, not a silent ``create_all`` repair.
- SQLite tests keep the service-layer isolation only; RLS is proven
  on PostgreSQL (lab instance) and skipped when no PostgreSQL test
  database is configured.
- Not claimed: SSO (dropped by ADR-0020 decision 4), pen-test,
  PostgreSQL restore drill, §26 readiness. Billing ledger mechanics
  were built in ADR-0022; a billing provider is still an owner
  decision.
