# ADR-0018: Phase 10 code slices completed without owner decisions

- **Status:** Implemented 2026-12-12 (code only; owner decisions in §25
  and production readiness in §26 are still open)
- **Date:** 2026-12-12
- **Phase:** Roadmap remaining work (§16, §22 Phase 10 exit, §25, §26)
- **Spec refs:** §12.1, §12.2, §15.3, §16.1, §25.5, §9.3

## Context

The remaining-work plan covered seven phases (পর্ব ০–৬). Phase 0
(uncommitted Trivy work) and the README part of Phase 6 are done and
committed. The rest split into two kinds:

1. **Code that needs no owner decision.** These can be built now and
   verified by tests, because the plan already fixed their shape.
2. **Owner decisions and human work.** License, deployment shape, AI
   provider, identity provider, evidence retention period, commercial
   licences, Local Agent scope, MCP client verification, tool installs,
   live network runs, SSO, billing, pen-test, restore drills, legal
   review, independent review. Building these without the owner would
   mean inventing facts. The plan forbids it.

This ADR records which code was built under (1), and names (2) as
still open. It does not claim Phase 10 exit or §26 readiness.

## Decision

### Built (code, verified by tests)

1. **Alembic migrations** (`migrations/`). `alembic.ini`, `env.py`,
   and revision `9ef8df9fc9fd` for the Phase 10 columns. The API still
   boots with `create_all` on a fresh database; `alembic upgrade head`
   is the upgrade path for an existing database. Upgrade and downgrade
   were proven against a real SQLite file.
2. **Per-minute scan start rate limit** (Phase 4, step 4).
   `services/rate_limit.py`, a `tenants.max_scans_per_minute` column,
   and `GET`/`PUT /api/v1/tenant/rate-limit`. The check runs in
   `start_scan` after the gate and the replay return, beside the
   monthly quota. SQLite ignores the row lock; PostgreSQL queues on it.
3. **Evidence retention** (Phase 2 step 3, mechanics only).
   `services/retention.py` and `tenants.evidence_retention_days` plus
   `artifacts.retention_expires_at`. The purge deletes bytes and marks
   rows `purged`; scan/finding/report rows stay. The *period itself*
   is the §25.5 owner decision and stays unset (None, keep forever).
4. **Secret resolver** (Phase 2 step 4). `security/secrets.py`
   resolves `env://NAME` and `vault://path#field`. Profile creation
   now refuses unsupported schemes with 422. The worker resolves at
   run time; a failure records a failed run and never continues
   unauthenticated. Network adapters still refuse in this slice, so
   the resolved value is carried in `JobSpec.auth_secret` but not yet
   used to authenticate.
5. **PDF reports** (Phase 5 step 5). `scanning/pdf.py` renders the
   stored document with the built-in Helvetica font. No renderer
   binary, no network. Non-ASCII becomes `?`. JSON/HTML remain the
   authoritative formats.
6. **MCP server** (Phase 5 step 2). `apps/mcp-server/server.py` is a
   stdio JSON-RPC 2.0 server with the six contract tools. It calls
   the same service layer as REST, with the same gate. It never
   scans. Tenant and actor come from environment variables.
7. **Dashboard** (Phase 5 step 1). `apps/dashboard/` is a read-only
   static page. It sends the API key per request and stores nothing.
8. **Client SDK and schemas** (Phase 5 steps 3–4, partial).
   `packages/client-sdk/sentriqon_client.py` (stdlib HTTP client),
   `packages/common-schemas/plugin.json`, and
   `packages/report-templates/default.html`.
9. **Plugin signing check** (Phase 5 step 4, §26 item).
   `scanning/plugin_signing.py` verifies an Ed25519 signature over
   the canonical manifest. In production an unsigned manifest is
   refused. No plugin is loaded by this module. The `cryptography`
   package must be installed for verification to work; until then the
   result is `unverifiable`, which production refuses.
10. **OpenAPI YAML** (Phase 5 step 6, part). PyYAML is a dependency.
    `_load_openapi` tries JSON first, then `yaml.safe_load`. Unsafe
    YAML tags are refused. Live GraphQL introspection and gRPC
    reflection are *not* built: both need network access against a
    target, which needs the scoped-network sandbox decision.
11. **Semgrep directory scan** (Phase 3 step 1, code only). The
    adapter now unpacks the artifact safely into `/work/input` like
    Checkov and Trivy, instead of passing one file. Semgrep is still
    not installed, so no live run happened. The `osemgrep` route is
    not used: with the directory bind, the full `semgrep` binary has
    the same shape as the other two file tools.
12. **Deploy files** (Phase 6 step 5, shape only).
    `deploy/compose/docker-compose.yml` and `deploy/docker/Dockerfile`
    describe the lab single-host shape: PostgreSQL, API, migrate job.
    The owner still picks the production shape (§25.2).
13. **Runbooks** (Phase 6 step 6, documents only).
    `docs/operations/runbooks.md` covers backup/restore and incident
    response as written procedures. No drill has run; the documents
    do not claim one.

### Not built (owner decisions and human work; still open)

- §25 decisions 1–8 (license, deployment, AI provider, identity,
  retention period, commercial licences, Local Agent scope, MCP
  client verification). No ADR was written for these because there
  is no decision to record yet.
- PostgreSQL row-level security (Phase 2 step 2). Needs the identity
  and deployment decisions first; the service-layer tenant filter and
  its tests stay as they are.
- Object storage (Phase 2 step 3, storage backend). Bytes stay on
  the host filesystem under `SENTRIQON_ARTIFACT_DIR`, tenant-scoped.
  S3/GCS is a deployment decision.
- Remaining six tool installs and live runs (Phase 3 steps 2 and 5).
  ADR-0016 requires owner approval per tool. Only Trivy and Checkov
  are installed.
- Scoped-network sandbox (Phase 3 step 3). Network tools still
  refuse with `NetworkToolBlocked`. Building it needs the owner's
  scope decision; weakening the current refusal is forbidden by the
  plan's limits.
- Script-tool version probes (Phase 3 step 4). testssl.sh, zap, and
  schemathesis cannot prove a version through the one-file bind.
  This needs its own reviewed change with a multi-file bind design.
- SSO/OIDC, SAML, MFA (Phase 4 step 1). Needs the identity decision.
- Local Agent (Phase 4 step 2). Needs the scope decision. The loopback
  block in production stays.
- Billing (Phase 4 step 3). Quota is a usage cap, not a charge. No
  payment provider was picked.
- Pen-test and restore drill (Phase 4 step 5). Human work. Not
  claimed anywhere.
- Assignment notifications and multi-step remediation approval
  (Phase 5 step 7). The lifecycle records exist; sending notifications
  needs a provider decision, and the `proposed → approved` step is a
  product decision on top of the current states.
- §26 production approval: approved threat model, independent
  review, legal review, encryption/retention proof. Not claimed.

## Consequences

- The codebase can now be migrated, rate-limited, retention-purged,
  secret-resolved, reported as PDF, and driven over MCP — all through
  the existing gate and tenant filter. Nothing above weakened the
  gate, egress, evidence, or worker-only scanning rules.
- Network tools still refuse. That is deliberate and unchanged.
- Phase 10 exit and §26 readiness remain open. This ADR must not be
  cited as closing them.
