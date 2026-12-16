# ADR-0026: CI dependency scans, API E2E flow, and PostgreSQL RLS proof

- **Status:** Implemented and verified 2026-12-15. §26 production approval is
  still NOT claimed.
- **Date:** 2026-12-15
- **Phase:** §26 preparation follow-up
- **Spec refs:** §9.1, §12.1, §16.1, §26, ADR-0015, ADR-0020, ADR-0021,
  ADR-0025

## Context

The §26 preparation record (ADR-0025) left three gaps that needed no owner
decision or external secret: dependency-vulnerability scanning in CI, API E2E
coverage, and a real PostgreSQL row-level-security proof. The owner also asked
to confirm the LICENSE state first.

## License state

At the start of this work HEAD was `119db41` with a clean tree. `LICENSE` is
the official GNU AGPLv3 text with SHA-256
`0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0`. This matches
ADR-0020 and ADR-0025, so the owner's license choice was kept unchanged and no
record needed alignment. No new commit from the owner was present.

## Decisions

1. **CI dependency scanning runs on every CI run.** A new `dependency-scan`
   job in `.github/workflows/ci.yml` runs:
   - `pip-audit` against the locked environment (`pip-audit` added to the dev
     dependency group in `pyproject.toml`/`uv.lock`);
   - Trivy pinned to 0.58.0 (same version as ADR-0016) via the official
     `ghcr.io/aquasecurity/trivy:0.58.0` image, scanning `uv export`
     requirements with `--severity HIGH,CRITICAL --exit-code 1`;
   - Checkov pinned to 3.2.0 via `uvx --from checkov==3.2.0`, scanning
     `deploy/`.
   Local equivalents ran on 2026-12-15 with the installed pinned binaries:
   `pip-audit` found no known vulnerabilities; Trivy found no HIGH/CRITICAL
   vulnerabilities in the exported requirements; Checkov passed 65 checks with
   0 failures; Trivy config scan of `deploy/` had 0 failures. The GitHub
   Actions job itself was not triggered from this host.
2. **Deploy files hardened so the pinned Checkov gate passes.** The Dockerfile
   now creates and runs as non-root user `sentriqon`, owns `/app` and
   `/var/lib/sentriqon/artifacts`, and defines a `HEALTHCHECK` against
   `/healthz`. The compose migrate command runs `uv run alembic` so it resolves
   the locked environment.
3. **API E2E test added.** `tests/e2e/test_primary_flow.py` drives the primary
   flow over the HTTP API against a fresh migrated SQLite database, runs the
   worker as a separate process (`scripts/run_worker.py --once`), and checks
   the gate refusal before approval, findings and evidence, JSON/HTML report
   content, and the audit trail.
4. **PostgreSQL RLS proven with the API on a non-owner role.** The existing
   direct-SQL RLS tests passed, and a probe showed a real gap: the API key
   lookup and worker queue ran before any tenant was bound, so the
   non-owner `sentriqon_app` role got `401 invalid API key` under RLS.
   Fixed by migration `c4f1a2b3d4e5_api_rls_bootstrap.py` (new head, revises
   `b7c1d9e2a450`):
   - an `api_key_lookup` SELECT policy on `api_credentials` that exposes only
     the row matching transaction-local `app.api_key_lookup` (empty fails
     closed); `auth.get_principal` sets it before the lookup
     (`db/session.set_api_key_lookup`) and the pool check-in resets it;
   - SELECT/UPDATE grants on `tenants` for `sentriqon_app`;
   - a SECURITY DEFINER function `sentriqon_queued_scans(max_rows)` returning
     only `(tenant_id, scan_id)` for queued scans; `worker.run_queued` uses it
     on PostgreSQL and `run_scan` binds the tenant before its first load.

   Proven on a disposable PostgreSQL 18 cluster (port 55432):
   `SENTRIQON_TEST_POSTGRES_URL=... uv run pytest tests/integration/test_rls_postgres.py -q`
   → **3 passed**: direct-SQL fail-closed/visibility/WITH CHECK, API isolation
   for two tenants (lists only own targets, cross-tenant scan/report 404, own
   200) over `sentriqon_app`, and the pooled-connection regression. Re-run on
   2026-12-16 against a fresh local PostgreSQL 18.7 cluster gave the same
   **3 passed** with the full suite under the same environment.

## Consequences

- CI now fails on Python dependency vulnerabilities (pip-audit), HIGH/CRITICAL
  vulnerabilities in the exported requirement set (Trivy 0.58.0), or IaC
  misconfiguration in `deploy/` (Checkov 3.2.0).
- A production deployment that uses the non-owner role can now authenticate,
  read/write its own tenant rows, and drain queued scans. Deployments that
  connect as the table owner still bypass RLS by PostgreSQL design (ADR-0021).
- Still open and not claimed: independent review of the threat model and RLS
  design, independent human pen-test, legal counsel review, payment provider,
  remote object storage, notifications, at-rest key management, monitoring
  stack, production deployment shape, and §26 approval signature.
