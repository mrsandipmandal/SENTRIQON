# Operations runbooks

- SQLite restore: run once (ADR-0022). Dump -> empty database -> row
  read back.
- PostgreSQL basic restore: run 2026-12-12. `pg_dump -F c` -> new
  empty database -> `pg_restore` exit 0 -> tenant row and Alembic
  stamp `b7c1d9e2a450` read back (ADR-0023).
- PostgreSQL live restore proof: run 2026-12-12. Seeded tenant
  `ten_406851defb7b0524` and artifact `art_d371bfe970467e0a`
  (sha256 `0f06e331...ec6`) on disposable PG port 55432; dumped DB +
  artifact dir; restored into fresh DB `sentriqon_drill2_dst` +
  restored artifact dir; started API on 127.0.0.1:18123;
  `GET /healthz` 200 twice; authenticated quota 200; post-restore
  artifact content sha256 matched the DB row (match=True).
- Restore order (proven): restore the dump into the empty database
  first. Do not run `alembic upgrade head` before the restore; the
  dump creates its own tables and stamp.
- PostgreSQL scan-findings restore proof: run 2026-12-14. Seeded tenant
  `ten_fc4d0d10fa2fe98b`, scan `scn_c5e3298b5b48d123` (mock-lab,
  2 findings: `fnd_abb615e84fc950ac` low and `fnd_8289b7d34c9c8eb3`
  medium) and 2 evidence rows on disposable PG port 55432; `pg_dump -F c`
  (82432 bytes) -> `pg_restore` exit 0 into empty DB `sentriqon_drill3_dst`,
  stamp `b7c1d9e2a450`; pre-restore fingerprint digest
  `57ac8ed3ca36dd3b2a5ae7f00fdf98024b77da0e1b05ebee60014fc568da7879`
  over scan + tool_runs + findings + evidence hashes == post-restore digest
  (digest_equal=True, all parts equal). Live API on the restored DB:
  `GET /healthz` 200, `GET /scans/{id}` 200 status `completed`,
  `GET /findings?scan_id=` 200 with both findings. The seed run also
  surfaced and fixed a pooled-connection defect: the checkin
  `RESET app.current_tenant` left a psycopg connection in transaction,
  breaking the next checkout ping (`INTRANS`); the listener now rolls
  back after the RESET (`db/session.py`), covered by
  `test_pooled_connection_reusable_after_commit_with_tenant_reset`.
- Restore order (proven): restore the dump into the empty database
  first. Do not run `alembic upgrade head` before the restore; the
  dump carries its own stamp.

- PostgreSQL repeatable restore drill: run 2026-12-17 with
  `scripts/restore_drill.py` on a disposable PostgreSQL 18 cluster
  (port 55433, removed after the run; database `sentriqon_drill_src`
  seeded with tenant `ten_aab2d479716dae56`, one artifact, and one
  invoice from `scripts/run_billing.py --period 2026-12`, which
  reported `created=true` then `created=false` on the second run).
  Dump `pg_dump -F c` 81961 bytes -> `pg_restore --exit-on-error` into
  the empty database `sentriqon_drill_dst` -> artifact directory
  copied -> digest `d7ac3ff6ee1f7d2331b7b7c64520080e10c38ed9b8630124570557dc86f1dba4`
  equal before and after (`digest_equal=true`), stamp
  `c4f1a2b3d4e5` equal, artifact file sha256 matched its row
  (`artifacts_checked=1 artifacts_match=true`), `drill_passed=true`.
  A second run against the non-empty target was refused before any
  restore. The script needs a database owner role and an empty target
  database created first (`createdb`); it never drops or overwrites.

## Backup

1. Stop the worker (`scripts/run_worker.py`) so no scan is writing.
2. Dump the database:
   `pg_dump "$SENTRIQON_DATABASE_URL" -f backup.sql` (PostgreSQL), or
   copy the SQLite file for a lab host.
3. Copy the artifact directory (`SENTRIQON_ARTIFACT_DIR`) with its
   tenant subfolders. Artifact rows hold only the relative path.
4. Record the dump time and the artifact copy time in the change log.

## Restore

1. Start PostgreSQL and create the empty database.
2. Restore the dump (`pg_restore` into the empty database). Do not
   run migrations first; the dump carries its own stamp.
3. Restore the artifact directory to `SENTRIQON_ARTIFACT_DIR`.
4. Start the API and check `/healthz` returns 200.
5. Confirm one artifact hash matches the stored row.
6. Confirm one old scan still returns its findings.
7. Only then start the worker.

## Incident response

1. Stop the worker first. Queued scans stay queued; nothing is lost.
2. Revoke credentials that may be exposed
   (`POST /api/v1/credentials/{id}/revoke`, tenant admin only).
3. Read audit events (`GET /api/v1/audit-events`, auditor/admin).
4. If a scan ran outside its scope, treat its findings as suspect:
   the egress guard is the boundary, and any gap there is a defect
   to report, not to hide.
5. Rotate the database password and any `env://` secret variables
   the worker host holds.
6. Do not delete audit rows. They are the record of what happened.
