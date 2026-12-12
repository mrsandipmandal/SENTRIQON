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
- One old-scan findings check still needs a scan record. Treat any
  step that has not run as untested.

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
