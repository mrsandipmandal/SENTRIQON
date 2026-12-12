# Operations runbooks

Shape only. No drill has run against these yet; §26 requires a real
restore proof before production. Treat a runbook that has never been
executed as untested.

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
2. Run migrations: `alembic -c migrations/alembic.ini upgrade head`.
3. Restore the dump (`psql < backup.sql`).
4. Restore the artifact directory to `SENTRIQON_ARTIFACT_DIR`.
5. Start the API and check `/healthz`.
6. Confirm one old scan still returns its findings, and one artifact
   hash matches the stored row.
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
