#!/usr/bin/env python3
"""Repeatable PostgreSQL restore drill (ADR-0021–0023, runbooks.md).

The drill proves that a database dump and the artifact directory can be
restored into fresh, empty destinations and that the restored record is
identical to the source:

1. ``pg_dump -F c`` the source database to a dump file.
2. Refuse a target database that already has tables.
3. ``pg_restore`` the dump into the empty target database.
4. Copy the artifact directory to a restored directory.
5. Compare a SHA-256 digest over the tenant record (tenants, scans,
   tool runs, findings, evidence hashes, artifacts, invoices, payments)
   before and after restore, compare the Alembic stamp, and check every
   stored artifact file hash against its database row.

Run it with a database owner role (for example the role that ran the
migrations), not the restricted ``sentriqon_app`` role, because the drill
reads every tenant row. The target database must be created empty first:

    createdb -h HOST -p PORT -U ROLE sentriqon_drill_dst
    uv run python scripts/restore_drill.py \\
      --source-url postgresql+psycopg://ROLE@HOST:PORT/sentriqon_src \\
      --target-url postgresql+psycopg://ROLE@HOST:PORT/sentriqon_drill_dst \\
      --artifact-dir /path/to/artifacts \\
      --restored-artifact-dir /tmp/sentriqon_drill_artifacts
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

_TENANT_TABLES: tuple[tuple[str, str], ...] = (
    ("tenants", "id, slug, name"),
    ("scans", "id, tenant_id, plan_id, approval_id, status, idempotency_key"),
    (
        "tool_runs",
        "id, scan_id, plugin_id, plugin_version, ruleset_version, status, finding_count",
    ),
    ("findings", "id, scan_id, fingerprint, category, severity, confidence, affected_location"),
    ("finding_evidence", "id, finding_id, sha256"),
    ("artifacts", "id, tenant_id, filename, sha256, size_bytes, status, storage_path"),
    ("invoices", "id, tenant_id, period_key, status, amount_minor, currency"),
    ("payments", "id, tenant_id, invoice_id, amount_minor, method, provider_ref"),
)


def libpq_url(database_url: str) -> str:
    """Turn a SQLAlchemy PostgreSQL URL into a libpq URL for pg_dump/pg_restore."""
    url = make_url(database_url)
    if not url.drivername.startswith("postgresql"):
        raise ValueError("restore drill needs a PostgreSQL URL")
    return url.set(drivername="postgresql").render_as_string(hide_password=False)


def database_digest(database_url: str) -> tuple[str, dict[str, int]]:
    """Return (sha256 digest, row counts) over the tenant record tables."""
    engine = create_engine(database_url)
    digest = hashlib.sha256()
    counts: dict[str, int] = {}
    try:
        with engine.connect() as conn:
            for table, columns in _TENANT_TABLES:
                rows = conn.execute(
                    text(f"SELECT {columns} FROM {table} ORDER BY id")  # noqa: S608 - fixed names
                ).all()
                counts[table] = len(rows)
                digest.update(f"table:{table}:{len(rows)}\n".encode())
                for row in rows:
                    values = [None if value is None else str(value) for value in row]
                    line = json.dumps(values, ensure_ascii=True, sort_keys=True)
                    digest.update((line + "\n").encode())
    finally:
        engine.dispose()
    return digest.hexdigest(), counts


def alembic_stamp(database_url: str) -> str:
    engine = create_engine(database_url)
    try:
        with engine.connect() as conn:
            value = conn.execute(text("SELECT version_num FROM alembic_version")).scalar()
        return str(value or "")
    finally:
        engine.dispose()


def target_tables(database_url: str) -> list[str]:
    engine = create_engine(database_url)
    try:
        with engine.connect() as conn:
            rows = conn.execute(
                text(
                    "SELECT table_name FROM information_schema.tables "
                    "WHERE table_schema = 'public' AND table_type = 'BASE TABLE' "
                    "ORDER BY table_name"
                )
            ).scalars()
            return [str(name) for name in rows]
    finally:
        engine.dispose()


def artifact_rows(database_url: str) -> dict[str, str]:
    """Return storage_path -> sha256 for stored artifacts in the database."""
    engine = create_engine(database_url)
    try:
        with engine.connect() as conn:
            rows = conn.execute(
                text(
                    "SELECT storage_path, sha256 FROM artifacts WHERE status = 'stored' ORDER BY id"
                )
            ).all()
            return {str(path): str(sha) for path, sha in rows}
    finally:
        engine.dispose()


def check_artifacts(artifact_dir: Path, expected: dict[str, str]) -> tuple[bool, int, list[str]]:
    """Verify every stored artifact file exists and matches its stored sha256."""
    mismatches: list[str] = []
    checked = 0
    root = artifact_dir.resolve()
    for relative_path, expected_sha in expected.items():
        checked += 1
        candidate = (artifact_dir / relative_path).resolve()
        if root not in candidate.parents and candidate != root:
            mismatches.append(f"{relative_path}: path escapes artifact dir")
            continue
        if not candidate.is_file():
            mismatches.append(f"{relative_path}: missing")
            continue
        actual = hashlib.sha256(candidate.read_bytes()).hexdigest()
        if actual != expected_sha:
            mismatches.append(f"{relative_path}: sha256 mismatch")
    return not mismatches, checked, mismatches


def _run(command: list[str]) -> None:
    result = subprocess.run(command, shell=False, capture_output=True, text=True)  # noqa: S603
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()[:800]
        raise SystemExit(f"{command[0]} exited {result.returncode}: {detail}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Sentriqon PostgreSQL restore drill")
    parser.add_argument("--source-url", required=True, help="source PostgreSQL URL")
    parser.add_argument("--target-url", required=True, help="empty target PostgreSQL URL")
    parser.add_argument("--artifact-dir", required=True, help="source artifact directory")
    parser.add_argument(
        "--restored-artifact-dir",
        help="destination artifact directory (default: a temporary directory)",
    )
    parser.add_argument("--dump-file", help="dump file path (default: a temporary file)")
    args = parser.parse_args()

    source_url: str = args.source_url
    target_url: str = args.target_url
    if source_url == target_url:
        raise SystemExit("source and target URLs must differ")
    try:
        source_libpq = libpq_url(source_url)
        target_libpq = libpq_url(target_url)
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc

    artifact_dir = Path(args.artifact_dir)
    if not artifact_dir.is_dir():
        raise SystemExit(f"artifact dir not found: {artifact_dir}")

    existing = target_tables(target_url)
    if existing:
        raise SystemExit(
            "target database is not empty; refuse to restore over tables: " + ", ".join(existing)
        )

    temp_dir: tempfile.TemporaryDirectory[str] | None = None
    if not args.dump_file or not args.restored_artifact_dir:
        temp_dir = tempfile.TemporaryDirectory(prefix="sentriqon-drill-")
    try:
        dump_file = (
            Path(args.dump_file)
            if args.dump_file
            else Path(temp_dir.name if temp_dir else ".") / "dump.pgc"
        )
        restored_dir = (
            Path(args.restored_artifact_dir)
            if args.restored_artifact_dir
            else Path(temp_dir.name if temp_dir else ".") / "artifacts"
        )
        if restored_dir.exists():
            raise SystemExit(f"restored artifact dir already exists: {restored_dir}")

        before_digest, before_counts = database_digest(source_url)
        before_stamp = alembic_stamp(source_url)

        _run(["pg_dump", "-F", "c", "-f", str(dump_file), source_libpq])
        dump_bytes = dump_file.stat().st_size
        _run(["pg_restore", "--dbname", target_libpq, "--exit-on-error", str(dump_file)])
        shutil.copytree(artifact_dir, restored_dir)

        after_digest, after_counts = database_digest(target_url)
        after_stamp = alembic_stamp(target_url)
        restored_rows = artifact_rows(target_url)
        artifacts_ok, checked, mismatches = check_artifacts(restored_dir, restored_rows)

        digest_equal = before_digest == after_digest
        stamp_equal = before_stamp == after_stamp
        print(f"dump_bytes={dump_bytes}")
        print(f"before_digest={before_digest}")
        print(f"after_digest={after_digest}")
        print(f"digest_equal={'true' if digest_equal else 'false'}")
        print(f"stamp_before={before_stamp} stamp_after={after_stamp}")
        print(f"stamp_equal={'true' if stamp_equal else 'false'}")
        print(f"rows_before={before_counts}")
        print(f"rows_after={after_counts}")
        print(f"artifacts_checked={checked} artifacts_match={'true' if artifacts_ok else 'false'}")
        for mismatch in mismatches:
            print(f"artifact_mismatch={mismatch}")
        ok = digest_equal and stamp_equal and artifacts_ok and before_counts == after_counts
        print(f"drill_passed={'true' if ok else 'false'}")
        return 0 if ok else 1
    finally:
        if temp_dir is not None:
            temp_dir.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
