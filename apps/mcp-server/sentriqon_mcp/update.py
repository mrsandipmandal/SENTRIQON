"""Update a Sentriqon install: check revisions, back up SQLite, run migrations."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

try:
    import sentriqon_api  # noqa: F401
except ModuleNotFoundError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "api"))

import importlib.metadata

from sentriqon_api.config import load_settings  # noqa: E402

try:
    _VERSION = importlib.metadata.version("sentriqon")
except importlib.metadata.PackageNotFoundError:
    _VERSION = "0.1.1"
from sentriqon_api.db.migrate import backup_sqlite, revision_info, upgrade_head  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sentriqon update", description="Apply pending database migrations safely"
    )
    parser.add_argument(
        "--check", action="store_true", help="show current and head revision, change nothing"
    )
    parser.add_argument("--no-backup", action="store_true", help="skip the SQLite backup copy")
    args = parser.parse_args(argv if argv is not None else [])

    settings = load_settings()
    current, head = revision_info(settings.database_url)
    if args.check:
        state = "up to date" if current == head else "pending migrations"
        print(f"sentriqon {_VERSION}: {state} (current={current or 'none'} head={head or 'none'})")
        return 0

    backup = None if args.no_backup else backup_sqlite(settings.database_url)
    upgrade_head(settings.database_url)
    print(f"sentriqon {_VERSION}: database updated ({settings.database_url})")
    if backup is not None:
        print(f"backup: {backup}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
