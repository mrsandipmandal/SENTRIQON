"""Alembic migration runner (ADR-0021).

The schema is created and changed only through Alembic migrations
(``migrations/versions``). ``upgrade_head`` runs ``alembic upgrade head``
against one database URL; ``create_app`` calls it when it builds its own
engine, and the entry-point scripts call it before opening sessions.

There is no ``create_all`` fallback. A database that has not been
migrated has no tables, and queries against it fail loudly instead of
silently bootstrapping an unversioned schema.
"""

from __future__ import annotations

import contextlib
import os
from pathlib import Path

from alembic import command
from alembic.config import Config


def _resolve_migrations_dir() -> Path:
    env = os.getenv("SENTRIQON_MIGRATIONS_DIR")
    if env:
        return Path(env)
    # Installed package: migrations shipped alongside the package.
    with contextlib.suppress(Exception):
        import sentriqon_api

        candidate = Path(sentriqon_api.__file__).resolve().parent.parent / "migrations"
        if candidate.is_dir():
            return candidate
    # Source checkout fallback.
    repo = Path(__file__).resolve().parents[4] / "migrations"
    if repo.is_dir():
        return repo
    return Path("migrations")


MIGRATIONS_DIR = _resolve_migrations_dir()


def alembic_config(database_url: str | None = None) -> Config:
    """Build an Alembic ``Config`` pointing at the repo migrations folder."""
    config = Config(str(MIGRATIONS_DIR / "alembic.ini"))
    config.set_main_option("script_location", str(MIGRATIONS_DIR))
    if database_url:
        config.set_main_option("sqlalchemy.url", database_url)
        config.set_main_option("sentriqon.explicit_url", "true")
    else:
        config.set_main_option("sentriqon.explicit_url", "false")
    return config


def upgrade_head(database_url: str | None = None) -> None:
    """Run ``alembic upgrade head`` for ``database_url`` (or the env default)."""
    command.upgrade(alembic_config(database_url), "head")


def revision_info(database_url: str | None = None) -> tuple[str | None, str | None]:
    """Return ``(current_revision, head_revision)`` without changing the DB."""
    from alembic.runtime.migration import MigrationContext
    from alembic.script import ScriptDirectory

    from sentriqon_api.db.session import make_engine

    config = alembic_config(database_url)
    head = ScriptDirectory.from_config(config).get_current_head()
    if database_url is None:
        from sentriqon_api.config import load_settings

        database_url = load_settings().database_url
    engine = make_engine(database_url)
    try:
        with engine.connect() as connection:
            current = MigrationContext.configure(connection).get_current_revision()
    finally:
        engine.dispose()
    return current, head


def backup_sqlite(database_url: str | None = None) -> Path | None:
    """Copy a file-backed SQLite database beside itself before an upgrade."""
    import shutil
    from datetime import UTC, datetime

    if database_url is None:
        from sentriqon_api.config import load_settings

        database_url = load_settings().database_url
    if not database_url.startswith("sqlite:///"):
        return None
    raw_path = database_url[len("sqlite:///") :]
    if raw_path in {"", ":memory:"}:
        return None
    path = Path(raw_path)
    if not path.is_file():
        return None
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    backup = path.with_name(f"{path.name}.bak-{stamp}")
    shutil.copy2(path, backup)
    return backup
