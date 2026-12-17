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

import os
from pathlib import Path

from alembic import command
from alembic.config import Config


def _resolve_migrations_dir() -> Path:
    env = os.getenv("SENTRIQON_MIGRATIONS_DIR")
    if env:
        return Path(env)
    # Installed package: migrations shipped alongside the package.
    try:
        import sentriqon_api

        candidate = Path(sentriqon_api.__file__).resolve().parent.parent / "migrations"
        if candidate.is_dir():
            return candidate
    except Exception:  # noqa: BLE001, S110
        pass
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
