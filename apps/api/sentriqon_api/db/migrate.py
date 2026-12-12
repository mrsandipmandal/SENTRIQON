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

from pathlib import Path

from alembic import command
from alembic.config import Config

MIGRATIONS_DIR = Path(__file__).resolve().parents[4] / "migrations"


def alembic_config(database_url: str | None = None) -> Config:
    """Build an Alembic ``Config`` pointing at the repo migrations folder."""
    config = Config(str(MIGRATIONS_DIR / "alembic.ini"))
    config.set_main_option("script_location", str(MIGRATIONS_DIR))
    if database_url:
        config.set_main_option("sqlalchemy.url", database_url)
    return config


def upgrade_head(database_url: str | None = None) -> None:
    """Run ``alembic upgrade head`` for ``database_url`` (or the env default)."""
    command.upgrade(alembic_config(database_url), "head")
