"""Declarative base for all ORM models."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    """Base class for Sentriqon ORM models."""


def utcnow() -> datetime:
    """Timezone-aware current time (UTC)."""
    return datetime.now(UTC)


def as_utc(value: datetime) -> datetime:
    """Coerce a datetime to aware UTC.

    SQLite drops tzinfo on round-trip even for ``DateTime(timezone=True)``;
    PostgreSQL does not. Normalising here keeps comparisons correct on both.
    """
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)
