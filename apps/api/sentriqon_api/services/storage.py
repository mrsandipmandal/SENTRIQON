"""Object storage for artifact and evidence bytes (ADR-0021).

Artifacts and evidence never live in the database. This module is the
one place that maps a storage key to bytes, so the artifact service,
retention purge, and the worker all go through the same interface:

- ``LocalStorage`` is the filesystem implementation for local and MCP
  deployments (the supported deployment shape, ADR-0020). Keys are
  tenant-scoped relative paths (``<tenant_id>/<name>``) below one root.
- A remote object store (S3/GCS) can implement the same protocol later
  without touching callers; that choice stays open until deployment
  needs it (ADR-0020).

Safety rules, unchanged from the previous direct-path code:

- A key that escapes the root (``..``, absolute paths, symlinks out of
  the root) is refused.
- Writes are atomic (temp file, fsync, rename) with mode ``0o600``.
- Deletes of missing keys are not errors (purge is idempotent).

Retention (which keys expire, and when) is decided by
``services/retention.py`` from the per-tenant setting; this module
only stores and removes bytes.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Protocol

from sentriqon_api.errors import NotFound, PolicyViolation

_SAFE_KEY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_./-]{0,511}$")


class ArtifactStorage(Protocol):
    """Byte storage keyed by tenant-scoped relative paths."""

    def put(self, key: str, data: bytes) -> None:
        """Store ``data`` under ``key``, replacing any existing bytes."""
        ...

    def get(self, key: str) -> bytes:
        """Return the bytes under ``key``; ``NotFound`` when absent."""
        ...

    def exists(self, key: str) -> bool:
        """True when ``key`` holds bytes."""
        ...

    def delete(self, key: str) -> bool:
        """Remove ``key``. True when bytes were removed, False when absent."""
        ...


def _check_key(key: str) -> str:
    if not _SAFE_KEY.match(key) or ".." in Path(key).parts or Path(key).is_absolute():
        raise PolicyViolation("invalid_storage_key", "storage key is not path-safe")
    return key


class LocalStorage:
    """Filesystem-backed storage under one root directory."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()

    def _path(self, key: str) -> Path:
        _check_key(key)
        path = (self.root / key).resolve()
        if self.root != path and self.root not in path.parents:
            raise PolicyViolation("invalid_storage_path", "storage path escapes its root")
        return path

    def put(self, key: str, data: bytes) -> None:
        path = self._path(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(path.name + ".part")
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, path)
        finally:
            if temporary.exists():
                temporary.unlink(missing_ok=True)

    def get(self, key: str) -> bytes:
        path = self._path(key)
        if not path.is_file():
            raise NotFound("artifact bytes are no longer present")
        return path.read_bytes()

    def exists(self, key: str) -> bool:
        return self._path(key).is_file()

    def delete(self, key: str) -> bool:
        path = self._path(key)
        try:
            path.unlink()
        except FileNotFoundError:
            return False
        except OSError:
            return False
        return True


def local_storage(root: Path | str | None = None) -> LocalStorage:
    """Build the local filesystem storage (root from settings by default)."""
    if root is None:
        from sentriqon_api.config import load_settings  # noqa: PLC0415 - local setup only

        root = load_settings().artifacts_dir
    return LocalStorage(Path(root))


def get_storage() -> ArtifactStorage:
    """Return the configured storage. Local today; remote stays open (ADR-0021)."""
    return local_storage()
