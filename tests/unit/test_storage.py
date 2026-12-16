"""Object-storage round-trip and safety (ADR-0021)."""

from __future__ import annotations

from pathlib import Path

import pytest

from sentriqon_api.errors import NotFound, PolicyViolation
from sentriqon_api.services.storage import LocalStorage


def test_put_get_exists_delete_round_trip(tmp_path: Path) -> None:
    storage = LocalStorage(tmp_path)
    storage.put("ten_1/abc.zip", b"payload-bytes")
    assert storage.exists("ten_1/abc.zip")
    assert storage.get("ten_1/abc.zip") == b"payload-bytes"
    assert storage.delete("ten_1/abc.zip") is True
    assert storage.exists("ten_1/abc.zip") is False
    # Idempotent delete: a missing key is not an error.
    assert storage.delete("ten_1/abc.zip") is False


def test_get_missing_key_is_not_found(tmp_path: Path) -> None:
    storage = LocalStorage(tmp_path)
    with pytest.raises(NotFound):
        storage.get("ten_1/missing.zip")


def test_path_escape_keys_are_refused(tmp_path: Path) -> None:
    storage = LocalStorage(tmp_path)
    for key in ("../escape", "ten_1/../../escape", "/absolute/path"):
        with pytest.raises(PolicyViolation):
            storage.put(key, b"x")
        with pytest.raises(PolicyViolation):
            storage.get(key)


def test_put_overwrites_and_is_atomic(tmp_path: Path) -> None:
    storage = LocalStorage(tmp_path)
    storage.put("ten_1/a.bin", b"one")
    storage.put("ten_1/a.bin", b"two-two")
    assert storage.get("ten_1/a.bin") == b"two-two"
    leftovers = [p for p in tmp_path.rglob("*.part")]
    assert leftovers == []
