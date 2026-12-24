"""Smoke test for the sentriqon setup command."""

from __future__ import annotations

from pathlib import Path

import pytest
from sentriqon_mcp import setup


def _setup_args(*extra: str, tenant: str = "Acme", slug: str = "acme") -> list[str]:
    return [
        "--tenant",
        tenant,
        "--slug",
        slug,
        "--email",
        f"admin@{slug}.test",
        "--name",
        f"{tenant} Admin",
        *extra,
    ]


def _patch_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path, Path]:
    config_dir = tmp_path / "config"
    db_path = tmp_path / "data" / "sentriqon.db"
    artifacts_dir = tmp_path / "artifacts"

    monkeypatch.setattr(setup, "CONFIG_DIR", config_dir)
    monkeypatch.setattr(setup, "CONFIG_FILE", config_dir / ".env")
    monkeypatch.setattr(setup, "DEFAULT_DB", db_path)
    monkeypatch.setattr(setup, "DEFAULT_ARTIFACTS", artifacts_dir)
    return config_dir, db_path, artifacts_dir


def test_setup_creates_config_and_db(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    config_dir, db_path, artifacts_dir = _patch_paths(tmp_path, monkeypatch)

    assert setup.main(_setup_args()) == 0

    assert db_path.is_file()
    assert artifacts_dir.is_dir()
    assert (artifacts_dir.stat().st_mode & 0o777) == 0o700
    assert config_dir.is_dir()
    assert (config_dir.stat().st_mode & 0o777) == 0o700

    config_file = config_dir / ".env"
    assert config_file.is_file()
    assert (config_file.stat().st_mode & 0o777) == 0o600

    content = config_file.read_text()
    assert "SENTRIQON_DATABASE_URL=" in content
    assert "SENTRIQON_TENANT_ID=" in content
    assert "sq_" not in content  # API key must not be stored

    captured = capsys.readouterr()
    assert "api_key:" in captured.out
    assert "tenant_id:" in captured.out


def test_setup_refuses_overwrite_without_force(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _patch_paths(tmp_path, monkeypatch)

    assert setup.main(_setup_args()) == 0

    with pytest.raises(SystemExit):
        setup.main(_setup_args(tenant="Acme2", slug="acme2"))


def test_setup_force_overwrites(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_paths(tmp_path, monkeypatch)

    assert setup.main(_setup_args()) == 0
    assert setup.main(_setup_args("--force", tenant="Acme2", slug="acme2")) == 0
