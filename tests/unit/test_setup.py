"""Smoke test for the sentriqon-setup command."""

from __future__ import annotations

from pathlib import Path

import pytest
from sentriqon_mcp import setup


def test_setup_creates_config_and_db(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    config_dir = tmp_path / "config"
    db_path = tmp_path / "data" / "sentriqon.db"
    artifacts_dir = tmp_path / "artifacts"

    monkeypatch.setattr(setup, "CONFIG_DIR", config_dir)
    monkeypatch.setattr(setup, "CONFIG_FILE", config_dir / ".env")
    monkeypatch.setattr(setup, "DEFAULT_DB", db_path)
    monkeypatch.setattr(setup, "DEFAULT_ARTIFACTS", artifacts_dir)

    monkeypatch.setattr(
        "sys.argv",
        [
            "sentriqon-setup",
            "--tenant",
            "Acme",
            "--slug",
            "acme",
            "--email",
            "admin@acme.test",
            "--name",
            "Acme Admin",
        ],
    )

    assert setup.main() == 0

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
    config_dir = tmp_path / "config"
    db_path = tmp_path / "data" / "sentriqon.db"
    artifacts_dir = tmp_path / "artifacts"

    monkeypatch.setattr(setup, "CONFIG_DIR", config_dir)
    monkeypatch.setattr(setup, "CONFIG_FILE", config_dir / ".env")
    monkeypatch.setattr(setup, "DEFAULT_DB", db_path)
    monkeypatch.setattr(setup, "DEFAULT_ARTIFACTS", artifacts_dir)

    monkeypatch.setattr(
        "sys.argv",
        [
            "sentriqon-setup",
            "--tenant",
            "Acme",
            "--slug",
            "acme",
            "--email",
            "admin@acme.test",
            "--name",
            "Acme Admin",
        ],
    )
    assert setup.main() == 0

    monkeypatch.setattr(
        "sys.argv",
        [
            "sentriqon-setup",
            "--tenant",
            "Acme2",
            "--slug",
            "acme2",
            "--email",
            "admin2@acme.test",
            "--name",
            "Acme Admin2",
        ],
    )
    with pytest.raises(SystemExit):
        setup.main()


def test_setup_force_overwrites(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config_dir = tmp_path / "config"
    db_path = tmp_path / "data" / "sentriqon.db"
    artifacts_dir = tmp_path / "artifacts"

    monkeypatch.setattr(setup, "CONFIG_DIR", config_dir)
    monkeypatch.setattr(setup, "CONFIG_FILE", config_dir / ".env")
    monkeypatch.setattr(setup, "DEFAULT_DB", db_path)
    monkeypatch.setattr(setup, "DEFAULT_ARTIFACTS", artifacts_dir)

    monkeypatch.setattr(
        "sys.argv",
        [
            "sentriqon-setup",
            "--tenant",
            "Acme",
            "--slug",
            "acme",
            "--email",
            "admin@acme.test",
            "--name",
            "Acme Admin",
        ],
    )
    assert setup.main() == 0

    monkeypatch.setattr(
        "sys.argv",
        [
            "sentriqon-setup",
            "--tenant",
            "Acme2",
            "--slug",
            "acme2",
            "--email",
            "admin2@acme.test",
            "--name",
            "Acme Admin2",
            "--force",
        ],
    )
    assert setup.main() == 0
