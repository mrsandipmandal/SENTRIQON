"""Tests for version flags and the update command."""

from __future__ import annotations

from pathlib import Path

import pytest
from sentriqon_mcp import server, setup, update

from sentriqon_api import config as config_mod


def test_setup_version_short(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("sys.argv", ["sentriqon-setup", "-v"])
    with pytest.raises(SystemExit) as exc:
        setup.main()
    assert exc.value.code == 0
    assert "sentriqon-setup 0.1.0" in capsys.readouterr().out


def test_setup_version_long(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("sys.argv", ["sentriqon-setup", "--version"])
    with pytest.raises(SystemExit) as exc:
        setup.main()
    assert exc.value.code == 0
    assert "sentriqon-setup 0.1.0" in capsys.readouterr().out


def test_server_version_short(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("sys.argv", ["sentriqon-mcp", "-v"])
    assert server.main() == 0
    assert "sentriqon-mcp 0.1.0" in capsys.readouterr().out


def test_server_version_long(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("sys.argv", ["sentriqon-mcp", "--version"])
    assert server.main() == 0
    assert "sentriqon-mcp 0.1.0" in capsys.readouterr().out


def test_update_runs_on_configured_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    config_dir = tmp_path / "config"
    db_path = tmp_path / "data" / "sentriqon.db"
    artifacts_dir = tmp_path / "artifacts"

    monkeypatch.setattr(setup, "CONFIG_DIR", config_dir)
    monkeypatch.setattr(setup, "CONFIG_FILE", config_dir / ".env")
    monkeypatch.setattr(setup, "DEFAULT_DB", db_path)
    monkeypatch.setattr(setup, "DEFAULT_ARTIFACTS", artifacts_dir)
    monkeypatch.setattr(config_mod, "CONFIG_FILE", config_dir / ".env")
    config_mod._read_config_file.cache_clear()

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

    config_mod._read_config_file.cache_clear()
    monkeypatch.setattr("sys.argv", ["sentriqon-update"])
    assert update.main() == 0
    out = capsys.readouterr().out
    assert "database updated" in out
    assert "0.1.0" in out
