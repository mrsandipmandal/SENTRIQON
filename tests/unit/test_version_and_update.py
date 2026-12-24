"""Tests for version flags and the update command."""

from __future__ import annotations

from pathlib import Path

import pytest
from sentriqon_mcp import cli, install_tools, server, setup, update

from sentriqon_api import config as config_mod


def test_setup_version_short(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as exc:
        setup.main(["-v"])
    assert exc.value.code == 0
    assert "sentriqon setup 0.1.1" in capsys.readouterr().out


def test_setup_version_long(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as exc:
        setup.main(["--version"])
    assert exc.value.code == 0
    assert "sentriqon setup 0.1.1" in capsys.readouterr().out


def test_server_version_short(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert server.main(["-v"]) == 0
    assert "sentriqon mcp 0.1.1" in capsys.readouterr().out


def test_server_version_long(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert server.main(["--version"]) == 0
    assert "sentriqon mcp 0.1.1" in capsys.readouterr().out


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
    assert (
        setup.main(
            [
                "--tenant",
                "Acme",
                "--slug",
                "acme",
                "--email",
                "admin@acme.test",
                "--name",
                "Acme Admin",
            ]
        )
        == 0
    )

    assert update.main() == 0
    out = capsys.readouterr().out
    assert "database updated" in out
    assert "0.1.1" in out


def test_setup_dispatches_install_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []

    def fake_main(argv: list[str] | None = None) -> int:
        seen.append(list(argv or []))
        return 0

    monkeypatch.setattr(install_tools, "main", fake_main)
    assert cli.main(["setup", "install", "tools", "--tool", "ffuf"]) == 0
    assert seen == [["--tool", "ffuf"]]
