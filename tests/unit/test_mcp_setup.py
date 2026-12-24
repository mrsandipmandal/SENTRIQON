"""Tests for the cross-platform sentriqon mcp setup command."""

from __future__ import annotations

import io
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml
from sentriqon_mcp import mcp_setup


def _client(client_id: str) -> mcp_setup.ClientSpec:
    return next(spec for spec in mcp_setup.CLIENTS if spec.id == client_id)


def test_registry_has_paths_for_all_three_os() -> None:
    assert len(mcp_setup.CLIENTS) >= 12
    for spec in mcp_setup.CLIENTS:
        for os_name in mcp_setup.OS_NAMES:
            assert spec.paths.get(os_name), f"{spec.id} has no {os_name} path"


def test_detect_os_values() -> None:
    assert mcp_setup.detect_os() in mcp_setup.OS_NAMES


def test_windows_paths_use_appdata(tmp_path: Path) -> None:
    home = tmp_path / "home"
    appdata = tmp_path / "AppData" / "Roaming"
    env = {"APPDATA": str(appdata)}
    claude = config = appdata / "Claude" / "claude_desktop_config.json"
    claude.parent.mkdir(parents=True)
    claude.write_text("{}", encoding="utf-8")
    assert mcp_setup.config_path_for(_client("claude-desktop"), "win32", env, home) == config
    home.mkdir(parents=True)
    (home / ".claude.json").write_text("{}", encoding="utf-8")
    assert (
        mcp_setup.config_path_for(_client("claude-code"), "win32", env, home)
        == home / ".claude.json"
    )


def test_macos_paths_use_application_support(tmp_path: Path) -> None:
    home = tmp_path / "home"
    path = home / "Library" / "Application Support" / "Code" / "User" / "mcp.json"
    path.parent.mkdir(parents=True)
    path.write_text("{}", encoding="utf-8")
    assert mcp_setup.config_path_for(_client("vscode"), "darwin", {}, home) == path


def test_linux_respects_xdg_config_home(tmp_path: Path) -> None:
    home = tmp_path / "home"
    xdg = tmp_path / "xdg"
    path = xdg / "Code" / "User" / "mcp.json"
    path.parent.mkdir(parents=True)
    path.write_text("{}", encoding="utf-8")
    env = {"XDG_CONFIG_HOME": str(xdg)}
    assert mcp_setup.config_path_for(_client("vscode"), "linux", env, home) == path


def test_merge_mcp_servers_keeps_other_servers() -> None:
    original = json.dumps({"mcpServers": {"other": {"command": "other-mcp"}}})
    merged = mcp_setup.merge_config("mcp_servers", original, "/bin/sentriqon")
    data = json.loads(merged)
    assert data["mcpServers"]["other"] == {"command": "other-mcp"}
    assert data["mcpServers"]["sentriqon"] == {
        "command": "/bin/sentriqon",
        "args": ["mcp"],
    }


def test_merge_vscode_servers_uses_type_stdio() -> None:
    merged = mcp_setup.merge_config("vscode_servers", "{}", "/bin/sentriqon")
    entry = json.loads(merged)["servers"]["sentriqon"]
    assert entry == {"type": "stdio", "command": "/bin/sentriqon", "args": ["mcp"]}


def test_merge_zed_and_opencode_formats() -> None:
    zed = json.loads(mcp_setup.merge_config("zed_context_servers", "", "/bin/sentriqon"))
    assert zed["context_servers"]["sentriqon"] == {
        "command": {"path": "/bin/sentriqon", "args": ["mcp"]}
    }
    oc = json.loads(mcp_setup.merge_config("opencode_json", "", "/bin/sentriqon"))
    assert oc["mcp"]["sentriqon"] == {
        "type": "local",
        "command": ["/bin/sentriqon", "mcp"],
        "enabled": True,
    }


def test_merge_toml_append_and_replace() -> None:
    existing = 'model = "x"\n\n[mcp_servers.other]\ncommand = "other"\n'
    appended = mcp_setup.merge_config("codex_toml", existing, "/bin/sentriqon")
    assert "[mcp_servers.other]" in appended
    assert "[mcp_servers.sentriqon]" in appended
    assert 'command = "/bin/sentriqon"' in appended
    assert 'args = ["mcp"]' in appended

    replaced = mcp_setup.merge_config("codex_toml", appended, "/new/path/sentriqon.exe")
    assert replaced.count("[mcp_servers.sentriqon]") == 1
    assert 'command = "/new/path/sentriqon.exe"' in replaced
    assert "[mcp_servers.other]" in replaced
    assert mcp_setup.is_added("codex_toml", replaced)


def test_merge_yaml_continue_and_goose() -> None:
    cont = mcp_setup.merge_config(
        "continue_yaml", "name: x\nmcpServers:\n  other:\n    command: y\n", "/bin/sentriqon"
    )
    data = yaml.safe_load(cont)
    assert data["name"] == "x"
    assert data["mcpServers"]["other"] == {"command": "y"}
    assert data["mcpServers"]["sentriqon"] == {"command": "/bin/sentriqon", "args": ["mcp"]}

    goose = yaml.safe_load(mcp_setup.merge_config("goose_yaml", "", "/bin/sentriqon"))
    assert goose["extensions"]["sentriqon"]["cmd"] == "/bin/sentriqon"
    assert goose["extensions"]["sentriqon"]["args"] == ["mcp"]
    assert goose["extensions"]["sentriqon"]["enabled"] is True


def test_invalid_json_raises_config_error() -> None:
    with pytest.raises(mcp_setup.ConfigError):
        mcp_setup.merge_config("mcp_servers", "{not json", "/bin/mcp")


def test_install_client_backup_and_idempotent(tmp_path: Path) -> None:
    config = tmp_path / "home" / ".cursor" / "mcp.json"
    config.parent.mkdir(parents=True)
    config.write_text('{"mcpServers": {"other": {"command": "o"}}}', encoding="utf-8")
    client = mcp_setup.DetectedClient(_client("cursor"), config, True, False)
    mcp_setup.install_client(client, "/bin/sentriqon")
    backup = config.with_name(config.name + ".bak")
    assert backup.is_file()
    assert json.loads(backup.read_text()) == {"mcpServers": {"other": {"command": "o"}}}
    first = config.read_text()

    mcp_setup.install_client(client, "/bin/sentriqon")
    second = json.loads(config.read_text())
    assert list(second["mcpServers"]).count("sentriqon") == 1
    assert second == json.loads(first)


def test_detect_clients_marks_already_added_and_others_not(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(parents=True)
    claude = home / ".claude.json"
    claude.write_text(
        json.dumps({"mcpServers": {"sentriqon": {"command": "/bin/x", "args": []}}}),
        encoding="utf-8",
    )
    cursor = home / ".cursor" / "mcp.json"
    cursor.parent.mkdir(parents=True)
    cursor.write_text("{}", encoding="utf-8")
    detected = {c.spec.id: c for c in mcp_setup.detect_clients("linux", {}, home) if c.installed}
    assert detected["claude-code"].already_added is True
    assert detected["cursor"].already_added is False
    assert "vscode" not in detected


def test_numbered_menu_toggle_and_cancel(tmp_path: Path) -> None:
    home = tmp_path / "home"
    (home / ".cursor").mkdir(parents=True)
    (home / ".cursor" / "mcp.json").write_text("{}", encoding="utf-8")
    (home / ".gemini").mkdir(parents=True)
    (home / ".gemini" / "settings.json").write_text("{}", encoding="utf-8")
    installed = [c for c in mcp_setup.detect_clients("linux", {}, home) if c.installed]
    assert len(installed) == 2

    # Both are selected by default; toggling 1 leaves only gemini-cli.
    inputs = iter(["1", ""])
    out = io.StringIO()
    chosen = mcp_setup.interactive_select(
        installed, input_fn=lambda: next(inputs), out=out, interactive=False
    )
    assert chosen is not None
    assert [c.spec.id for c in chosen] == ["gemini-cli"]

    inputs = iter([""])
    chosen = mcp_setup.interactive_select(
        installed, input_fn=lambda: next(inputs), out=io.StringIO(), interactive=False
    )
    assert chosen is not None
    assert [c.spec.id for c in chosen] == ["cursor", "gemini-cli"]

    inputs = iter(["q"])
    assert (
        mcp_setup.interactive_select(
            installed, input_fn=lambda: next(inputs), out=io.StringIO(), interactive=False
        )
        is None
    )


def test_run_setup_yes_dry_run_and_verify(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    config = home / ".cursor" / "mcp.json"
    config.parent.mkdir(parents=True)
    config.write_text('{"mcpServers": {"other": {"command": "o"}}}', encoding="utf-8")
    monkeypatch.setattr(mcp_setup, "verify_server", lambda command: True)

    out = io.StringIO()
    rc = mcp_setup.run_setup(
        os_name="linux",
        env={},
        home=home,
        command="/bin/sentriqon",
        dry_run=True,
        out=out,
    )
    assert rc == 0
    assert "[dry-run]" in out.getvalue()
    assert "sentriqon" not in json.loads(config.read_text())["mcpServers"]

    out = io.StringIO()
    rc = mcp_setup.run_setup(
        os_name="linux",
        env={},
        home=home,
        command="/bin/sentriqon",
        yes=True,
        out=out,
    )
    assert rc == 0
    data = json.loads(config.read_text())
    assert data["mcpServers"]["other"] == {"command": "o"}
    assert data["mcpServers"]["sentriqon"]["command"] == "/bin/sentriqon"
    assert data["mcpServers"]["sentriqon"]["args"] == ["mcp"]
    assert (home / ".cursor" / "mcp.json.bak").is_file()
    assert "Verified:" in out.getvalue()


def test_run_setup_without_clients_prints_snippet(tmp_path: Path) -> None:
    out = io.StringIO()
    rc = mcp_setup.run_setup(
        os_name="linux",
        env={},
        home=tmp_path / "empty",
        command="/bin/sentriqon",
        out=out,
    )
    assert rc == 0
    assert "No installed MCP client config" in out.getvalue()
    assert '"mcpServers"' in out.getvalue()


def test_verify_server_parses_initialize(monkeypatch: pytest.MonkeyPatch) -> None:
    class Result:
        stdout = json.dumps(
            {"jsonrpc": "2.0", "id": 1, "result": {"serverInfo": {"name": "sentriqon"}}}
        )

    calls: list[list[str]] = []

    def fake_run(argv: list[str], **kwargs: Any) -> Result:
        calls.append(argv)
        return Result()

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert mcp_setup.verify_server("/bin/sentriqon") is True
    assert calls == [["/bin/sentriqon", "mcp"]]

    class BadResult:
        stdout = "not json\n"

    monkeypatch.setattr(subprocess, "run", lambda *a, **k: BadResult())
    assert mcp_setup.verify_server("/bin/sentriqon") is False

    def raise_timeout(*args: Any, **kwargs: Any) -> Any:
        raise subprocess.TimeoutExpired(cmd="sentriqon", timeout=10)

    monkeypatch.setattr(subprocess, "run", raise_timeout)
    assert mcp_setup.verify_server("/bin/sentriqon") is False


def test_resolve_server_command_prefers_which(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []

    def fake_which(name: str) -> str:
        seen.append(name)
        return "/opt/bin/sentriqon"

    monkeypatch.setattr(mcp_setup.shutil, "which", fake_which)
    assert mcp_setup.resolve_server_command() == "/opt/bin/sentriqon"
    assert seen == ["sentriqon"]


def test_main_list_and_dry_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    home = tmp_path / "home"
    config = home / ".cursor" / "mcp.json"
    config.parent.mkdir(parents=True)
    config.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(Path, "home", lambda: home)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))

    assert mcp_setup.main(["--list", "--os", "linux"]) == 0
    out = capsys.readouterr().out
    assert "Cursor:" in out
    assert "already added" not in out

    assert mcp_setup.main(["--os", "linux", "--command", "/bin/sentriqon", "--dry-run"]) == 0
    assert "[dry-run]" in capsys.readouterr().out
