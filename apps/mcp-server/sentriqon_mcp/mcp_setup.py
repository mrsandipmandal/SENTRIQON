"""Cross-platform MCP client registration for Sentriqon.

Detects popular MCP clients on Windows, macOS and Linux, lets the user pick
which clients to register, backs up each config file, merges a ``sentriqon``
server entry (keeping other servers), and verifies the ``sentriqon mcp``
stdio server answers ``initialize``.

Run: ``sentriqon mcp setup``
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TextIO

import yaml

APP_NAME = "sentriqon"
SERVER_ENTRY = APP_NAME
SERVER_ARGS = ("mcp",)
OS_NAMES = ("linux", "darwin", "win32")


class ConfigError(RuntimeError):
    """Raised when an existing client config cannot be parsed."""


@dataclass(frozen=True)
class ClientSpec:
    id: str
    name: str
    fmt: str
    paths: Mapping[str, tuple[str, ...]]


@dataclass
class DetectedClient:
    spec: ClientSpec
    path: Path | None
    installed: bool
    already_added: bool


# Path templates use: {home}, {config} (Linux ~/.config), {lib} (macOS
# Application Support), {appdata} (Windows %APPDATA%). A "*" segment is
# glob-expanded so multi-product folders (JetBrains IDEs) are found.
CLIENTS: tuple[ClientSpec, ...] = (
    ClientSpec(
        "claude-desktop",
        "Claude Desktop",
        "mcp_servers",
        {
            "linux": ("{config}/Claude/claude_desktop_config.json",),
            "darwin": ("{lib}/Claude/claude_desktop_config.json",),
            "win32": ("{appdata}/Claude/claude_desktop_config.json",),
        },
    ),
    ClientSpec(
        "claude-code",
        "Claude Code",
        "mcp_servers",
        {os_name: ("{home}/.claude.json",) for os_name in OS_NAMES},
    ),
    ClientSpec(
        "cursor",
        "Cursor",
        "mcp_servers",
        {os_name: ("{home}/.cursor/mcp.json",) for os_name in OS_NAMES},
    ),
    ClientSpec(
        "vscode",
        "VS Code",
        "vscode_servers",
        {
            "linux": ("{config}/Code/User/mcp.json",),
            "darwin": ("{lib}/Code/User/mcp.json",),
            "win32": ("{appdata}/Code/User/mcp.json",),
        },
    ),
    ClientSpec(
        "vscode-insiders",
        "VS Code Insiders",
        "vscode_servers",
        {
            "linux": ("{config}/Code - Insiders/User/mcp.json",),
            "darwin": ("{lib}/Code - Insiders/User/mcp.json",),
            "win32": ("{appdata}/Code - Insiders/User/mcp.json",),
        },
    ),
    ClientSpec(
        "windsurf",
        "Windsurf / Devin Desktop",
        "mcp_servers",
        {
            "linux": (
                "{config}/devin/mcp_config.json",
                "{home}/.codeium/windsurf/mcp_config.json",
            ),
            "darwin": (
                "{config}/devin/mcp_config.json",
                "{home}/.codeium/windsurf/mcp_config.json",
            ),
            "win32": (
                "{appdata}/devin/mcp_config.json",
                "{home}/.codeium/windsurf/mcp_config.json",
            ),
        },
    ),
    ClientSpec(
        "cline",
        "Cline",
        "mcp_servers",
        {os_name: ("{home}/.cline/mcp.json",) for os_name in OS_NAMES},
    ),
    ClientSpec(
        "roo-code",
        "Roo Code",
        "mcp_servers",
        {
            "linux": (
                "{config}/Code/User/globalStorage/rooveterinaryinc.roo-cline/"
                "settings/cline_mcp_settings.json",
            ),
            "darwin": (
                "{lib}/Code/User/globalStorage/rooveterinaryinc.roo-cline/"
                "settings/cline_mcp_settings.json",
            ),
            "win32": (
                "{appdata}/Code/User/globalStorage/rooveterinaryinc.roo-cline/"
                "settings/cline_mcp_settings.json",
            ),
        },
    ),
    ClientSpec(
        "continue",
        "Continue.dev",
        "continue_yaml",
        {os_name: ("{home}/.continue/config.yaml",) for os_name in OS_NAMES},
    ),
    ClientSpec(
        "zed",
        "Zed",
        "zed_context_servers",
        {
            "linux": ("{config}/zed/settings.json",),
            "darwin": ("{home}/.config/zed/settings.json",),
            "win32": ("{appdata}/Zed/settings.json",),
        },
    ),
    ClientSpec(
        "jetbrains",
        "JetBrains IDEs",
        "servers_plain",
        {
            "linux": ("{config}/JetBrains/*/mcp.json",),
            "darwin": ("{lib}/JetBrains/*/mcp.json",),
            "win32": ("{appdata}/JetBrains/*/mcp.json",),
        },
    ),
    ClientSpec(
        "gemini-cli",
        "Gemini CLI",
        "mcp_servers",
        {os_name: ("{home}/.gemini/settings.json",) for os_name in OS_NAMES},
    ),
    ClientSpec(
        "codex",
        "Codex CLI",
        "codex_toml",
        {os_name: ("{home}/.codex/config.toml",) for os_name in OS_NAMES},
    ),
    ClientSpec(
        "copilot-cli",
        "GitHub Copilot CLI",
        "mcp_servers",
        {os_name: ("{home}/.copilot/mcp-config.json",) for os_name in OS_NAMES},
    ),
    ClientSpec(
        "opencode",
        "OpenCode",
        "opencode_json",
        {os_name: ("{config}/opencode/opencode.json",) for os_name in OS_NAMES},
    ),
    ClientSpec(
        "goose",
        "Goose",
        "goose_yaml",
        {
            "linux": ("{config}/goose/config.yaml",),
            "darwin": ("{config}/goose/config.yaml",),
            "win32": ("{appdata}/Block/goose/config/config.yaml",),
        },
    ),
)


def detect_os() -> str:
    """Return ``linux``, ``darwin`` or ``win32`` for the running host."""
    if sys.platform.startswith("win"):
        return "win32"
    if sys.platform == "darwin":
        return "darwin"
    return "linux"


def os_bases(os_name: str, env: Mapping[str, str], home: Path) -> dict[str, str]:
    if os_name == "win32":
        appdata = env.get("APPDATA") or str(home / "AppData" / "Roaming")
        return {
            "home": str(home),
            "appdata": appdata,
            "config": appdata,
            "lib": appdata,
        }
    if os_name == "darwin":
        lib = str(home / "Library" / "Application Support")
        return {
            "home": str(home),
            "lib": lib,
            "config": str(home / ".config"),
            "appdata": lib,
        }
    config = env.get("XDG_CONFIG_HOME") or str(home / ".config")
    return {
        "home": str(home),
        "config": config,
        "appdata": config,
        "lib": config,
    }


def candidate_paths(
    spec: ClientSpec, os_name: str, env: Mapping[str, str], home: Path
) -> list[Path]:
    bases = os_bases(os_name, env, home)
    result: list[Path] = []
    for template in spec.paths.get(os_name, ()):
        expanded = template.format(**bases)
        if "*" in expanded:
            result.extend(sorted(Path(item) for item in glob.glob(expanded)))
        else:
            result.append(Path(expanded))
    return result


def config_path_for(
    spec: ClientSpec, os_name: str, env: Mapping[str, str], home: Path
) -> Path | None:
    for path in candidate_paths(spec, os_name, env, home):
        if path.is_file():
            return path
    return None


def _json_present(fmt: str, text: str, name: str) -> bool:
    if not text.strip():
        return False
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError("config root must be a JSON object")
    key = _json_key(fmt)
    section = data.get(key)
    return isinstance(section, dict) and name in section


def _toml_present(text: str, name: str) -> bool:
    if not text.strip():
        return False
    import tomllib

    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"invalid TOML: {exc}") from exc
    section = data.get("mcp_servers")
    return isinstance(section, dict) and name in section


def _yaml_present(text: str, key: str, name: str) -> bool:
    if not text.strip():
        return False
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid YAML: {exc}") from exc
    if data is None:
        return False
    if not isinstance(data, dict):
        raise ConfigError("config root must be a YAML mapping")
    section = data.get(key)
    return isinstance(section, dict) and name in section


def is_added(fmt: str, text: str, name: str = SERVER_ENTRY) -> bool:
    """Return True when ``name`` is already registered in config text."""
    if fmt in {
        "mcp_servers",
        "vscode_servers",
        "servers_plain",
        "zed_context_servers",
        "opencode_json",
    }:
        return _json_present(fmt, text, name)
    if fmt == "codex_toml":
        return _toml_present(text, name)
    if fmt == "continue_yaml":
        return _yaml_present(text, "mcpServers", name)
    if fmt == "goose_yaml":
        return _yaml_present(text, "extensions", name)
    raise ConfigError(f"unknown config format: {fmt}")


def _json_key(fmt: str) -> str:
    if fmt == "mcp_servers":
        return "mcpServers"
    if fmt in {"vscode_servers", "servers_plain"}:
        return "servers"
    if fmt == "zed_context_servers":
        return "context_servers"
    if fmt == "opencode_json":
        return "mcp"
    raise ConfigError(f"unknown JSON config format: {fmt}")


def server_entry(fmt: str, command: str) -> dict[str, Any]:
    """Build the per-format server entry for the sentriqon MCP server."""
    args = list(SERVER_ARGS)
    if fmt == "mcp_servers":
        return {"command": command, "args": args}
    if fmt == "vscode_servers":
        return {"type": "stdio", "command": command, "args": args}
    if fmt == "servers_plain":
        return {"command": command, "args": args}
    if fmt == "zed_context_servers":
        return {"command": {"path": command, "args": args}}
    if fmt == "opencode_json":
        return {"type": "local", "command": [command, *args], "enabled": True}
    if fmt == "codex_toml":
        return {"command": command, "args": args}
    if fmt == "continue_yaml":
        return {"command": command, "args": args}
    if fmt == "goose_yaml":
        return {
            "enabled": True,
            "type": "stdio",
            "name": SERVER_ENTRY,
            "cmd": command,
            "args": args,
        }
    raise ConfigError(f"unknown config format: {fmt}")


def _merge_json(fmt: str, text: str, name: str, command: str) -> str:
    data: dict[str, Any] = {}
    if text.strip():
        try:
            loaded = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ConfigError(f"invalid JSON: {exc}") from exc
        if not isinstance(loaded, dict):
            raise ConfigError("config root must be a JSON object")
        data = loaded
    key = _json_key(fmt)
    section = data.get(key)
    if not isinstance(section, dict):
        section = {}
        data[key] = section
    section[name] = server_entry(fmt, command)
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def _merge_toml(text: str, name: str, command: str) -> str:
    # Validate the existing file first.
    if text.strip():
        import tomllib

        try:
            tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            raise ConfigError(f"invalid TOML: {exc}") from exc
    header = f"[mcp_servers.{name}]"
    quoted_header = f'[mcp_servers."{name}"]'
    args = json.dumps(list(SERVER_ARGS))
    section = f"{header}\ncommand = {json.dumps(command)}\nargs = {args}\n"
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    replaced = False
    skipping = False
    for line in lines:
        stripped = line.strip()
        if stripped in {header, quoted_header}:
            out.append(section)
            replaced = True
            skipping = True
            continue
        if skipping:
            if stripped.startswith("["):
                skipping = False
            else:
                continue
        out.append(line)
    if not replaced:
        if out and not out[-1].endswith("\n"):
            out[-1] = out[-1] + "\n"
        if out and out[-1].strip():
            out.append("\n")
        out.append(section)
    return "".join(out)


def _merge_yaml(fmt: str, text: str, name: str, command: str) -> str:
    data: dict[str, Any] = {}
    if text.strip():
        try:
            loaded = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise ConfigError(f"invalid YAML: {exc}") from exc
        if loaded is not None:
            if not isinstance(loaded, dict):
                raise ConfigError("config root must be a YAML mapping")
            data = loaded
    key = "mcpServers" if fmt == "continue_yaml" else "extensions"
    section = data.get(key)
    if not isinstance(section, dict):
        section = {}
        data[key] = section
    section[name] = server_entry(fmt, command)
    return yaml.safe_dump(data, sort_keys=False, allow_unicode=True)


def merge_config(fmt: str, text: str, command: str, name: str = SERVER_ENTRY) -> str:
    """Return config text with the sentriqon entry added/replaced."""
    if fmt in {
        "mcp_servers",
        "vscode_servers",
        "servers_plain",
        "zed_context_servers",
        "opencode_json",
    }:
        return _merge_json(fmt, text, name, command)
    if fmt == "codex_toml":
        return _merge_toml(text, name, command)
    if fmt in {"continue_yaml", "goose_yaml"}:
        return _merge_yaml(fmt, text, name, command)
    raise ConfigError(f"unknown config format: {fmt}")


def detect_clients(
    os_name: str,
    env: Mapping[str, str],
    home: Path,
) -> list[DetectedClient]:
    """Detect installed clients and whether sentriqon is already registered."""
    result: list[DetectedClient] = []
    for spec in CLIENTS:
        paths = [p for p in candidate_paths(spec, os_name, env, home) if p.is_file()]
        if not paths:
            result.append(
                DetectedClient(spec=spec, path=None, installed=False, already_added=False)
            )
            continue
        # JetBrains can have several IDE folders; list the first as primary.
        for path in paths:
            try:
                added = is_added(spec.fmt, path.read_text(encoding="utf-8"))
            except (OSError, ConfigError):
                added = False
            result.append(DetectedClient(spec=spec, path=path, installed=True, already_added=added))
    return result


def install_client(client: DetectedClient, command: str, name: str = SERVER_ENTRY) -> Path:
    """Back up and atomically write the merged config for one client."""
    if client.path is None:
        raise ConfigError(f"no config path for {client.spec.name}")
    path = client.path
    path.parent.mkdir(parents=True, exist_ok=True)
    original = path.read_text(encoding="utf-8") if path.is_file() else ""
    merged = merge_config(client.spec.fmt, original, command, name)
    if path.is_file():
        shutil.copy2(path, path.with_name(path.name + ".bak"))
    else:
        # No original file: create empty backup? No; just write.
        pass
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(merged, encoding="utf-8")
    os.replace(tmp, path)
    return path


def resolve_server_command() -> str:
    """Return an absolute ``sentriqon`` command path when possible."""
    found = shutil.which("sentriqon")
    if found:
        return found
    bindir = Path(sys.executable).parent
    candidates = (
        bindir / "sentriqon",
        bindir / "sentriqon.exe",
        bindir / "sentriqon.cmd",
        bindir / "sentriqon.bat",
        bindir / "sentriqon-script.py",
    )
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    return "sentriqon"


def verify_server(command: str, timeout: float = 10.0) -> bool:
    """Spawn the server and check that it answers ``initialize``."""
    request = (
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "sentriqon mcp setup", "version": "1"},
                },
            }
        )
        + "\n"
    )
    try:
        proc = subprocess.run(  # noqa: S603
            [command, *SERVER_ARGS],
            input=request,
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    first = proc.stdout.splitlines()[0] if proc.stdout.splitlines() else ""
    try:
        response = json.loads(first)
    except json.JSONDecodeError:
        return False
    result = response.get("result")
    return isinstance(result, dict) and isinstance(result.get("serverInfo"), dict)


def _toggle_numbered(
    clients: list[DetectedClient],
    selected: set[int],
    input_fn: Any,
    out: TextIO,
) -> set[int] | None:
    while True:
        out.write("Detected MCP clients:\n")
        for index, client in enumerate(clients, start=1):
            mark = "x" if (index - 1) in selected else " "
            status = "already added" if client.already_added else client.spec.fmt
            out.write(f"  [{mark}] {index}. {client.spec.name} — {client.path} ({status})\n")
        out.write(
            "Toggle numbers (comma separated), Enter to save, 'all' to select all, 'q' to cancel: "
        )
        out.flush()
        raw = input_fn()
        text = raw.strip().lower()
        if text == "q":
            return None
        if text == "":
            return selected
        if text == "all":
            selected = set(range(len(clients)))
            continue
        chosen: set[int] = set()
        invalid = False
        for part in text.split(","):
            part = part.strip()
            if not part:
                continue
            if not part.isdigit():
                invalid = True
                break
            num = int(part)
            if num < 1 or num > len(clients):
                invalid = True
                break
            chosen.add(num - 1)
        if invalid:
            out.write("Invalid selection. Try again.\n")
            continue
        for idx in chosen:
            selected ^= {idx}


def _arrow_menu_posix(
    clients: list[DetectedClient], selected: set[int], out: TextIO
) -> set[int] | None:
    import termios
    import tty

    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    cursor = 0
    try:
        tty.setcbreak(fd)
        out.write("Use ↑/↓ to move, Space to toggle, Enter to save, q to cancel.\n")
        lines_drawn = 0
        while True:
            if lines_drawn:
                out.write(f"\x1b[{lines_drawn}A\r\x1b[J")
            for index, client in enumerate(clients):
                current = ">" if index == cursor else " "
                mark = "x" if index in selected else " "
                status = "already added" if client.already_added else client.spec.fmt
                out.write(f"{current} [{mark}] {client.spec.name} — {client.path} ({status})\n")
            out.flush()
            lines_drawn = len(clients)
            ch = sys.stdin.read(1)
            if ch == "\x1b":
                seq = sys.stdin.read(2)
                if seq == "[A":
                    cursor = (cursor - 1) % len(clients)
                elif seq == "[B":
                    cursor = (cursor + 1) % len(clients)
            elif ch == " ":
                selected ^= {cursor}
            elif ch in ("\r", "\n"):
                out.write("\n")
                return selected
            elif ch.lower() == "q":
                out.write("\n")
                return None
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def _arrow_menu_windows(
    clients: list[DetectedClient], selected: set[int], out: TextIO
) -> set[int] | None:
    import msvcrt

    cursor = 0
    out.write("Use Up/Down to move, Space to toggle, Enter to save, q to cancel.\n")
    lines_drawn = 0
    while True:
        if lines_drawn:
            out.write(f"\x1b[{lines_drawn}A\r\x1b[J")
        for index, client in enumerate(clients):
            current = ">" if index == cursor else " "
            mark = "x" if index in selected else " "
            status = "already added" if client.already_added else client.spec.fmt
            out.write(f"{current} [{mark}] {client.spec.name} — {client.path} ({status})\n")
        out.flush()
        lines_drawn = len(clients)
        ch = msvcrt.getwch()
        if ch in ("\x00", "\xe0"):
            second = msvcrt.getwch()
            if second == "H":
                cursor = (cursor - 1) % len(clients)
            elif second == "P":
                cursor = (cursor + 1) % len(clients)
        elif ch == " ":
            selected ^= {cursor}
        elif ch in ("\r", "\n"):
            out.write("\n")
            return selected
        elif ch.lower() == "q":
            out.write("\n")
            return None


def interactive_select(
    clients: list[DetectedClient],
    *,
    input_fn: Any = input,
    out: TextIO = sys.stdout,
    interactive: bool | None = None,
) -> list[DetectedClient] | None:
    """Let the user pick clients. Returns None on cancel."""
    if not clients:
        return []
    selected = {i for i, c in enumerate(clients) if not c.already_added}
    if interactive is None:
        interactive = sys.stdin.isatty() and out.isatty()
    if interactive:
        arrow_ok = False
        chosen: set[int] | None = None
        try:
            if os.name == "nt":
                chosen = _arrow_menu_windows(clients, set(selected), out)
            else:
                chosen = _arrow_menu_posix(clients, set(selected), out)
            arrow_ok = True
        except Exception:  # noqa: BLE001 - fall back to numbered menu on any TTY issue
            arrow_ok = False
        if arrow_ok:
            if chosen is None:
                return None
            return [clients[i] for i in sorted(chosen)]
    chosen = _toggle_numbered(clients, set(selected), input_fn, out)
    if chosen is None:
        return None
    return [clients[i] for i in sorted(chosen)]


def run_setup(
    *,
    os_name: str | None = None,
    env: Mapping[str, str] | None = None,
    home: Path | None = None,
    command: str | None = None,
    yes: bool = False,
    dry_run: bool = False,
    do_verify: bool = True,
    input_fn: Any = input,
    out: TextIO = sys.stdout,
    interactive: bool | None = None,
) -> int:
    os_name = os_name or detect_os()
    env = dict(os.environ) if env is None else env
    home = Path.home() if home is None else home
    command = command or resolve_server_command()
    detected = detect_clients(os_name, env, home)
    installed = [c for c in detected if c.installed]

    if not installed:
        out.write("No installed MCP client config was found.\n")
        out.write("Add this to your MCP client config manually:\n")
        out.write(
            json.dumps(
                {"mcpServers": {SERVER_ENTRY: {"command": command, "args": list(SERVER_ARGS)}}},
                indent=2,
            )
            + "\n"
        )
        return 0

    if yes or (interactive is None and not sys.stdin.isatty()):
        selected: list[DetectedClient] | None = [c for c in installed if not c.already_added]
        if not selected:
            selected = installed
    else:
        selected = interactive_select(
            installed, input_fn=input_fn, out=out, interactive=interactive
        )
    if selected is None:
        out.write("Cancelled. No changes written.\n")
        return 0
    if not selected:
        out.write("Nothing selected. No changes written.\n")
        return 0

    if dry_run:
        for client in selected:
            entry = server_entry(client.spec.fmt, command)
            out.write(f"[dry-run] {client.spec.name}: {client.path}\n")
            out.write(
                "  would add: " + json.dumps({SERVER_ENTRY: entry}, ensure_ascii=False) + "\n"
            )
        return 0

    failures = 0
    for client in selected:
        try:
            written = install_client(client, command)
        except (OSError, ConfigError) as exc:
            failures += 1
            out.write(f"ERROR {client.spec.name}: {exc}\n")
            continue
        out.write(f"Saved {client.spec.name}: {written}\n")
        if client.path is not None and client.path.with_name(client.path.name + ".bak").is_file():
            out.write(f"  backup: {client.path.name}.bak\n")

    if failures:
        out.write(f"{failures} client config(s) failed.\n")
        return 1

    if do_verify:
        if verify_server(command):
            out.write(f"Verified: {command} answered initialize.\n")
        else:
            out.write(
                f"WARNING: could not verify {command} (start it once with "
                "`sentriqon mcp -v` to check the install).\n"
            )
    return 0


def main(argv: list[str] | None = None) -> int:
    from . import __version__

    parser = argparse.ArgumentParser(
        prog="sentriqon mcp setup",
        description="Register the Sentriqon MCP server in installed MCP clients.",
    )
    parser.add_argument(
        "-v", "--version", action="version", version=f"sentriqon mcp setup {__version__}"
    )
    parser.add_argument(
        "--yes", action="store_true", help="Non-interactive: save all detected clients."
    )
    parser.add_argument("--dry-run", action="store_true", help="Show what would be written.")
    parser.add_argument("--no-verify", action="store_true", help="Skip the initialize check.")
    parser.add_argument("--command", default=None, help="Override the sentriqon command path.")
    parser.add_argument(
        "--os",
        dest="os_name",
        choices=OS_NAMES,
        default=None,
        help="Override OS detection (for tests/debugging).",
    )
    parser.add_argument("--list", action="store_true", help="List detected clients and exit.")
    args = parser.parse_args(argv)

    if args.list:
        os_name = args.os_name or detect_os()
        env = dict(os.environ)
        home = Path.home()
        for client in detect_clients(os_name, env, home):
            if not client.installed:
                continue
            status = "already added" if client.already_added else client.spec.fmt
            print(f"{client.spec.name}: {client.path} ({status})")
        return 0

    return run_setup(
        os_name=args.os_name,
        command=args.command,
        yes=args.yes or not sys.stdin.isatty(),
        dry_run=args.dry_run,
        do_verify=not args.no_verify,
        out=sys.stdout,
    )


if __name__ == "__main__":
    raise SystemExit(main())
