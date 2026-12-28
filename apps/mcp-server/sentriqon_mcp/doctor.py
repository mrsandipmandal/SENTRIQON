"""Check a local Sentriqon install and print what to fix."""

from __future__ import annotations

import argparse
import os
import shutil
import stat
import sys
from pathlib import Path

try:
    import sentriqon_api  # noqa: F401
except ModuleNotFoundError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "api"))

from sentriqon_api import config as config_mod  # noqa: E402
from sentriqon_api.config import load_settings  # noqa: E402
from sentriqon_api.db.migrate import revision_info  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sentriqon doctor", description="Check the local Sentriqon setup"
    )
    parser.parse_args(argv)

    failures = 0

    def ok(message: str) -> None:
        print(f"ok:   {message}")

    def warn(message: str) -> None:
        print(f"warn: {message}")

    def fail(message: str) -> None:
        nonlocal failures
        failures += 1
        print(f"fail: {message}")

    config_file = config_mod.CONFIG_FILE
    if config_file.is_file():
        mode = config_file.stat().st_mode & 0o777
        if mode & (stat.S_IRWXG | stat.S_IRWXO):
            fail(f"config file {config_file} is too open (mode {mode:o}); run chmod 600")
        else:
            ok(f"config file: {config_file}")
    else:
        warn(f"config file missing: {config_file}; run sentriqon setup")

    settings = load_settings()
    try:
        current, head = revision_info(settings.database_url)
    except Exception as exc:  # noqa: BLE001 - doctor reports any connection failure
        fail(f"database unreachable: {type(exc).__name__}: {exc}")
    else:
        if current is None:
            fail("database has no migrations; run sentriqon setup or sentriqon update")
        elif current != head:
            fail(f"database has pending migrations ({current} -> {head}); run sentriqon update")
        else:
            ok(f"database schema is current ({current})")

    artifacts = Path(settings.artifacts_dir).expanduser()
    try:
        artifacts.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        fail(f"artifact dir cannot be created: {artifacts} ({exc})")
    else:
        if os.access(artifacts, os.W_OK):
            ok(f"artifact dir is writable: {artifacts}")
        else:
            fail(f"artifact dir is not writable: {artifacts}")

    if settings.tools_dir:
        tools_dir = Path(settings.tools_dir).expanduser()
        if tools_dir.is_dir():
            ok(f"tools dir: {tools_dir}")
        else:
            warn(f"tools dir does not exist: {tools_dir}; run sentriqon setup install tools")
    else:
        warn("SENTRIQON_TOOLS_DIR is not set; scanner binaries resolve from PATH only")

    if sys.platform.startswith("linux"):
        for helper in ("bwrap", "systemd-run"):
            if shutil.which(helper):
                ok(f"sandbox helper found: {helper}")
            else:
                warn(f"sandbox helper missing: {helper}; binary tool scans need it")
    else:
        warn("scanner tools and the sandbox are Linux-only; use WSL2 or a Linux VM")

    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
