"""Pinned external tool catalog (spec §9.2, §18.2, §20).

This is the single place that records which upstream binary each adapter
needs, which version the worker image must install, and which command names
are acceptable on PATH. ``health()`` reports the *installed* version found
on PATH; an adapter's ``version`` stays the pinned expected version.
Version output is tool-controlled text, so it is kept short and never goes
near a shell command.

A missing binary or a wrong-version binary is reported unavailable by
``health()`` and refused with ``AdapterUnavailable`` at run time. The scan
loop records a failed ``ToolRun``; it never crashes because a binary is
absent or wrong.

Health cost: ``health()`` runs the tool's fixed version command once,
sandboxed under ``bwrap`` with the same 1 GiB memory cap as a scan run
(10s timeout in ``_TIMEOUT_SECONDS``), except on a development host with
``SENTRIQON_SANDBOX_BINARY_TOOLS=0``. ``GET /adapters`` does not call
``health()`` at all. ``GET /plugins`` calls ``health()`` once per adapter.
When no binary is installed the lookup is a PATH scan with no subprocess.
When a binary is installed, one sandboxed version run per health check
is the price of reporting the real installed version. This is accepted;
there is no cache, because a cache would hide a tool change during a
long-running worker process. When the sandbox or the memory cap is
unavailable, the probe reports no version and the tool stays available
with its pin, exactly as a binary that prints no version; a scan run
still refuses in that state, because its execute path needs the sandbox.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from sentriqon_api.config import load_settings
from sentriqon_api.scanning.contracts import AdapterHealth, AdapterUnavailable
from sentriqon_api.scanning.sandbox import run_sandboxed

_VERSION_RE = re.compile(r"\d+(?:\.\d+){0,3}(?:[-+._A-Za-z0-9]*)?")
_TIMEOUT_SECONDS = 10


@dataclass(frozen=True)
class ToolchainTool:
    """One pinned upstream tool and its PATH command name(s)."""

    binary_names: tuple[str, ...]
    pinned_version: str
    version_args: tuple[str, ...]


#: Catalog of binary-dependent adapters. "latest" is never allowed; a new
#: version needs a code review, a parser check, and a catalog update here.
#: The dict key is the plugin_id; adapters must match it (tested).
TOOLCHAIN: dict[str, ToolchainTool] = {
    "tls": ToolchainTool(
        binary_names=("testssl.sh", "testssl"),
        pinned_version="3.2.3",
        version_args=("--version",),
    ),
    "nmap": ToolchainTool(
        binary_names=("nmap",),
        pinned_version="7.95",
        version_args=("--version",),
    ),
    "schemathesis": ToolchainTool(
        binary_names=("schemathesis", "st"),
        pinned_version="3.39.0",
        # schemathesis has no --version flag; `schemathesis run --help` prints it.
        version_args=("run", "--help"),
    ),
    "trivy": ToolchainTool(
        binary_names=("trivy",),
        pinned_version="0.58.0",
        version_args=("--version",),
    ),
    "checkov": ToolchainTool(
        binary_names=("checkov",),
        pinned_version="3.2.0",
        version_args=("--version",),
    ),
    "semgrep": ToolchainTool(
        binary_names=("semgrep",),
        pinned_version="1.80.0",
        version_args=("--version",),
    ),
    "zap": ToolchainTool(
        binary_names=("zap-baseline.py", "zap.sh"),
        pinned_version="2.15.0",
        version_args=("--version",),
    ),
    "nuclei": ToolchainTool(
        binary_names=("nuclei",),
        pinned_version="3.3.0",
        version_args=("--version",),
    ),
}


def _first_version_token(text: str) -> str | None:
    match = _VERSION_RE.search(text)
    return match.group(0)[:64] if match else None


def installed_version(binary: str, version_args: tuple[str, ...]) -> str | None:
    """Run the fixed version command on the resolved binary path, sandboxed.

    Returns the first version-looking token, or None when the command
    fails, times out, prints nothing version-like, or the sandbox or the
    memory cap refuses it. The binary and args come only from the catalog and
    from PATH resolution, never from a client or scan. The probe runs
    under ``bwrap`` with the same 1 GiB memory cap as a scan run, with
    only the binary file bound and no network; the timeout stays the
    plain ``_TIMEOUT_SECONDS`` (10s). On a development host with the
    sandbox switched off the probe runs directly with the same argv.
    A refused probe (missing ``bwrap`` or missing ``systemd-run``)
    returns None, so health reports the tool available with its pin,
    matching a binary that prints no version; the scan path still
    refuses such a state in ``execute()``.
    """
    if not Path(binary).is_file():
        return None
    try:
        result = run_sandboxed(
            [binary, *version_args],
            tool_path=Path(binary),
            timeout=_TIMEOUT_SECONDS,
            allow_unsandboxed=not load_settings().sandbox_binary_tools,
        )
    except (AdapterUnavailable, OSError, subprocess.SubprocessError):
        return None
    output = (result.stdout or "") + (result.stderr or "")
    return _first_version_token(output)


def toolchain_status(plugin_id: str) -> tuple[str | None, str | None]:
    """Return ``(binary_path, installed_version)`` for a cataloged plugin.

    One PATH lookup and at most one sandboxed version run. Unknown plugin
    ids and missing binaries return ``(None, None)`` with no run.
    """
    tool = TOOLCHAIN.get(plugin_id)
    if tool is None:
        return None, None
    binary = next((p for n in tool.binary_names if (p := shutil.which(n))), None)
    if binary is None:
        return None, None
    return binary, installed_version(binary, tool.version_args)


def binary_health(plugin_id: str, missing_detail: str) -> AdapterHealth:
    """Build AdapterHealth from PATH state and the pinned catalog version.

    Missing binary, or installed version different from the pin, is
    reported unavailable. A refused probe (no version token) still
    reports available with the pin; a scan run refuses that state.
    Detail text is for operator display only.
    """
    tool = TOOLCHAIN[plugin_id]
    binary, installed = toolchain_status(plugin_id)
    if binary is None:
        return AdapterHealth(plugin_id, False, tool.pinned_version, missing_detail)
    if installed is not None and installed != tool.pinned_version:
        return AdapterHealth(
            plugin_id,
            False,
            installed,
            f"expected {tool.pinned_version}, found {installed} ({binary})",
        )
    return AdapterHealth(plugin_id, True, installed or tool.pinned_version, binary)


def require_binary(
    plugin_id: str,
    missing_message: str,
    *,
    binary: str | None,
    installed: str | None,
) -> str:
    """Return the binary path for a scan run, or refuse the run.

    Missing binary and wrong-version binary are the same refusal:
    ``AdapterUnavailable``. Callers pass the already-resolved pair from one
    ``toolchain_status`` call, so a scan pays at most one sandboxed
    version subprocess. A binary that prints no version token is used
    as found, matching ``binary_health``.
    """
    if binary is None:
        raise AdapterUnavailable(missing_message)
    expected = TOOLCHAIN[plugin_id].pinned_version
    if installed is not None and installed != expected:
        raise AdapterUnavailable(
            f"{plugin_id} version mismatch: expected {expected}, found {installed}"
        )
    return binary
