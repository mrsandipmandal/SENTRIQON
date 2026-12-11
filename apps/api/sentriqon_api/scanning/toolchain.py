"""Pinned external tool catalog (spec §9.2, §18.2, §20).

This is the single place that records which upstream binary each adapter
needs, which version the worker image must install, and which command names
are acceptable on PATH. ``health()`` on an adapter reports the *installed*
version found on PATH; the adapter's own ``version`` stays the pinned
expected version. Version output is tool-controlled text, so it is kept
short and does not go anywhere near a shell command.

A tool that is missing or reports the wrong version is simply reported
unavailable during planning and refused with ``AdapterUnavailable`` at run
time. The scan loop never crashes because a binary is absent.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass

from sentriqon_api.scanning.contracts import AdapterHealth, AdapterUnavailable

_VERSION_RE = re.compile(r"\d+(?:\.\d+){0,3}(?:[-+._A-Za-z0-9]*)?")
_TIMEOUT_SECONDS = 10


@dataclass(frozen=True)
class ToolchainTool:
    """One pinned upstream tool and its PATH command name(s)."""

    plugin_id: str
    binary_names: tuple[str, ...]
    pinned_version: str
    version_args: tuple[str, ...]


#: Catalog of binary-dependent adapters. "latest" is never allowed; a new
#: version needs a code review, a parser check, and a catalog update here.
TOOLCHAIN: dict[str, ToolchainTool] = {
    "tls": ToolchainTool(
        plugin_id="tls",
        binary_names=("testssl.sh", "testssl"),
        pinned_version="3.2.3",
        version_args=("--version",),
    ),
    "nmap": ToolchainTool(
        plugin_id="nmap",
        binary_names=("nmap",),
        pinned_version="7.95",
        version_args=("--version",),
    ),
    "schemathesis": ToolchainTool(
        plugin_id="schemathesis",
        binary_names=("schemathesis", "st"),
        pinned_version="3.39.0",
        # schemathesis has no --version flag; `schemathesis --help` prints it.
        version_args=("run", "--help"),
    ),
    "trivy": ToolchainTool(
        plugin_id="trivy",
        binary_names=("trivy",),
        pinned_version="0.58.0",
        version_args=("--version",),
    ),
    "checkov": ToolchainTool(
        plugin_id="checkov",
        binary_names=("checkov",),
        pinned_version="3.2.0",
        version_args=("--version",),
    ),
    "semgrep": ToolchainTool(
        plugin_id="semgrep",
        binary_names=("semgrep",),
        pinned_version="1.80.0",
        version_args=("--version",),
    ),
    "zap": ToolchainTool(
        plugin_id="zap",
        binary_names=("zap-baseline.py", "zap.sh"),
        pinned_version="2.15.0",
        version_args=("--version",),
    ),
    "nuclei": ToolchainTool(
        plugin_id="nuclei",
        binary_names=("nuclei",),
        pinned_version="3.3.0",
        version_args=("--version",),
    ),
}


def find_binary(names: tuple[str, ...]) -> str | None:
    """First command name found on PATH, or None."""
    return next((path for name in names if (path := shutil.which(name))), None)


def _first_version_token(text: str) -> str | None:
    match = _VERSION_RE.search(text)
    return match.group(0)[:64] if match else None


def installed_version(binary: str, version_args: tuple[str, ...]) -> str | None:
    """Run the fixed version command on the resolved binary path.

    Returns the first version-looking token, or None when the command fails,
    times out, or prints nothing version-like. The binary and args come only
    from the catalog and from PATH resolution, never from a client or scan.
    """
    try:
        result = subprocess.run(  # noqa: S603
            [binary, *version_args],
            shell=False,
            timeout=_TIMEOUT_SECONDS,
            capture_output=True,
            text=True,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    output = (result.stdout or "") + (result.stderr or "")
    return _first_version_token(output)


def toolchain_status(plugin_id: str) -> tuple[str | None, str | None]:
    """Return ``(binary_path, installed_version)`` for a cataloged plugin.

    Unknown plugin ids return ``(None, None)``: an adapter with no upstream
    binary (offline/static) is always available and never needs this check.
    """
    tool = TOOLCHAIN.get(plugin_id)
    if tool is None:
        return None, None
    binary = find_binary(tool.binary_names)
    if binary is None:
        return None, None
    return binary, installed_version(binary, tool.version_args)


def pinned_version(plugin_id: str) -> str | None:
    tool = TOOLCHAIN.get(plugin_id)
    return tool.pinned_version if tool is not None else None


def binary_health(plugin_id: str, missing_detail: str) -> AdapterHealth:
    """Build AdapterHealth from PATH state and the pinned catalog version.

    Missing binary, or installed version different from the pin, is reported
    unavailable. Detail text is for operator display only.
    """
    binary, installed = toolchain_status(plugin_id)
    expected = pinned_version(plugin_id) or "unknown"
    if binary is None:
        return AdapterHealth(plugin_id, False, expected, missing_detail)
    if installed is not None and installed != expected:
        return AdapterHealth(
            plugin_id,
            False,
            installed,
            f"expected {expected}, found {installed} ({binary})",
        )
    return AdapterHealth(plugin_id, True, installed or expected, binary)


def require_binary(
    plugin_id: str,
    missing_message: str,
    mismatch_message: str | None = None,
    binary: str | None = None,
    installed: str | None = None,
) -> str:
    """Resolve the binary path for a scan run, or refuse the run.

    Missing binary and wrong-version binary are the same refusal:
    ``AdapterUnavailable``. A binary that prints no version token is used
    as found, matching ``binary_health``; the version command is advisory
    when it cannot be read. Callers raise their own message text so the
    existing error strings stay stable.

    ``binary`` and ``installed`` may be passed by adapters that already
    resolved them (for example through their own ``_binary()`` seam in
    tests); when omitted they are looked up in the catalog.
    """
    if binary is None or installed is None:
        found_binary, found_installed = toolchain_status(plugin_id)
        if binary is None:
            binary = found_binary
        if installed is None:
            installed = found_installed
    expected = pinned_version(plugin_id)
    if binary is None:
        raise AdapterUnavailable(missing_message)
    if installed is not None and expected is not None and installed != expected:
        message = mismatch_message or (
            f"{plugin_id} version mismatch: expected {expected}, found {installed}"
        )
        raise AdapterUnavailable(message)
    return binary
