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
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
_TIMEOUT_SECONDS = 10


@dataclass(frozen=True)
class ToolchainTool:
    """One pinned upstream tool and its PATH command name(s)."""

    binary_names: tuple[str, ...]
    pinned_version: str
    version_args: tuple[str, ...]
    #: True when the tool needs its whole install folder bound in the
    #: sandbox (Phase 3 step 4, ADR-0020): testssl.sh needs etc/ + bin/,
    #: ZAP needs its jar tree, schemathesis needs its venv, semgrep
    #: needs semgrep-core beside the entry point.
    needs_tool_dir: bool = False
    #: In-sandbox argv[0] uses this name when set (semgrep-core has no
    #: --version; the catalog probe uses -version instead, resolved
    #: through the entry-point name). Host-side the binary file is
    #: still ``binary_names[0]``.
    probe_name: str | None = None
    #: When True, the name collides with a common unrelated CLI (the Python
    #: ``httpx`` package), so only SENTRIQON_TOOLS_DIR is trusted for it; a
    #: bare PATH match is never picked as the scanner.
    tools_dir_only: bool = False


#: Catalog of binary-dependent adapters. "latest" is never allowed; a new
#: version needs a code review, a parser check, and a catalog update here.
#: The dict key is the plugin_id; adapters must match it (tested).
TOOLCHAIN: dict[str, ToolchainTool] = {
    "tls": ToolchainTool(
        binary_names=("testssl.sh", "testssl"),
        pinned_version="3.2.3",
        version_args=("--version",),
        needs_tool_dir=True,
    ),
    "nmap": ToolchainTool(
        binary_names=("nmap",),
        pinned_version="7.95",
        version_args=("--version",),
    ),
    "schemathesis": ToolchainTool(
        binary_names=("schemathesis", "st"),
        pinned_version="3.39.0",
        # `schemathesis --version` prints "schemathesis, version X.Y.Z"
        # (verified on 3.39.0; `run --help`'s first token is not a version).
        version_args=("--version",),
        needs_tool_dir=True,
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
        # semgrep-core has no --version; it prints its version on any
        # unknown flag via -version. Probe the core binary directly.
        version_args=("-version",),
        needs_tool_dir=True,
        probe_name="semgrep-core",
    ),
    "zap": ToolchainTool(
        binary_names=("zap-baseline.py", "zap.sh"),
        pinned_version="2.15.0",
        # zap.sh -version prints the ZAP version (ADR-0020). The python
        # baseline script cannot prove a version (it imports zapv2),
        # so the catalog probes zap.sh and requires the tree bind.
        version_args=("-version",),
        needs_tool_dir=True,
        probe_name="zap.sh",
    ),
    "nuclei": ToolchainTool(
        binary_names=("nuclei",),
        pinned_version="3.3.0",
        version_args=("--version",),
    ),
    "subfinder": ToolchainTool(
        binary_names=("subfinder",),
        pinned_version="2.6.6",
        version_args=("-version",),
    ),
    "httpx": ToolchainTool(
        binary_names=("httpx",),
        pinned_version="1.6.9",
        version_args=("-version",),
        tools_dir_only=True,
    ),
    "naabu": ToolchainTool(
        binary_names=("naabu",),
        pinned_version="2.3.1",
        version_args=("-version",),
    ),
    "katana": ToolchainTool(
        binary_names=("katana",),
        pinned_version="1.1.0",
        version_args=("-version",),
    ),
    "nikto": ToolchainTool(
        binary_names=("nikto.pl", "nikto"),
        pinned_version="2.5.0",
        version_args=("-Version",),
        needs_tool_dir=True,
    ),
    "whatweb": ToolchainTool(
        binary_names=("whatweb",),
        pinned_version="0.5.5",
        version_args=("--version",),
        needs_tool_dir=True,
    ),
    "ffuf": ToolchainTool(
        binary_names=("ffuf",),
        pinned_version="2.1.0",
        version_args=("-V",),
    ),
    "gobuster": ToolchainTool(
        binary_names=("gobuster",),
        # `gobuster version` prints "3.6" for the v3.6.0 release.
        pinned_version="3.6",
        version_args=("version",),
    ),
}


def _first_version_token(text: str) -> str | None:
    # Tool banners carry ANSI colour escapes (nuclei, testssl); strip
    # them first so a sequence like ESC[34m is not read as a version.
    clean = _ANSI_RE.sub("", text)
    match = _VERSION_RE.search(clean)
    return match.group(0)[:64] if match else None


def _tool_install_candidates(plugin_id: str) -> list[Path]:
    """Host paths of scan-entry candidates from SENTRIQON_TOOLS_DIR.

    ADR-0016 layout: ``<tools_dir>/<tool>/<version>/<binary>``.
    Returns the entry point (``binary_names``), never ``probe_name``:
    probe_name files (semgrep-core, zap.sh) prove a version but are
    not the scan entry. ``toolchain_status`` finds the probe beside
    the returned entry.
    """
    tools_dir = load_settings().tools_dir
    if not tools_dir:
        return []
    tool = TOOLCHAIN.get(plugin_id)
    if tool is None:
        return []
    root = Path(tools_dir).expanduser() / plugin_id / tool.pinned_version
    # Scan entry is binary_names[0]; alternates on disk are tried after.
    found: list[Path] = []
    for name in tool.binary_names:
        candidate = root / name
        if candidate.is_file():
            found.append(candidate)
    return found


def resolve_tool_binary(plugin_id: str) -> str | None:
    """Resolve a tool binary: SENTRIQON_TOOLS_DIR first, then PATH.

    Returns the host path, or None when neither has it. Version
    proof still runs through :func:`installed_version` on this path.
    """
    candidates = _tool_install_candidates(plugin_id)
    if candidates:
        return str(candidates[0])
    tool = TOOLCHAIN.get(plugin_id)
    if tool is None or tool.tools_dir_only:
        return None
    return next((p for n in tool.binary_names if (p := shutil.which(n))), None)


def tool_needs_dir(plugin_id: str) -> bool:
    tool = TOOLCHAIN.get(plugin_id)
    return bool(tool and tool.needs_tool_dir)


def installed_version(
    binary: str, version_args: tuple[str, ...], *, needs_tool_dir: bool = False
) -> str | None:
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
    tool_dir = needs_tool_dir or _looks_multi_file(binary)
    try:
        result = run_sandboxed(
            [binary, *version_args],
            tool_path=Path(binary),
            timeout=_TIMEOUT_SECONDS,
            allow_unsandboxed=not load_settings().sandbox_binary_tools,
            tool_dir=tool_dir,
        )
    except (AdapterUnavailable, OSError, subprocess.SubprocessError):
        return None
    output = (result.stdout or "") + (result.stderr or "")
    return _first_version_token(output)


def _looks_multi_file(binary: str) -> bool:
    """True when the binary lives in an install folder with siblings.

    A version probe for a script tool (testssl.sh, zap.sh) only proves
    its version when its support tree is bound (Phase 3 step 4).
    Single-file binaries in system folders have many siblings too,
    so this heuristic is only applied to paths under a tools dir or
    a ``bin`` folder of a versioned install. The catalog flag
    ``needs_tool_dir`` is the authoritative switch; this helper only
    decides the probe bind for a resolved path.
    """
    parts = Path(binary).parts
    return "sentriqon-tools" in parts or any(p.endswith("venv") for p in parts)


def toolchain_status(plugin_id: str) -> tuple[str | None, str | None]:
    """Return ``(binary_path, installed_version)`` for a cataloged plugin.

    One tools-dir/PATH lookup and at most one sandboxed version run.
    Unknown plugin ids and missing binaries return ``(None, None)``
    with no run. For catalog tools with a ``probe_name`` the version
    probe runs on that file (semgrep-core, zap.sh); the returned
    binary is the scan entry point.
    """
    tool = TOOLCHAIN.get(plugin_id)
    if tool is None:
        return None, None
    binary = resolve_tool_binary(plugin_id)
    if binary is None:
        return None, None
    if tool.probe_name:
        probe = str(Path(binary).parent / tool.probe_name)
        if Path(probe).is_file():
            return binary, installed_version(probe, tool.version_args, needs_tool_dir=True)
    return binary, installed_version(binary, tool.version_args, needs_tool_dir=tool.needs_tool_dir)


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
