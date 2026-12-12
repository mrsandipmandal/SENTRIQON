"""Worker isolation for binary adapters (spec §9.4, ADR-0004 gap, ADR-0014).

Bounded lab slice for one worker host (this computer). Bubblewrap
(``bwrap``) is the execution boundary for external tools. The child sees
read-only ``/usr``, ``/lib``, ``/lib64``, ``/etc``; only its own binary
file at ``/opt/tools/<name>``; only the one artifact file at
``/input/<name>``; optionally one read-only directory at
``/ro/<name>``; and the run work
directory read-write at ``/work`` (its
report file). The Trivy adapter binds its database cache at
``/ro/<name>`` through an overlay (see ``build_sandbox_argv``):
the host cache stays read-only, and writes land in a per-run
upper folder outside ``/work``.

Limits for every sandboxed run:

- memory: 1 GiB, swap off, via ``systemd-run --user --scope``. A
  sandboxed run refuses with ``AdapterUnavailable`` when
  ``systemd-run`` is missing. It never runs with no memory cap. The
  development fallback below is the only path that runs without a cap,
  and the caller must opt in to it.
- time: at most 300 seconds, and at most the caller timeout (the scope
  ``max_duration_seconds``), whichever is smaller.
- workspace: the in-sandbox ``/tmp`` is a 500 MiB tmpfs. ``/work`` is a
  host bind for the single report file. While the tool runs, the host
  polls the ``/work`` size; if it passes 500 MiB the host kills the run
  at once and raises ``WorkspaceLimitExceeded``. The host also checks
  the size after a normal finish, so a fast write cannot slip past.

Linux only. When ``bwrap`` is absent the runner refuses by default; a
development fallback (``allow_unsandboxed=True``) runs the same fixed argv
directly on the host and records ``sandboxed=False``. Production callers
must leave the fallback off. Only the file-based adapters
(trivy/checkov/semgrep) run scans here; the network tools need scoped
network access and stay out of this slice. Version probes for every
binary tool (``toolchain.installed_version``) use ``run_sandboxed``
with no input file and no work directory. See ADR-0014.
"""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import NoReturn

from sentriqon_api.scanning.contracts import AdapterUnavailable

#: Hard cap on one binary-tool run, in seconds (lab slice bound).
MAX_RUN_SECONDS = 300
#: Memory cap for one sandboxed tool run: 1 GiB, no swap.
MEMORY_LIMIT_BYTES = 1024 * 1024 * 1024
#: Size cap for the in-sandbox tmpfs workspace and the report workspace.
WORKSPACE_LIMIT_BYTES = 500 * 1024 * 1024

#: How often the host checks the ``/work`` size and the run clock.
POLL_INTERVAL_SECONDS = 0.1


class MemoryCapUnavailable(AdapterUnavailable):
    """``systemd-run`` is missing, so no sandboxed run may start."""


class WorkspaceLimitExceeded(RuntimeError):
    """The tool filled ``/work`` past the 500 MiB cap; the run was killed."""


@dataclass(frozen=True)
class SandboxResult:
    returncode: int
    stdout: str
    stderr: str
    sandboxed: bool


def sandbox_available() -> bool:
    return shutil.which("bwrap") is not None


def _under(path: Path, root: Path) -> Path | None:
    try:
        return path.relative_to(root)
    except ValueError:
        return None


def build_sandbox_argv(
    argv: list[str],
    *,
    tool_path: Path,
    work_dir: Path | None = None,
    input_path: Path | None = None,
    ro_dir: Path | None = None,
    overlay_dir: Path | None = None,
    overlay_upper: Path | None = None,
    overlay_workdir: Path | None = None,
) -> list[str]:
    """Wrap a fixed adapter argv in ``bwrap``.

    Only the binary file itself binds (read-only, at
    ``/opt/tools/<name>``) and only the one artifact file binds
    (read-only, at     ``/input/<name>``). When ``work_dir`` is given, the
    whole work directory binds read-write at ``/work``: adapters write
    only their report file there, and the host reads that file back
    after the run. When ``ro_dir`` is given, that directory binds
    read-only at ``/ro/<name>`` and an argv token equal to it (or
    under it) is rewritten to the in-sandbox path. The overlay form
    below binds the same way, except writes land in the upper
    folder. Version probes pass no work directory and no input
    file. Every other argv token passes through unchanged, so
    scoped values such as hosts and ports keep their exact form.
    A token outside these binds never reaches the tool as a host
    path: the whole input directory, or a second copy of the tool
    path, is refused here instead of passing a path the sandbox
    cannot show. The returned argv is the bwrap command only;
    ``run_sandboxed`` adds the memory cap around it.

    Overlay form: BoltDB (the Trivy database) refuses a read-only
    open, so a plain read-only bind fails for the Trivy cache.
    When ``overlay_upper`` is given, the folder binds as an
    overlay at ``/ro/<name>``: lower = the host folder (never
    written), upper = ``overlay_upper`` (writes land here).
    ``overlay_upper`` is a per-run host folder outside ``/work``;
    its bytes are the tool's own writes, so the ``/work`` size
    watch does not count them (the caller deletes the folder
    after the run). ``overlay_workdir`` is the empty overlayfs
    work dir; it must be empty and on the same filesystem as the
    upper. Token rewrite is the same as for ``ro_dir``. When
    ``overlay_upper`` is given, ``ro_dir`` must be ``None``. The
    unsandboxed fallback sets neither and passes the host path
    through unchanged.
    """
    bwrap = shutil.which("bwrap")
    if bwrap is None:
        raise AdapterUnavailable("bubblewrap (bwrap) is not installed in this worker image")
    tool_path = tool_path.resolve()
    work_dir = work_dir.resolve() if work_dir is not None else None
    input_path = input_path.resolve() if input_path is not None else None
    ro_dir = ro_dir.resolve() if ro_dir is not None else None
    overlay_dir = overlay_dir.resolve() if overlay_dir is not None else None
    overlay_upper = overlay_upper.resolve() if overlay_upper is not None else None
    overlay_workdir = overlay_workdir.resolve() if overlay_workdir is not None else None
    if overlay_dir is not None:
        if overlay_upper is None or overlay_workdir is None:
            raise AdapterUnavailable("overlay bind needs overlay_upper and overlay_workdir")
        if ro_dir is not None:
            raise AdapterUnavailable("overlay bind and ro_dir are mutually exclusive")
        if work_dir is not None and _under(overlay_upper, work_dir) is not None:
            raise AdapterUnavailable(
                "overlay upper must sit outside the work dir; writes there "
                "would bypass the workspace size watch"
            )
    elif overlay_upper is not None or overlay_workdir is not None:
        raise AdapterUnavailable("overlay_upper/workdir need overlay_dir")
    rewritten: list[str] = []
    for index, token in enumerate(argv):
        resolved = Path(token).resolve()
        if index == 0 and resolved == tool_path:
            rewritten.append(f"/opt/tools/{resolved.name}")
        elif resolved == tool_path:
            raise AdapterUnavailable("tool path may appear only as argv[0] in a sandboxed run")
        elif input_path is not None and resolved == input_path:
            rewritten.append(f"/input/{resolved.name}")
        elif input_path is not None and _under(resolved, input_path.parent) is not None:
            raise AdapterUnavailable(
                "only the one artifact file may be passed to a sandboxed tool; "
                "its parent directory is not bound"
            )
        elif work_dir is not None and _under(resolved, work_dir) is not None:
            rel = resolved.relative_to(work_dir)
            rewritten.append(f"/work/{rel.as_posix()}" if rel != Path(".") else "/work")
        elif ro_dir is not None and _under(resolved, ro_dir) is not None:
            rel = resolved.relative_to(ro_dir)
            base = f"/ro/{ro_dir.name}"
            rewritten.append(base if rel == Path(".") else f"{base}/{rel.as_posix()}")
        elif overlay_dir is not None and _under(resolved, overlay_dir) is not None:
            rel = resolved.relative_to(overlay_dir)
            base = f"/ro/{overlay_dir.name}"
            rewritten.append(base if rel == Path(".") else f"{base}/{rel.as_posix()}")
        else:
            rewritten.append(token)
    binds: list[str] = [
        "--dir",
        "/opt/tools",
        "--ro-bind",
        str(tool_path),
        f"/opt/tools/{tool_path.name}",
    ]
    if input_path is not None:
        binds.extend(["--dir", "/input", "--ro-bind", str(input_path), f"/input/{input_path.name}"])
    if work_dir is not None:
        binds.extend(["--bind", str(work_dir), "/work"])
    if ro_dir is not None:
        binds.extend(["--dir", "/ro"])
        binds.extend(["--ro-bind", str(ro_dir), f"/ro/{ro_dir.name}"])
    if overlay_dir is not None:
        if overlay_upper is None or overlay_workdir is None:
            raise AdapterUnavailable("overlay bind needs overlay_upper and overlay_workdir")
        binds.extend(["--dir", "/ro"])
        binds.extend(
            [
                "--overlay-src",
                str(overlay_dir),
                "--overlay",
                str(overlay_upper),
                str(overlay_workdir),
                f"/ro/{overlay_dir.name}",
            ]
        )
    return [
        bwrap,
        "--ro-bind",
        "/usr",
        "/usr",
        "--ro-bind",
        "/lib",
        "/lib",
        "--ro-bind",
        "/lib64",
        "/lib64",
        "--ro-bind",
        "/etc",
        "/etc",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--size",
        str(WORKSPACE_LIMIT_BYTES),
        "--tmpfs",
        "/tmp",  # noqa: S108 - in-sandbox mount path, not a host temp file
        "--dir",
        "/opt",
        "--symlink",
        "usr/bin",
        "/bin",
        *binds,
        "--unshare-all",
        "--die-with-parent",
        "--clearenv",
        "--setenv",
        "PATH",
        "/opt/tools:/usr/bin:/bin",
        "--setenv",
        "HOME",
        "/tmp",  # noqa: S108 - in-sandbox path only
        "--",
        *rewritten,
    ]


def _memory_capped(argv: list[str]) -> list[str]:
    """Wrap ``argv`` in a systemd user scope with a 1 GiB memory cap.

    Raises ``MemoryCapUnavailable`` when ``systemd-run`` is missing. A
    sandboxed run must never start without a memory cap.
    """
    systemd_run = shutil.which("systemd-run")
    if systemd_run is None:
        raise MemoryCapUnavailable(
            "systemd-run is not installed; refusing to run a binary tool "
            "without the 1 GiB memory cap"
        )
    return [
        systemd_run,
        "--user",
        "--scope",
        "-q",
        f"--property=MemoryMax={MEMORY_LIMIT_BYTES}",
        "--property=MemorySwapMax=0",
        "--",
        *argv,
    ]


def _workspace_bytes(work_dir: Path) -> int:
    """Bytes the tool wrote under ``/work``, fresh files only.

    Two kinds of file do not count as fresh workspace bytes: a
    file under ``/ro`` (the overlay upper for the Trivy database
    cache sits outside ``/work`` and is never counted here at
    all), and a file with more than one hard link (``st_nlink >
    1``: an inode shared with a file outside ``/work``). Symlinks
    never count (their targets are not followed). A tool that
    hard-links in a huge file gains nothing: the shared inode
    stays host-owned, links from inside ``/work`` to a fresh file
    still count the fresh file once, and the cap bounds all fresh
    bytes.
    """
    total = 0
    seen: set[tuple[int, int]] = set()
    for path in work_dir.rglob("*"):
        try:
            if path.is_file() and not path.is_symlink():
                stat_result = path.stat()
                if stat_result.st_nlink > 1:
                    continue  # shared inode with outside /work; not fresh
                key = (stat_result.st_dev, stat_result.st_ino)
                if key in seen:
                    continue
                seen.add(key)
                total += stat_result.st_size
        except OSError:
            continue  # the tool may delete or replace files mid-run
    return total


def _kill_process_group(process: subprocess.Popen[str]) -> None:
    """Kill the whole run (systemd scope leader + bwrap + tool).

    Sends SIGTERM to the group, waits briefly, then SIGKILL. If the
    leader already exited, the group may still hold children, so a
    ``ProcessLookupError`` on the first signal falls through to the
    kill as well.
    """
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        pass
    try:
        process.wait(timeout=2)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        return


class NetworkToolBlocked(AdapterUnavailable):
    """A network binary tool was asked to run in the lab isolation slice.

    The bounded slice (ADR-0014) runs only file-based adapters in the
    sandbox. Network tools need scoped network access; that host name is
    only checked by ``EgressGuard`` but the tool itself runs unsandboxed,
    so the execute path refuses instead of running. The guard check in
    the adapter runs first, so an out-of-scope target is still refused
    by the guard before this error.
    """


def refuse_network_tool(plugin_id: str) -> NoReturn:
    """Refuse a network tool in this slice (never returns)."""
    raise NetworkToolBlocked(
        f"{plugin_id} is a network tool and is not sandboxed in this worker slice; "
        "scoped network sandboxing is a separate decision (ADR-0014)"
    )


def _run_with_workspace_watch(
    argv: list[str],
    *,
    work_dir: Path | None,
    timeout: int,
) -> subprocess.CompletedProcess[str]:
    """Run ``argv`` and kill it at once if ``/work`` passes the cap.

    The poll also enforces the timeout, so no path waits for the tool
    to finish on its own first. A ``start_new_session`` leader keeps
    systemd-run, bwrap and the tool in one process group for the kill.
    With no ``work_dir`` (a version probe) only the timeout is watched.
    Stdout and stderr go to host temp files, not pipes: a tool that
    writes more than a pipe buffer fills the buffer and hangs until
    the timeout, while a temp file never blocks it.
    """
    with (
        tempfile.TemporaryFile(mode="w+t", encoding="utf-8", errors="replace") as out,
        tempfile.TemporaryFile(mode="w+t", encoding="utf-8", errors="replace") as err,
    ):
        process: subprocess.Popen[str] = subprocess.Popen(  # noqa: S603
            argv,
            shell=False,
            stdout=out,
            stderr=err,
            text=True,
            start_new_session=True,
        )
        deadline = time.monotonic() + timeout
        try:
            while True:
                if work_dir is not None and _workspace_bytes(work_dir) > WORKSPACE_LIMIT_BYTES:
                    _kill_process_group(process)
                    raise WorkspaceLimitExceeded(
                        f"tool workspace exceeds the "
                        f"{WORKSPACE_LIMIT_BYTES // (1024 * 1024)} MiB limit"
                    )
                if process.poll() is not None:
                    break
                if time.monotonic() >= deadline:
                    _kill_process_group(process)
                    raise subprocess.TimeoutExpired(argv[0], timeout)
                time.sleep(POLL_INTERVAL_SECONDS)
        except BaseException:
            if process.poll() is None:
                _kill_process_group(process)
            raise
        out.seek(0)
        err.seek(0)
        return subprocess.CompletedProcess(
            args=argv,
            returncode=process.returncode if process.returncode is not None else -1,
            stdout=out.read(),
            stderr=err.read(),
        )


def run_sandboxed(
    argv: list[str],
    *,
    tool_path: Path,
    work_dir: Path | None = None,
    input_path: Path | None = None,
    ro_dir: Path | None = None,
    overlay_dir: Path | None = None,
    overlay_upper: Path | None = None,
    overlay_workdir: Path | None = None,
    timeout: int,
    allow_unsandboxed: bool = False,
) -> SandboxResult:
    """Run one fixed argv, sandboxed when ``bwrap`` exists.

    Raises ``AdapterUnavailable`` (or ``MemoryCapUnavailable``) when the
    sandbox is not available and the caller has not
    allowed the development fallback. Raises
    ``WorkspaceLimitExceeded`` when the report workspace passes the
    500 MiB cap during the run (poll kill) or at the post-run check;
    see ``_run_with_workspace_watch``. The effective timeout is the
    smaller of ``timeout`` and ``MAX_RUN_SECONDS``.
    """
    effective_timeout = max(1, min(int(timeout), MAX_RUN_SECONDS))
    if sandbox_available():
        result = _run_with_workspace_watch(
            _memory_capped(
                build_sandbox_argv(
                    argv,
                    tool_path=tool_path,
                    work_dir=work_dir,
                    input_path=input_path,
                    ro_dir=ro_dir,
                    overlay_dir=overlay_dir,
                    overlay_upper=overlay_upper,
                    overlay_workdir=overlay_workdir,
                )
            ),
            work_dir=work_dir,
            timeout=effective_timeout,
        )
        sandboxed = SandboxResult(result.returncode, result.stdout or "", result.stderr or "", True)
        if work_dir is not None and _workspace_bytes(work_dir) > WORKSPACE_LIMIT_BYTES:
            raise WorkspaceLimitExceeded("tool workspace exceeds the 500 MiB limit")
        return sandboxed
    if not allow_unsandboxed:
        raise AdapterUnavailable("bubblewrap (bwrap) is not installed in this worker image")
    result = subprocess.run(  # noqa: S603
        argv,
        shell=False,
        timeout=effective_timeout,
        capture_output=True,
        text=True,
    )
    return SandboxResult(result.returncode, result.stdout or "", result.stderr or "", False)
