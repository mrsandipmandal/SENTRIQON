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
(trivy/checkov/semgrep) run scans here with no network; the network
tools run with ``allow_network=True`` (ADR-0020): the sandbox shares
the host network namespace (``--share-net``) and the tool reaches the
target only through the scoped host proxy in ``scanning/proxy.py``,
which re-checks every destination through the egress guard before
connecting. Version probes for every
binary tool (``toolchain.installed_version``) use ``run_sandboxed``
with no input file and no work directory. See ADR-0014 and ADR-0020.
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


def bind_path_extra_binds(path: Path, *extra: tuple[Path, str]) -> list[tuple[Path, str, bool]]:
    """Return ``extra`` binds plus ``path`` bound at its own in-sandbox path.

    Small helper for adapters that must bind a tree twice (for
    example ZAP's install tree at both ``/opt/tools/<folder>`` via
    ``tool_dir`` and ``/zap`` via an extra bind).
    """
    result: list[tuple[Path, str, bool]] = [(path.resolve(), str(path.resolve()), False)]
    result.extend((h, sp, False) for h, sp in extra)
    return result


def tool_dir_bind(tool_path: Path) -> Path:
    """Host folder holding a multi-file tool install (Phase 3 step 4).

    Script and runtime tools (testssl.sh, ZAP, the schemathesis venv,
    semgrep-core) cannot run from one bound file: they need their
    support tree beside the entry point. The bind root is the entry's
    parent folder, raised to the first ancestor that holds a ``lib``
    folder when one exists (a venv root: its ``lib`` holds
    site-packages, which the parent ``bin`` folder alone misses).
    ``build_sandbox_argv`` binds the root read-only at the *same host
    path* inside the sandbox, because venv entry points carry
    absolute shebangs that only resolve at that path. argv tokens
    keep their host paths, so shebangs match. The tree content is
    identical; only the mount point differs from the single-file
    form. Single-file tools bind the file itself, as before.
    """
    parent = tool_path.resolve().parent
    for ancestor in parent.parents:
        if (ancestor / "lib").is_dir():
            return ancestor
    return parent


_RESOLVE_BIND = Path("/run/systemd/resolve")


def _resolve_bind() -> list[str]:
    """Bind the host stub-resolver folder so DNS works with --share-net.

    ``/etc/resolv.conf`` on this host points at the systemd-resolved
    stub (127.0.0.53) and the stub socket lives under
    ``/run/systemd/resolve``; without the bind the in-sandbox glibc
    resolver has no working nameserver even though the network
    namespace is shared (probed 2026-12-12, ADR-0020). Returns no
    binds when the folder does not exist.
    """
    if _RESOLVE_BIND.is_dir():
        return ["--ro-bind", str(_RESOLVE_BIND), str(_RESOLVE_BIND)]
    return []


def _under(path: Path, root: Path) -> Path | None:
    try:
        return path.relative_to(root)
    except ValueError:
        return None


def _shebang_interpreter(tool_path: Path) -> Path | None:
    """First token of a script's shebang line, or None for a binary.

    Handles ``#!`` scripts only. A ``/usr/bin/env`` shebang resolves
    through PATH inside the sandbox (``/usr/bin`` and ``/bin`` are
    bound), so it needs no bind and returns None here.
    """
    try:
        with tool_path.open("rb") as handle:
            first = handle.readline(256)
    except OSError:
        return None
    if not first.startswith(b"#!"):
        return None
    tokens = first[2:].decode("utf-8", errors="replace").strip().split()
    if not tokens:
        return None
    head = tokens[0]
    if head.endswith("/env"):
        return None
    return Path(head)


def _interpreter_hop_folders(interpreter: Path) -> list[Path]:
    """Folders to bind so the interpreter's symlink chain resolves.

    Walks the unresolved interpreter path component by component on
    the host. Each symlink component contributes its parent folder
    (binding the parent brings the symlink itself), and the final
    resolved target contributes its own folder. System folders
    (``/usr``, ``/lib``) are skipped by the caller.
    """
    folders: list[Path] = []

    def note(path: Path) -> None:
        if path not in folders:
            folders.append(path)

    def walk(path: Path) -> None:
        current = Path(path.anchor)
        for part in path.parts[1:]:
            current = current / part
            if current.is_symlink():
                note(current.parent)

    # Follow the chain one hop at a time so mid-chain alias links
    # (the uv version-alias folder) contribute their parent folder.
    # Each hop's unresolved path is walked as well.
    current_path = interpreter
    for _ in range(40):
        walk(current_path)
        if not current_path.is_symlink():
            break
        target = current_path.readlink()
        current_path = target if target.is_absolute() else current_path.parent / target
    walk(current_path)
    note(current_path.resolve().parent)
    return folders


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
    allow_network: bool = False,
    tool_dir: bool = False,
    extra_env: dict[str, str] | None = None,
    extra_binds: list[tuple[Path, str, bool]] | None = None,
    chdir: str | None = None,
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

    Multi-file tools (``tool_dir=True``, Phase 3 step 4, ADR-0020):
    the parent folder of ``tool_path`` binds read-only at the *same
    host path* inside the sandbox and argv tokens keep their host
    paths. Venv entry points carry absolute shebangs
    (``#!/home/.../venv/bin/python``) that only resolve when the tree
    sits at its host path, while relative lookups (testssl.sh's
    ``etc/`` and ``bin/``openssl beside argv[0], ZAP's ``zap.sh``
    tree, the schemathesis venv interpreter) resolve beside the
    entry point either way. ``tool_dir`` and the overlay bind are
    mutually exclusive (one ``/ro`` namespace each); ``ro_dir`` may
    still be used beside it.

    Network tools (``allow_network=True``, ADR-0020): the sandbox
    keeps the host network namespace (``--unshare-all --share-net``)
    instead of a fresh empty one, and binds the host resolver
    folder so DNS works. The tool reaches the target only through
    the scoped host proxy (``scanning/proxy.py``); this flag only
    opens the namespace, it does not widen the scope. ``extra_env``
    sets in-sandbox environment variables (proxy addresses) after
    the sandbox clears the host environment.
    """
    bwrap = shutil.which("bwrap")
    if bwrap is None:
        raise AdapterUnavailable("bubblewrap (bwrap) is not installed in this worker image")
    tool_path = tool_path.resolve()
    tool_parent = tool_dir_bind(tool_path) if tool_dir else tool_path.parent
    if tool_dir and overlay_dir is not None:
        raise AdapterUnavailable("multi-file tool bind and overlay bind are mutually exclusive")
    work_dir = work_dir.resolve() if work_dir is not None else None
    input_path = input_path.resolve() if input_path is not None else None
    ro_dir = ro_dir.resolve() if ro_dir is not None else None
    overlay_dir = overlay_dir.resolve() if overlay_dir is not None else None
    overlay_upper = overlay_upper.resolve() if overlay_upper is not None else None
    overlay_workdir = overlay_workdir.resolve() if overlay_workdir is not None else None
    # One host folder binds at /ro/<name>: the plain read-only bind
    # (ro_dir) or the overlay lower (overlay_dir). The two forms are
    # mutually exclusive.
    ro_base: Path | None = ro_dir
    if overlay_dir is not None:
        ro_base = overlay_dir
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
            if tool_dir:
                rewritten.append(str(resolved))
            else:
                rewritten.append(f"/opt/tools/{resolved.name}")
        elif resolved == tool_path:
            # A python-interpreter prefix (the ZAP venv shape) puts the
            # script at argv[1]. With tool_dir the tree binds at its
            # host path, so the token passes through unchanged.
            if not (tool_dir and index == 1 and Path(argv[0]).name.startswith("python")):
                raise AdapterUnavailable("tool path may appear only as argv[0] in a sandboxed run")
            rewritten.append(token)
        elif tool_dir and _under(resolved, tool_path.parent) is not None and index == 0:
            # argv[0] is the tool's own interpreter (a venv python);
            # it resolves through the same host-path bind.
            rewritten.append(token)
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
        elif ro_base is not None and _under(resolved, ro_base) is not None:
            rel = resolved.relative_to(ro_base)
            base = f"/ro/{ro_base.name}"
            rewritten.append(base if rel == Path(".") else f"{base}/{rel.as_posix()}")
        else:
            rewritten.append(token)
    if tool_dir:
        # bwrap does not create the destination's parent chain, so an
        # empty dir for each ancestor is needed before the bind. The
        # ancestors are empty mount points, not host binds; nothing
        # from the host filesystem appears there except the leaf tree.
        ancestors = [str(p) for p in reversed(tool_parent.parents)]
        binds = []
        for ancestor in ancestors:
            if ancestor != "/":
                binds.extend(["--dir", ancestor])
        binds.extend(
            [
                "--ro-bind",
                str(tool_parent),
                str(tool_parent),
            ]
        )
        # Venv entry points shebang to a venv python that is often a
        # symlink into a Python installation outside the tool folder
        # (a uv-managed interpreter is the lab case). The kernel
        # resolves the shebang inside the sandbox, so every hop of
        # that chain must be bound at its own host path: the symlink
        # components themselves (a version-alias folder symlink sits
        # mid-chain on uv installs) and the final interpreter folder.
        # A target under /usr or /lib already resolves. Only the hop
        # folders bind; the chain stays tight.
        interpreter = _shebang_interpreter(tool_path)
        if interpreter is not None:
            hop_folders: list[Path] = []
            for hop in _interpreter_hop_folders(interpreter):
                if hop not in hop_folders:
                    hop_folders.append(hop)
            for folder in hop_folders:
                if _under(folder, tool_parent) is not None:
                    continue
                if len(folder.parts) > 1 and folder.parts[1] in {"usr", "lib", "lib64"}:
                    continue
                for ancestor in [str(p) for p in reversed(folder.parents)]:
                    if ancestor != "/" and ancestor not in ancestors:
                        binds.extend(["--dir", ancestor])
                binds.extend(["--ro-bind", str(folder), str(folder)])
    else:
        binds = [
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
    if ro_base is not None:
        binds.extend(["--dir", "/ro"])
        if overlay_dir is not None:
            # overlay_upper/overlay_workdir are set (checked above).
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
        else:
            binds.extend(["--ro-bind", str(ro_base), f"/ro/{ro_base.name}"])
    for bind_entry in extra_binds or []:
        host_path, sandbox_path = bind_entry[0], bind_entry[1]
        writable = len(bind_entry) > 2 and bool(bind_entry[2])
        resolved_host = host_path.resolve()
        # A nested bind (e.g. /zap/wrk inside the read-only /zap tree)
        # needs its parent mount point to exist; bwrap does not create
        # the parent chain, so create the chain as empty dirs first.
        parent = Path(sandbox_path).parent
        if str(parent) != "/":
            binds.extend(["--dir", str(parent)])
        if writable:
            binds.extend(["--bind", str(resolved_host), sandbox_path])
        else:
            binds.extend(["--ro-bind", str(resolved_host), sandbox_path])
    resolve_bind = _resolve_bind() if allow_network else []
    argv_out: list[str] = [
        bwrap,
        *resolve_bind,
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
        *(["--share-net"] if allow_network else []),
        "--die-with-parent",
        "--clearenv",
        "--setenv",
        "PATH",
        "/opt/tools:/usr/bin:/bin",
        "--setenv",
        "HOME",
        "/tmp",  # noqa: S108 - in-sandbox path only
        *sum((["--setenv", k, v] for k, v in (extra_env or {}).items()), []),
        *(["--chdir", chdir] if chdir else []),
        "--",
        *rewritten,
    ]
    return argv_out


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
    stdin_text: str | None = None,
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
        tempfile.TemporaryFile(mode="w+t", encoding="utf-8") as stdin_file,
    ):
        if stdin_text is not None:
            stdin_file.write(stdin_text)
            stdin_file.seek(0)
        process: subprocess.Popen[str] = subprocess.Popen(  # noqa: S603
            argv,
            shell=False,
            stdin=stdin_file if stdin_text is not None else subprocess.DEVNULL,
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
    allow_network: bool = False,
    stdin_text: str | None = None,
    tool_dir: bool = False,
    extra_env: dict[str, str] | None = None,
    extra_binds: list[tuple[Path, str, bool]] | None = None,
    chdir: str | None = None,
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
                    allow_network=allow_network,
                    tool_dir=tool_dir,
                    extra_env=extra_env,
                    extra_binds=extra_binds,
                    chdir=chdir,
                )
            ),
            work_dir=work_dir,
            timeout=effective_timeout,
            stdin_text=stdin_text,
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
        stdin=subprocess.DEVNULL if stdin_text is None else None,
        input=stdin_text,
        timeout=effective_timeout,
        capture_output=True,
        text=True,
        env={**os.environ, **(extra_env or {})} if extra_env else None,
    )
    return SandboxResult(result.returncode, result.stdout or "", result.stderr or "", False)
