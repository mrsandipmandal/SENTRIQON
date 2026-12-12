# ADR-0014: Worker isolation with bubblewrap for binary adapters

- **Status:** Accepted (bounded slice)
- **Date:** 2026-12-11
- **Phase:** Roadmap Step 1.3 (worker isolation, §9.4)
- **Spec refs:** §9.2, §9.4, §18.2, §22

## Context

ADR-0004 recorded the gap: workers are separate processes, not sandboxes.
Binary adapters ran with the worker's file-system access and network.
A hostile artifact or a hostile tool could read the project, the database
file, or reach the Internet. This host has no Docker. It has bubblewrap
(``bwrap`` 0.11.1) and ``systemd-run``.

The owner approved a bounded slice on **this computer** (option A): the
worker stays a process on the lab host, and binary tools run inside
``bwrap`` with fixed limits. A separate worker machine or a cloud worker
is a later decision, not part of this slice.

## Decision

1. **``bwrap`` is the execution boundary for the three file-based binary
   adapters** (``trivy``, ``checkov``, ``semgrep``). Their ``execute()``
   calls ``scanning/sandbox.py::run_sandboxed`` with the same fixed argv
   as before. No other code path changes.
2. **The sandbox view is minimal, one file at a time.** Inside the
   sandbox the tool sees read-only ``/usr``, ``/lib``, ``/lib64``,
   ``/etc``; only its own binary file read-only at
   ``/opt/tools/<name>``; only the one artifact file read-only at
   ``/input/<name>``; and the run work directory read-write at ``/work``
   (its report file). ``--unshare-all`` removes the network namespace.
   Environment is cleared except ``PATH`` and ``HOME``. Sibling files
   next to the artifact are not bound.
3. **Limits on every sandboxed run.**
   - Memory: 1 GiB, swap off, via ``systemd-run --user --scope``. A
     sandboxed run refuses with ``MemoryCapUnavailable`` when
     ``systemd-run`` is missing; it never runs with no memory cap. A
     tool that grabs more is killed by the scope, not by trust.
   - Time: at most 300 seconds, and at most the scope
     ``max_duration_seconds``, whichever is smaller. The worker also
     refuses a binary-tool scan whose scope allows more than 300
     seconds (``duration_exceeds_worker_limit`` in revalidation), so the
     approval itself carries the lab bound.
   - Workspace: the in-sandbox ``/tmp`` is a 500 MiB tmpfs. While the
     tool runs, the host polls the ``/work`` size every 0.1s; past
     500 MiB it kills the whole process group at once and raises
     ``WorkspaceLimitExceeded``. The host also checks the size after a
     normal finish, so a fast write cannot slip past the poll.
4. **One scan at a time on this host.** ``run_scan`` holds an exclusive
   lock file (``.worker.lock`` beside the artifacts). A second worker
   that cannot take the lock raises ``WorkerBusy`` and leaves its scan
   queued; ``run_queued`` stops its drain at that point.
5. **Host paths are remapped, not trusted.** Only argv tokens that are
   the binary file, the input file, or under the work dir change.
   Scoped values (hosts, ports) pass through unchanged.
6. **Network tools do not run in this slice.** ``zap``, ``nuclei``,
   ``tls``, ``nmap`` and ``schemathesis`` refuse in ``execute()`` with
   ``NetworkToolBlocked`` (an ``AdapterUnavailable``), after the egress
   guard check (nmap: ``_targets``, no argv built, so no version probe
   runs). Each ``execute()`` ends at the refusal: there is no run code
   after it, so a network binary can never run unsandboxed by mistake.
   Their guard checks, argv builders, parsers and ``health()`` are
   unchanged. Real scoped network sandboxing (only approved scope
   hosts, enforced by a firewall or proxy plus the guard) is a
   separate decision.
7. **Refuse by default when ``bwrap`` is missing.** ``run_sandboxed``
   raises ``AdapterUnavailable`` unless ``allow_unsandboxed`` is set.
   The setting ``SENTRIQON_SANDBOX_BINARY_TOOLS`` (default on) gates the
   fallback: with it off, the same argv runs directly on the host for
   development machines. The fallback still uses the fixed argv and the
   timeout. It never runs silently in production configuration.
8. **Version probes (``health()``) run under the same sandbox.**
   ``installed_version`` calls ``run_sandboxed`` with no input file
   and no work directory: the same
   ``bwrap`` view and 1 GiB memory cap as a scan run, with only the
   binary file bound and no input file, work directory, or network.
   The probe timeout stays the plain 10s
   (``toolchain._TIMEOUT_SECONDS``); the 300s lab cap never binds at
   10s. Behaviour is unchanged: a missing binary is never probed, a
   wrong version still reports unavailable in ``health()`` and refuses
   the scan in ``require_binary``, and a binary that prints no version
   token still reports available with its pin. One difference is
   forced by the boundary: when ``bwrap`` or ``systemd-run`` is missing
   (and the development fallback is off), the probe cannot run, so it
   reports no version and the tool shows available with its pin,
   exactly like a no-token binary. A scan run still refuses in that
   state, so no scan can start unsandboxed. Tests prove: a version
   probe cannot read a host secret file, and a probe with no
   ``systemd-run`` keeps the pin behaviour above.
9. **Script tools cannot answer a solo-file probe (checked
   2026-12-11).** The decision-8 probe binds only the one tool
   file. Three catalog tools are scripts that need sibling files,
   so a solo probe cannot print their real version:
   - ``tls`` (``testssl.sh --version``): without its ``etc/``
     cipher-mapping files it prints "No cipher mapping file
     found" and waits for interactive confirmation; the probe
     gets no version token from the banner. (Publisher README:
     "The pure testssl.sh doesn't work by itself.")
   - ``zap`` (``zap-baseline.py --version``): the script imports
     the ``zapv2`` Python package at line 56, before it reads any
     argument. Solo it dies with ``ModuleNotFoundError``; the
     first version-looking token in that traceback is the line
     number, so the probe would report a wrong token, not the
     pin. ``zap.sh`` likewise needs the full ZAP install tree.
   - ``schemathesis`` (``schemathesis run --help``): the command
     is a console script that imports the ``schemathesis``
     Python package. Solo it dies with ``ModuleNotFoundError``,
     and the first token in the traceback is a line number
     again.
   Effect today: ``health()`` shows these tools available with
   their pin (a wrong token would instead show unavailable with
   a bogus "found" version — worse). The limit is recorded
   here, not hidden. Binding what the probe needs (the
   ``etc/`` folder for testssl.sh, the ``zapv2`` package, the
   ``schemathesis`` package) is a separate change with its own
   review; the scan paths for all three tools already refuse in
   ``execute()`` until the scoped-network decision, so no scan
   can run unsandboxed through this gap.

## Consequences and known gaps

- A fake pinned Trivy run through the full gate, worker revalidation,
  sandbox, and parser stores findings end to end
  (``tests/integration/test_binary_adapter_fake.py``). Tests also prove:
  a tool that prints more than one pipe buffer of output finishes
  instead of hanging to the timeout; a host path outside the three
  binds (the input parent directory, a second copy of the tool path)
  is refused before the run; and each network tool refuses with
  ``NetworkToolBlocked`` after its guard check, with no run code left
  behind the refusal.
  only the one input file binds (a sibling secret in the same folder
  stays hidden), a host secret outside the binds is denied, a DNS
  lookup is denied, a memory hog past the 1 GiB cap is killed, a run
  with no ``systemd-run`` refuses before the tool starts, and a tool
  that fills ``/work`` mid-run is killed before it can finish. Unit
  tests (``tests/unit/test_toolchain.py``) prove the version probe is
  sandboxed too: it cannot read a host secret, and with no
  ``systemd-run`` it reports no version while health keeps the pin.
- CPU quota, seccomp filters, read-only rootfs hardening beyond the
  mounts above, a container runtime, and per-tenant worker hosts all
  stay open. ``bwrap`` needs ``/lib`` and ``/lib64`` binds for the
  dynamic loader and a ``/bin`` symlink for script shebangs; both are
  in the implementation and covered by the tests.
- Health checks (``GET /plugins``) are sandboxed since this update:
  the version probe runs under ``bwrap`` with the 1 GiB memory cap and
  a 10s timeout, so a hostile or broken binary cannot read host files,
  use the network, or use more than 1 GiB during the probe either.
  The only state where ``health()`` shows a tool without probing it is
  a host with no ``bwrap`` or no ``systemd-run``; scans still refuse
  there (decision 8).
- No real tool is installed by this slice. A live run still needs the
  install-location and download decision (§25).
- Script-tool probes (decision 9): ``testssl.sh``, ``zap`` and
  ``schemathesis`` cannot prove their version from a solo-file
  sandbox bind. ``health()`` may show them available with the pin
  while the probe actually failed. Fix path (separate change):
  bind each tool's required siblings for the probe, or make the
  probe treat any output that is not a plausible version as
  no-version. None of the three can run a scan until the
  scoped-network decision, so this gap cannot produce an
  unsandboxed scan.
