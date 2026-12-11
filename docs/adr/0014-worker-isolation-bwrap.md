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
   guard check where the adapter has one. Their guard checks, argv
   builders, parsers and ``health()`` are unchanged. Real scoped
   network sandboxing (only approved scope hosts, enforced by a
   firewall or proxy plus the guard) is a separate decision.
7. **Refuse by default when ``bwrap`` is missing.** ``run_sandboxed``
   raises ``AdapterUnavailable`` unless ``allow_unsandboxed`` is set.
   The setting ``SENTRIQON_SANDBOX_BINARY_TOOLS`` (default on) gates the
   fallback: with it off, the same argv runs directly on the host for
   development machines. The fallback still uses the fixed argv and the
   timeout. It never runs silently in production configuration.

## Consequences and known gaps

- A fake pinned Trivy run through the full gate, worker revalidation,
  sandbox, and parser stores findings end to end
  (``tests/integration/test_binary_adapter_fake.py``). Tests also prove:
  only the one input file binds (a sibling secret in the same folder
  stays hidden), a host secret outside the binds is denied, a DNS
  lookup is denied, a memory hog past the 1 GiB cap is killed, a run
  with no ``systemd-run`` refuses before the tool starts, and a tool
  that fills ``/work`` mid-run is killed before it can finish.
- CPU quota, seccomp filters, read-only rootfs hardening beyond the
  mounts above, a container runtime, and per-tenant worker hosts all
  stay open. ``bwrap`` needs ``/lib`` and ``/lib64`` binds for the
  dynamic loader and a ``/bin`` symlink for script shebangs; both are
  in the implementation and covered by the tests.
- Health checks (``GET /plugins``) are not sandboxed. They run a fixed
  version argv with a 10s timeout. Sandboxing health is a later step.
- No real tool is installed by this slice. A live run still needs the
  install-location and download decision (§25).
