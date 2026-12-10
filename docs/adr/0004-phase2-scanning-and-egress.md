# ADR-0004: Phase 2 scanner execution, egress and evidence

- **Status:** Accepted (provisional where noted)
- **Date:** 2026-12-10
- **Phase:** 2 (Web DAST)
- **Spec refs:** §8.3, §8.5, §9.2, §9.3, §9.4, §10.2, §10.3, §15.3, §22

## Context

Phase 2 introduces the first code that acts against a customer system. The
specification forbids scanner execution in the API/MCP process, requires strict
egress control, and requires evidence-backed findings with tool provenance.
This environment has no ZAP, Nuclei or testssl.sh binaries, and no Docker, so
the architecture must be provable without them.

## Decision

1. **Adapters are the only scanner surface.** `scanning/contracts.py` defines
   `ScannerAdapter` (`health`, `validate_config`, `prepare_job`, `execute`,
   `cancel`) plus an immutable `JobSpec` derived from the approved scope. No
   shell strings, images or URLs cross the boundary: argv is built as a list and
   passed with `shell=False`.
2. **Execution happens only in the worker process** (`scripts/run_worker.py` →
   `scanning/worker.py`). The API never imports adapter code into a request
   path; `POST /api/v1/scans` still only writes a `queued` row.
3. **The worker re-derives the gate before executing.** Plan approval, scope
   activity, approval validity and the engagement authorization are re-checked
   at pickup time, because they can lapse between queueing and execution. A
   failing re-check marks the scan `cancelled` with `scan.refused`, never runs
   an adapter and writes no findings.
4. **Egress is enforced in the adapter path, not by convention.** `EgressGuard`
   is built from the scope (hosts, URL prefixes, ports) and additionally blocks
   loopback, link-local, multicast, reserved and unspecified addresses, the
   well-known cloud metadata endpoints and hostnames, schemes other than
   HTTP(S), and URLs carrying userinfo. Every resolved address is checked
   immediately before use, which is the defence against DNS rebinding.
   Redirects must pass `check_redirect` independently.
5. **Private ranges are opt-in per scope and lab-only.** `scopes.allow_private`
   defaults to `False`; setting it is refused unless the scope environment is
   `lab` or `local`. Loopback is never allowed through this flag (§8.3 keeps
   localhost behind the enrolled Local Agent). The host allowlist still applies,
   so the flag cannot widen reach, and it is recorded in the audit event and the
   report.
6. **Findings are normalised and redacted before persistence.** Severity and
   confidence are constrained to known vocabularies; evidence is redacted for
   Authorization/Cookie/API-key/Bearer/credential patterns, hashed with SHA-256,
   and stored separately from the finding. Findings deduplicate per scan by
   fingerprint of (title, category, location).
7. **Reports are generated in the control plane from stored findings.** Phase 2
   ships JSON and HTML with explicit coverage, tool provenance and a limitations
   statement. PDF/SARIF and retest belong to Phase 9.
8. **`mock-lab` is a lab adapter, never a production default.** It performs no
   network I/O; it exists so the full normalise/persist/report path is testable
   without a scanner binary. The production default set is ZAP + Nuclei + TLS.

## Consequences and known gaps

- ZAP, Nuclei and testssl.sh adapters are implemented, argv-reviewed and
  parser-tested against representative output, but **have not been executed
  against a live tool** in this environment. Their `health()` reports
  unavailable rather than pretending to work, and a scan using them fails
  cleanly with `AdapterUnavailable`.
- Workers are separate **processes**, not sandboxed containers. §9.4 asks for
  isolation (no control-plane DB credentials, read-only rootfs, seccomp, no
  capability grants); that requires a container runtime that is not available
  here. Until then the worker shares the database connection and this remains an
  open Phase 10 hardening item, recorded rather than assumed.
- Egress is enforced in process, not at a proxy/firewall. §8.3 requires the
  network-level control as the authoritative one; the in-process guard is
  defence in depth, not a substitute.
- The worker executes scans serially and without a durable queue; the `scans`
  table is the queue. Backpressure, leases and retry policy are Phase 10.
- No artifact store: evidence excerpts live in the database. Object storage with
  retention rules is still undecided (§25.5).
