# Architecture

The normative description is the master specification §4 and §21. This file
records only what an implementer needs at a glance.

## Planes

- **Control plane** (`apps/`, `services/`): API, MCP server, identity, tenants,
  policy, planning, orchestration, findings, reporting. Deployed as a modular
  monolith.
- **Execution plane** (`workers/`, `agents/local-agent/`): disposable scanner
  workers; no control-plane or database access.
- **Intelligence plane** (`services/intelligence/`, `services/ai-analysis/`):
  threat feeds, CVE/CWE/CVSS/EPSS/KEV correlation, AI explanation.

See `docs/adr/0002-control-and-execution-planes.md` for the decision and rules.

## Dependency direction

`apps/* → services/* → packages/common-schemas`

- `packages/common-schemas` is the shared typed contract (Pydantic v2 models).
  It must not import from `apps/`, `services/` or `workers/`.
- `services/*` must not import from `apps/*`.
- `workers/*` depend only on `packages/common-schemas` and the adapter contract
  (spec §9.3), never on control-plane internals.

## Key invariants

- Authorization before execution (spec §2.3, §8).
- No scanner code in the API/MCP process (spec §9.4).
- Scope never expands implicitly (spec §8.2).
- Every tenant-owned query filters `tenant_id` (spec §12).

## Current Phase 2 shape

The intended split above is not yet complete. Today:

- Scanner adapters and the egress guard live in
  `apps/api/sentriqon_api/scanning/` and are importable by the API process,
  but no HTTP handler calls them. Execution is driven only by
  `scripts/run_worker.py` (a separate OS process).
- The worker consumes the same database and `services/*` layer as the control
  plane. That is a deliberate Phase 2 simplification: workers are processes,
  not sandboxes, and they can read control-plane state.
- Jobs travel as rows in the `scans` table (`queued` → `running` → `terminal`),
  not through a broker or signed manifest.

`docs/adr/0004-phase2-scanning-and-egress.md` records these gaps; closing them
(isolated workers, signed job manifests, proxy-enforced egress) is Phase 10
hardening and must not be assumed to already exist.

## Phase 3 shape

API and WebSocket coverage is contract-driven (ADR-0005). Contracts arrive over
HTTP, are parsed in the control plane and land in `target_assets`; the worker
derives the approved inventory and WebSocket contract into the immutable
`JobSpec`, so adapters never touch the database or the network beyond the
approved scope. Discovery by probing is out of scope by design (§5.3).

## Still to be designed

Data model and migrations (§12), REST surface (§13), MCP transport (§7),
Local Agent enrollment (§14). Track these as ADRs when decided.
