# AGENTS.md

## What this repo is
- **Phase 3 (API & WebSocket) — contract-driven inventory and testing.** `SENTRIQON_Master_Technical_Specification.md` is the single source of truth for all design decisions; sections are cited as §N. A scan is queued by the API (`POST /api/v1/scans`) and executed **only** by `scripts/run_worker.py`. Nothing scans the Internet: the adapters that actually run here are `mock-lab` (fixed findings, no I/O), `api-inventory` (analyses a customer-supplied contract) and `websocket` (real RFC 6455 handshake against a scoped URL, contract-driven). ZAP, Nuclei, testssl.sh and Schemathesis are implemented but no binary is installed, so they report unavailable.
- **No git repo is initialized.** The spec recommends `main` + SemVer tags. Any `git init`, commit or push needs the owner's explicit authorization (§22).
- `SENTRIQON_Master_Technical_Specification.docx` is a formatted export of the `.md`; editing the `.md` makes it stale.
- `Sentriqon Cyber Shield Logo.png` is a brand asset only.
- Directories `apps/mcp-server/`, `apps/dashboard/`, `services/*`, `workers/*`, `plugins/*` are **empty placeholders** (`.gitkeep`). Do not assume a module exists because its directory does. The real code lives in `apps/api/sentriqon_api/` (including `scanning/`), `scripts/` and `tests/`.

## Commands (verified working)
```bash
uv sync                 # deps; lockfile uv.lock
uv run pytest           # 82 tests; pythonpath = ["apps/api"] (pytest-only!)
uv run ruff check .     # lint  (B008 ignored for fastapi.Depends)
uv run ruff format --check .
uv run mypy apps/api/sentriqon_api   # strict; 42 files

uv run uvicorn --app-dir apps/api sentriqon_api.main:app --reload
uv run python scripts/run_worker.py --once        # drain queued scans
uv run python scripts/run_worker.py --tenant-id ten_x --scan-id scn_y

# create a tenant + credential, prints the API key once
uv run python scripts/bootstrap.py --tenant Acme --slug acme \
  --email admin@acme.test --name "Acme Admin" --role security_lead
```
`sentriqon_api` is **not installed**. Pytest resolves it via `pythonpath`;
uvicorn needs `--app-dir apps/api` (or `PYTHONPATH=apps/api`). Scripts do the same
via `sys.path` manipulation.

## The enforcement gate (do not weaken)
`services/scans.py::start_scan` creates a scan only if the plan is approved, the
target verified, the scope active+owned, the approval matching+unexpired, and an
engagement authorization active. Cross-tenant reads return **404**, not 403, so
existence never leaks.

`scanning/worker.py::_revalidate` re-checks the same conditions immediately
before execution, because approval or authorization can lapse between queueing
and running; it also refuses an `authenticated` plan with no auth profile
(`auth_profile_missing`). On violation the scan becomes `cancelled` with
`authorization revalidation failed: …`, no adapter runs, and a `scan.refused`
audit event is written. Tests: `tests/unit/test_scan_gate.py`,
`tests/integration/test_api_flow.py`, `tests/integration/test_scan_worker.py`.

Storage/auth decisions are in `docs/adr/0003-phase1-auth-and-storage.md`, the
scanning/egress decisions in `docs/adr/0004-phase2-scanning-and-egress.md`, and
the contract-driven API/WebSocket decisions in
`docs/adr/0005-phase3-api-and-websocket.md`: API keys (salted PBKDF2) now, OIDC
and PostgreSQL RLS deferred; `create_all` instead of migrations; workers are
processes, not sandboxes; egress is in-process, not a proxy; YAML OpenAPI and
live GraphQL/gRPC discovery are not supported yet. Do not silently finalize
those.

## Non-negotiable safety invariants
Read §2.3 (principles), §7.5, §8 (authorization/scope/egress), §9.4 (plugin security), §10.4 (AI rules) before writing any scan, worker or MCP code.

- **Authorization before execution.** No active scan without verified target + exact scope + permission record + approval. `passive` is the default profile.
- **Revalidate at execution time.** The gate runs again inside the worker. Never trust that the queued scan is still authorized.
- **Narrow start contract.** `sentriqon_scan_start` / `ScanStartIn` accepts only `plan_id`, `approval_id`, `idempotency_key`; extras are rejected (`extra="forbid"`). Never accept shell commands, arbitrary images/paths, URLs or scripts.
- **No scanner execution in the API/MCP process.** No HTTP handler may import-and-call an adapter. Adapters are invoked only from `scanning/worker.py`, which is only invoked by `scripts/run_worker.py`.
- **Scope never expands implicitly.** Redirects, hostnames, DNS aliases, discovered assets stay out of scope until separately approved. Every URL — including each redirect hop and every finding's `affected_location` — must pass `EgressGuard.check_url`.
- **Egress at proxy/firewall**, not only app code; block cloud metadata, link-local and unapproved private ranges; localhost only via an enrolled Local Agent. `Scope.allow_private` is only accepted when `environment` is `lab` or `local`, and loopback/metadata addresses are blocked unconditionally.
- **Contract-driven discovery, never probing.** API and WebSocket coverage comes from documents the customer supplies (`POST /api/v1/inventory`, `POST /api/v1/ws-contracts`). Inventory findings may only assert what the contract states. The `websocket` adapter must refuse to run without a documented message workflow (§5.3); never widen it to blind discovery.
- **Evidence before claims.** Findings carry evidence, tool/version/ruleset provenance and confidence. AI must not mark anything validated without validation evidence and must not deploy fixes.
- **Tenant isolation in code.** Every tenant-owned query filters `tenant_id` in the service layer; keep it that way.
- **Secrets.** API keys as salted hashes; external credentials as secret-manager refs. Never log or persist plaintext. Evidence is redacted and hashed before storage.
- **No shell.** Adapters build argv lists and call `subprocess.run(..., shell=False)` with a fixed flag set. Never interpolate scope data into a command string.

## Toolchain gotchas
- SQLite drops `tzinfo` on round-trip. Always compare datetimes through `db.base.as_utc`, never raw `expires_at > now`.
- `ruff` B008 is configured to allow `fastapi.Depends`; role dependencies are module-level singletons in `api/v1/router.py` for the same reason.
- `ruff` isort uses `known-first-party = ["sentriqon_api"]`; without it, first-party imports are misgrouped.
- `models.py` uses `create_all` at startup; adding a model with no migration is expected now but must be revisited before persistent deployment.
- Adapters must degrade when the tool is absent: `health()` reports `available=False`, `build_argv` raises `AdapterUnavailable`, and the worker records a failed `ToolRun` instead of crashing the scan loop.
- `mock-lab` is lab-only and must never be a production default (`DEFAULT_WEB_ADAPTERS` = `zap`, `nuclei`, `tls`).
- ZAP, Nuclei, testssl.sh and Schemathesis adapters are written and unit-tested via their report parsers but have **never been executed against a live tool** in this repo.
- Only OpenAPI **JSON**, GraphQL **SDL** and protobuf **source** are parsed. YAML OpenAPI returns `422 invalid_inventory` on purpose; do not "fix" it without adding a parser dependency and an ADR update.
- `auth_profiles` stores `secret_ref` only. A literal credential is rejected (`422 secret_ref_required`). There is no secret resolver yet, so authenticated scans against a live target cannot run; keep it that way rather than stashing plaintext.
- WebSocket tests patch `scanning.egress.ip_is_blocked` to reach a loopback fixture server. That seam is **test-only**; loopback stays blocked in production.

## Delivery constraints
- **One phase at a time, in order** (§22: 0 Foundation → 10 Commercial Hardening). Phase 4 is Android & iOS artifact analysis.
- **MVP is a vertical slice** (§23), not "all engines at once".
- Control plane is a **modular monolith**; split services only when justified.
- §25 open decisions (license, deployment, AI provider, identity provider, evidence retention, Local Agent scope, commercial adapters) need confirmation. `LICENSE` is intentionally absent; do not add one.

## Testing (§18)
- Layers so far: unit (keys, gate, egress, redaction, adapter argv/parsers, scope rules, OpenAPI/GraphQL/proto inventory, WebSocket contract and live handshake) + contract (MCP schemas) + integration (HTTP flow, roles, tenant isolation, worker→findings→report, revalidation refusal, inventory ingest → API scan → test plan).
- **Lab fixtures only** (Juice Shop, WebGoat, crAPI, local mocks, sample binaries). Never point suites at public third-party targets.
- Release gates add SBOM, dependency/container scans, MCP schema back-compat, Postgres migration tests and backup/restore.

## Naming / legal
- "Sentriqon", the GitHub slug and `sentriqon.com/.dev/.io` are **unverified proposals**. Confirm availability and trademark status before public use.
