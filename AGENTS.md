# AGENTS.md

## What this repo is
- **Phases 1–10 are implemented.** `SENTRIQON_Master_Technical_Specification.md` is the
  single source of truth for all design decisions; sections are cited as §N. A scan is
  queued by the API (`POST /api/v1/scans`) and executed **only** by
  `scripts/run_worker.py`. Nothing scans the Internet: the adapters that actually run
  here are `mock-lab` (fixed findings, no I/O), `api-inventory` (analyses a
  customer-supplied contract), `websocket` (real RFC 6455 handshake against a scoped
  URL, contract-driven), the offline static adapters (`mobile-static`,
  `desktop-static`, `network-inventory`, `supply-chain-static`,
  `threat-intel-static`, `availability`) and `tls`. ZAP, Nuclei, testssl.sh,
  Schemathesis, Nmap, Trivy, Checkov and Semgrep adapters are implemented, plus the
  recon/discovery adapters `subfinder` (2.6.6), `httpx` (1.6.9), `naabu` (2.3.1),
  `katana` (1.1.0), `nikto` (2.5.0), `whatweb` (0.5.5), `ffuf` (2.1.0) and
  `gobuster` (3.6; `gobuster version` prints `3.6` for the v3.6.0 release). On this
  host the pinned binaries are installed under `~/.local/sentriqon-tools/<tool>/<version>/`
  and each one has a recorded live lab run (ADR-0015, ADR-0017, ADR-0020, ADR-0024,
  ADR-0029 for the recon set, ADR-0030 for the discovery set, ADR-0031 for the
  flag and parser audit against the installed versions, ADR-0032 for the
  TLS-through-CONNECT proxy smoke test).
  That folder is not on `PATH`: set `SENTRIQON_TOOLS_DIR=~/.local/sentriqon-tools` or
  `health()`/`GET /plugins` report every tool `available=False`. On a host with no
  binary, `health()` reports `available=False` as well.
- **Local git history holds the phase commits** (`main`, SemVer tags recommended by
  the spec). `origin/main` pointed at `ec9d055` when last checked with
  `git ls-remote`, so the history is already pushed. Any further push needs the
  owner's explicit authorization (§22). Do not push unless asked.
- `SENTRIQON_Master_Technical_Specification.docx` is a formatted export of the `.md`;
  editing the `.md` makes it stale.
- `Sentriqon Cyber Shield Logo.png` is a brand asset only.
- Directories `services/*`, `workers/*`, `plugins/adapters/` are **empty
  placeholders** (`.gitkeep`). Do not assume a module exists because its
  directory does. The real code lives in
  `apps/api/sentriqon_api/` (including `scanning/`), `apps/mcp-server/server.py`,
  `apps/dashboard/index.html`, `packages/`, `plugins/catalog/catalog.json`,
  `plugins/schemas/plugin-manifest.schema.json`, `mcp/contracts.py`,
  `migrations/`, `scripts/` and `tests/`.
- Recon/discovery adapters (subfinder, httpx, naabu, katana, nikto, whatweb, ffuf,
  gobuster) are opt-in through a scan plan's `adapter_ids` (not in `DEFAULT_WEB_ADAPTERS`
  or `DEFAULT_NETWORK_ADAPTERS`). They share `scanning/adapters/_recon.py` (guard check,
  sandboxed `run_report`, `ScopedProxy` HTTP/SOCKS5 listeners) and
  `scanning/adapters/_discovery.py` (directory discovery only: `ffuf` and `gobuster` use
  the bundled small wordlist `scanning/rules/discovery-small.txt`, never a password list;
  `gobuster` runs `dir` mode only). `naabu` targets go on stdin and its proxy is SOCKS5
  (`proxy.socks_url`); `subfinder`'s passive sources are external hosts refused by the
  scoped proxy, so it reports only in-scope names. `httpx` has `tools_dir_only=True` in
  `TOOLCHAIN` because a Python CLI with the same name can sit on PATH.
- Phase slices implemented: Phase 4 static mobile (APK/IPA) analysis; Phase 5 static
  desktop (PE/MSI/MSIX/Mach-O/macOS app) analysis; Phase 6 static network inventory,
  Nmap adapter (parser/argv only when the `nmap` binary exists) and bounded
  availability planning; Phase 7 offline supply-chain analysis (source archives,
  SBOM, container image layer tarballs) plus Trivy/Checkov/Semgrep adapters that
  report unavailable when the binary is absent; Phase 8 saved-record threat lookup
  and draft findings (no live feed fetch, no live AI model call); Phase 9 finding
  lifecycle, assignment, remediation and retest records plus SARIF/CSV/HTML/JSON
  reports; Phase 10 per-tenant monthly scan quota at the start gate and API-key
  rotation/revocation. A stdio MCP server (`apps/mcp-server/server.py`) exposes the
  contract tools, and `packages/` holds the client SDK, plugin schema and report
  template. See `docs/adr/0006`–`docs/adr/0023` and `docs/data-model/README.md`.

## Commands (verified working)
```bash
uv sync                 # deps; lockfile uv.lock
uv run pytest           # 319 tests; pythonpath = ["apps/api"] (pytest-only!)
uv run ruff check .     # lint  (B008 ignored for fastapi.Depends)
uv run ruff format --check .   # 197 files already formatted
uv run mypy apps/api/sentriqon_api   # strict; 85 files

uv run uvicorn --app-dir apps/api sentriqon_api.main:app --reload
uv run python scripts/run_worker.py --once        # drain queued scans
uv run python scripts/run_worker.py --tenant-id ten_x --scan-id scn_y

# create a tenant + credential, prints the API key once
uv run python scripts/bootstrap.py --tenant Acme --slug acme \
  --email admin@acme.test --name "Acme Admin" --role security_lead

# MCP server (stdio). Installable as a package; run via uvx or the entry point:
uvx --from . sentriqon mcp
# or, after install:
sentriqon mcp

# One-command setup after install (creates DB, migrates, bootstraps tenant,
# writes ~/.config/sentriqon/.env with mode 0600):
sentriqon setup --tenant Acme --slug acme --email admin@acme.test --name "Acme Admin"
# Optional: --role, --db, --artifacts, --force

# Version check:
sentriqon mcp -v
sentriqon setup -v

# Install the external scanner tools (not installed by default):
sentriqon setup install tools
# Optional: --tools-dir, --tool, --force

# Update package (after a new release):
uv tool upgrade sentriqon
# or: pipx upgrade sentriqon

# Apply pending DB migrations after an update:
sentriqon update
# Required env: SENTRIQON_TENANT_ID (tenant id). Optional: SENTRIQON_ACTOR
# (default "mcp"), SENTRIQON_DATABASE_URL, SENTRIQON_ARTIFACT_DIR (same as API).
# CORS: SENTRIQON_CORS_ALLOWED_ORIGINS (comma-separated). Empty = localhost only.
```
### Windows and macOS

The MCP server and CLI run on Windows and macOS. The external scanner tools and
the `bwrap`/`systemd-run` sandbox are Linux-only. On Windows use WSL2; on macOS
use a Linux VM or container. `sentriqon setup install tools` exits with a clear
message on non-Linux hosts.

`sentriqon_api` is **not installed**. Pytest resolves it via `pythonpath`;
uvicorn needs `--app-dir apps/api` (or `PYTHONPATH=apps/api`). Scripts do the same
via `sys.path` manipulation.

## The enforcement gate (do not weaken)
`services/scans.py::start_scan` creates a scan only if the plan is approved, the
target verified, the scope active+owned, the approval matching+unexpired, and an
engagement authorization active. Cross-tenant reads return **404**, not 403, so
existence never leaks.

The Phase 10 quota check runs **last** in `start_scan`, after the idempotent
replay return and after every gate check above, and raises `429 quota_exceeded`
(`services/quotas.py::check_scan_quota`). A refused request must not leak quota
state, and quota only refuses; it never allows a scan the gate would refuse.

`scanning/worker.py::_revalidate` re-checks the same conditions immediately
before execution, because approval or authorization can lapse between queueing
and running; it also refuses an `authenticated` plan with no auth profile
(`auth_profile_missing`). On violation the scan becomes `cancelled` with
`authorization revalidation failed: …`, no adapter runs, and a `scan.refused`
audit event is written. Tests: `tests/unit/test_scan_gate.py`,
`tests/integration/test_api_flow.py`, `tests/integration/test_scan_worker.py`.

Storage/auth decisions are in `docs/adr/0003-phase1-auth-and-storage.md`, the
scanning/egress decisions in `docs/adr/0004-phase2-scanning-and-egress.md`,
the contract-driven API/WebSocket decisions in
`docs/adr/0005-phase3-api-and-websocket.md`, and the later phase slices in
`docs/adr/0006`–`0014` plus `0020`–`0023`: API keys (salted PBKDF2) now; no OIDC or
SAML (the owner decided there is no identity provider); schema comes from Alembic
migrations and PostgreSQL row-level security, never `create_all`; a secret resolver
(`security/secrets.py`, `env://` and `vault://`) resolves `auth_profiles.secret_ref`;
workers are processes on this host, and the
file-based binary adapters (trivy/checkov/semgrep) run under bubblewrap
(`scanning/sandbox.py`, ADR-0014; refuse by default when `bwrap` is missing,
`SENTRIQON_SANDBOX_BINARY_TOOLS=0` allows the unsandboxed dev fallback);
`health()` version probes run under the same sandbox (no input file, no work
dir, 10s timeout, same 1 GiB cap); network tools keep the host network namespace
but reach the target only through the scoped loopback proxy (`scanning/proxy.py`),
and the in-process `EgressGuard` still checks every URL first; YAML OpenAPI and
live GraphQL/gRPC discovery are not supported yet. Do not silently finalize those.
The §25 decisions the owner gave are in ADR-0020; the ones still open are listed at
the end of this file.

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

## Phase 9 and 10 notes
- **Finding lifecycle** (`services/findings.py`): manual move to `resolved` is
  always refused (`retest_required`); only a passed or waived retest decides
  `resolved`. Manual move to `retest_pending` is refused
  (`retest_record_required`); use `request_retest` to create the record, which
  sends no traffic. `decide_retest(passed)` requires a `completed` scan for the
  same target and refuses (`finding_still_present`) when that scan still shows
  the same fingerprint or the same category + affected location.
  A retest scan must pass the normal gate (plan, approval, worker revalidation).
  No live target without scope, approval and worker revalidation.
- **Reports**: `json`, `html`, `sarif`, `csv` (no PDF; renderer choice is an open
  §25 decision).
- **Phase 10 quota**: `tenants.max_scans_per_month` (nullable; `None` = no cap,
  valid 1–100000), counted in the current UTC month. `check_scan_quota` locks
  the tenant row (`with_for_update()`, held to commit) so concurrent starts
  queue; the lock holds on PostgreSQL, SQLite ignores the clause, and the race
  is proven on PostgreSQL only (ADR-0012). Credential rotation issues a new
  credential for the same user/role and revokes the old one; the plaintext is
  returned once; rotating a revoked key is refused (`credential_revoked`).

## Toolchain gotchas
- SQLite drops `tzinfo` on round-trip. Always compare datetimes through `db.base.as_utc`, never raw `expires_at > now`.
- `ruff` B008 is configured to allow `fastapi.Depends`; role dependencies are module-level singletons in `api/v1/router.py` for the same reason.
- `ruff` isort uses `known-first-party = ["sentriqon_api"]`; without it, first-party imports are misgrouped.
- `main.py`, `scripts/run_worker.py`, `scripts/bootstrap.py` and `scripts/local_agent.py` run `db.migrate.upgrade_head()`. There is no `create_all` fallback in app code: a model change needs a new migration in `migrations/versions/`. Only `tests/conftest.py` still calls `create_all` for fast throwaway SQLite fixtures.
- Adapters must degrade when the tool is absent: `health()` reports `available=False`, `build_argv` raises `AdapterUnavailable`, and the worker records a failed `ToolRun` instead of crashing the scan loop.
- `mock-lab` is lab-only and must never be a production default (`DEFAULT_WEB_ADAPTERS` = `zap`, `nuclei`, `tls`).
- ZAP, Nuclei, testssl.sh, Schemathesis, Nmap, Trivy, Checkov and Semgrep adapters are unit-tested via their report parsers, and each one also has a recorded live lab run against the local lab fixture (ADR-0015, ADR-0017, ADR-0020). Nmap runs an unprivileged connect scan (`-sT --unprivileged`) through the scoped HTTP CONNECT proxy (`--proxies`); raw sockets and NSE scripts are not used, and the guard still refuses out-of-scope targets before any run. The recon/discovery adapters follow the same rule: unit tests in `tests/unit/test_recon_adapters.py` and `tests/unit/test_discovery_adapters.py`, plan/worker integration in `tests/integration/test_recon_flow.py`, the subfinder/httpx/naabu/katana live lab run in ADR-0029, the nikto/whatweb/ffuf/gobuster live lab run in ADR-0030, and the flag/parser audit against the installed tool versions in ADR-0031. The `ffuf`/`gobuster` wordlist is `apps/api/sentriqon_api/scanning/rules/discovery-small.txt` (small, bundled, directory-only; no password brute force, no DDoS/load tooling).
- Only OpenAPI **JSON**, GraphQL **SDL** and protobuf **source** are parsed. YAML OpenAPI returns `422 invalid_inventory` on purpose; do not "fix" it without adding a parser dependency and an ADR update.
- `auth_profiles` stores `secret_ref` only. A literal credential is rejected (`422 secret_ref_required`). `security/secrets.py` resolves `env://` and `vault://` refs at scan time; a ref that does not resolve refuses the scan. Never stash plaintext.
- WebSocket tests patch `scanning.egress.ip_is_blocked` to reach a loopback fixture server. That seam is **test-only**; loopback stays blocked in production.
- `tests/integration/test_proxy_tls_smoke.py` starts a real HTTPS fixture on loopback with a self-signed certificate and verifies a TLS handshake plus HTTP GET through `ScopedProxy`'s HTTP CONNECT listener. It uses the same test-only `egress.ip_is_blocked` loopback seam, so it runs on hosts with no LAN address (ADR-0032).
- The `bwrap` sandbox needs the `/lib` and `/lib64` binds (dynamic loader) and a `/bin` symlink (script shebangs). Sandbox bounds (ADR-0014): only the one binary file and the one artifact file bind; 1 GiB memory via `systemd-run` (missing `systemd-run` refuses the run), 500 MiB `/work` workspace killed mid-run when passed, 300s max run (worker revalidation `duration_exceeds_worker_limit`); one scan at a time via `.worker.lock` (`WorkerBusy`). Network tools run with `--share-net` and reach the target only through the one-shot loopback proxy in `scanning/proxy.py`, which re-checks the guard and pins DNS (ADR-0020). Nmap uses the same proxy path with an unprivileged connect scan (`-sT --unprivileged` plus `--proxies`), not raw sockets. Version probes (`health()`) use the same sandbox without an input file or work dir; with no `bwrap`/`systemd-run` a probe reports no version (tool shows available with its pin) but a scan still refuses.

## Delivery constraints
- **One phase at a time, in order** (§22: 0 Foundation → 10 Commercial Hardening). Phases 1–10 slices are implemented and committed, together with migrations, RLS, secret resolution, the scoped network sandbox, the Local Agent, the billing ledger, per-minute rate limits and two restore drills (ADR-0021–0023). Still open and owner-only: an independent human pen-test, independent review, legal review, remote object storage and the §26 production approval. Do not finalize or claim those.
- **MVP is a vertical slice** (§23), not "all engines at once".
- Control plane is a **modular monolith**; split services only when justified.
- §25 decisions given by the owner (ADR-0020, ADR-0022, ADR-0027): deployment over MCP; no AI provider (`na`); no identity provider, so no OIDC/SAML/MFA; Local Agent runs the whole worker process; no Burp/Nessus; OS/disk-level encryption at rest (host-managed keys); systemd production units; two-step remediation approval (`security_lead` then `tenant_admin`); 365-day default evidence retention. ADR-0028 completes the remaining technical slice: `/metrics` and `/readyz` monitoring endpoints with sample alerts (`docs/operations/monitoring.md`), plugin signing tool `scripts/plugin_signing.py` (operator-owned key, `SENTRIQON_PLUGIN_PUBLIC_KEY`), opt-in assignment webhook (`SENTRIQON_NOTIFICATION_WEBHOOK_URL`), and the bounded availability runner with injected transport; the owner stated billing/selling/renting is not needed, so payment provider stays ledger-only. The license file is restored as GNU AGPLv3 (`LICENSE`, ADR-0025). §26 preparation (review-ready threat model, readiness checklist, runtime prerequisites, adapter license register, SBOM generator, legal drafts, adversarial security suite, CI dependency scanning, API E2E flow, and real PostgreSQL RLS API proof) is in ADR-0025/ADR-0026 and `docs/operations/production-readiness.md`; still open: remote object storage, independent human pen-test, independent review, legal review and the §26 production approval.

## Testing (§18)
- Layers so far: unit (keys, gate, egress, redaction, adapter argv/parsers, scope rules, OpenAPI/GraphQL/proto inventory, WebSocket contract and live handshake, finding lifecycle, quotas) + contract (MCP schemas) + integration (HTTP flow, roles, tenant isolation, worker→findings→report, revalidation refusal, inventory ingest → API scan → test plan, remediation flow, quota flow).
- **Lab fixtures only** (Juice Shop, WebGoat, crAPI, local mocks, sample binaries). Never point suites at public third-party targets.
- Release gates add SBOM, dependency/container scans, MCP schema back-compat, Postgres migration tests and backup/restore.

## Naming / legal
- "Sentriqon", the GitHub slug and `sentriqon.com/.dev/.io` are **unverified proposals**. Confirm availability and trademark status before public use.
