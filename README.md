# Sentriqon

**Universal Security Intelligence & Testing Platform**  
*One Platform. Every Attack Surface. Verified Security.*

> **Status: Phases 1–10 implemented (bounded slices).**  
> The enforcement core, scanning pipeline, finding lifecycle, reporting, MCP server, read-only dashboard, and tenant governance controls are implemented.  
> Nothing here scans the Internet: every check is bound by verified target ownership, approved scope, engagement authorization, and execution-time worker revalidation. Production §26 gates (independent human pen-test, independent technical review, legal counsel review, remote object storage, and owner §26 sign-off) remain open — **do not assess external or production systems without explicit authorization and §26 completion.**

---

## Table of Contents

- [What Sentriqon Is & Use Cases](#what-sentriqon-is--use-cases)
- [Architecture & Safety Model](#architecture--safety-model)
- [Features & Supported Tools (25 Adapters)](#features--supported-tools-25-adapters)
- [Quick Setup (PyPI)](#quick-setup-pypi)
- [How to Use](#how-to-use)
  - [1. MCP Server (`sentriqon mcp`)](#1-mcp-server-sentriqon-mcp)
  - [2. REST API + Worker (Full Scan Workflow)](#2-rest-api--worker-full-scan-workflow)
  - [3. Read-Only Dashboard](#3-read-only-dashboard)
  - [4. CLI Utilities, Local Agent & Scheduled Scans](#4-cli-utilities-local-agent--scheduled-scans)
- [Configuration (Environment Variables)](#configuration-environment-variables)
  - [Config Files](#config-files)
- [RBAC Roles & REST API Surface](#rbac-roles--rest-api-surface)
- [Local Development & Testing](#local-development--testing)
- [Deployment, Operations & Documentation](#deployment-operations--documentation)
- [License](#license)

---

## What Sentriqon Is & Use Cases

Sentriqon is a scope-enforced security testing control plane and worker platform built around a modular-monolith FastAPI API, an isolated worker process, a stdio MCP server, and a static read-only dashboard.

### Primary Use Cases

1. **Authorized Web & API Assessment (Lab / Staging)**  
   Run controlled web, TLS, OpenAPI/GraphQL/Protobuf contract analysis, Schemathesis API testing, RFC 6455 WebSocket workflow verification, bounded recon and directory discovery against explicitly verified targets through a scoped loopback proxy (`zap`, `nuclei`, `tls`, `api-inventory`, `schemathesis`, `websocket`, `subfinder`, `httpx`, `naabu`, `katana`, `nikto`, `whatweb`, `ffuf`, `gobuster`, plus `mock-lab` for offline lab demos).
2. **Contract-Driven Discovery (No Blind Probing)**  
   Ingest customer-supplied OpenAPI JSON specs, GraphQL SDL schemas, `.proto` definitions, and documented WebSocket message workflows (`POST /api/v1/inventory`, `POST /api/v1/ws-contracts`) to build an auditable asset inventory and test plan without brute-force path guessing.
3. **Offline Static Artifact & Supply-Chain Analysis**  
   Analyze uploaded artifacts locally inside a bubblewrap (`bwrap`) + `systemd-run` sandbox without outbound network access:
   - **Mobile**: Android APK and iOS IPA (`mobile-static`)
   - **Desktop**: Windows PE/MSI/MSIX and macOS Mach-O/app bundles (`desktop-static`)
   - **Supply Chain / IaC / SAST**: source archives, SBOMs, container layer tarballs, Dockerfiles, Kubernetes manifests, CI workflows (`supply-chain-static`, `trivy`, `checkov`, `semgrep`)
   - **Network & Availability**: declared CIDR/host/port inventory validation (`network-inventory`) and bounded availability load-plan validation (`availability`)
4. **Saved-Record Threat Context & Draft Remediation**  
   Correlate stored findings against saved CVE, KEV, EPSS, and OSV records (`threat-intel-static`, `/api/v1/threat-lookup`, `/api/v1/finding-drafts`) to produce non-authoritative remediation drafts with no live external AI calls or live feed fetches.
5. **Auditable Vulnerability Lifecycle & Compliance Reporting**  
   Manage findings through strict state transitions (`new` → `triaged` → `validated` → `remediation_proposed` → `fix_in_progress` → `retest_pending` → `resolved`), two-step remediation approvals (`security_lead` then `tenant_admin`), retest-gated closure, redacted/hashed evidence, tamper-evident audit trails, and `json`, `html`, `sarif`, `csv`, and `pdf` reports.
6. **AI / IDE Integration via MCP (`sentriqon mcp`)**  
   Expose narrow, ID-only MCP tools to Claude Desktop, Cursor, or other stdio MCP clients while enforcing the exact same tenant isolation, scan gate, and audit log as the REST API.
7. **Multi-Tenant Governance**  
   Enforce PostgreSQL Row-Level Security (RLS), salted PBKDF2 API keys with rotation/revocation, monthly scan quotas, per-minute rate limits, evidence retention policies (365-day default), and ledger-only invoicing records.

---

## Architecture & Safety Model

Four core invariants are enforced in code, not prose:

1. **The Start Gate (`services/scans.py::start_scan`)**  
   `POST /api/v1/scans` (and `sentriqon_scan_start`) creates a scan only when the plan is approved, target ownership is verified, the scope is active/unexpired and matches the target, the approval matches and is unexpired, an engagement authorization is active, and the tenant's monthly scan quota allows it. Cross-tenant reads return `404` so resource existence never leaks.
2. **Execution-Time Revalidation (`scanning/worker.py::_revalidate`)**  
   Nothing in the API or MCP process executes a scanner. Scans run only in `scripts/run_worker.py` (one scan at a time via `.worker.lock`), which re-validates every authorization, scope, approval, and `auth_profile` (`env://` / `vault://` secret ref) immediately before execution. If anything lapsed in the queue, the scan is marked `cancelled` (`scan.refused`) with no adapter run.
3. **Egress Allowlist & Sandbox (`scanning/egress.py`, `scanning/sandbox.py`, `scanning/proxy.py`)**  
   - `EgressGuard` restricts network activity to approved hosts, URL prefixes, ports, and schemes (`http`, `https`, `ws`, `wss`), resolves DNS immediately before use, and blocks loopback, link-local, multicast, reserved, and cloud metadata addresses (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`). Private ranges require `allow_private` on a `lab`/`local` scope.
   - File-based binary tools (`trivy`, `checkov`, `semgrep`) execute under `bwrap` + `systemd-run` (1 GiB RAM cap, 500 MiB `/work` cap, 300s timeout; refuses by default if `bwrap` or `systemd-run` is missing unless `SENTRIQON_SANDBOX_BINARY_TOOLS=0` is explicitly set for dev).
   - Network tools route exclusively through the one-shot scoped loopback proxy (`scanning/proxy.py`) with pinned DNS. The proxy offers both an HTTP CONNECT listener and a SOCKS5 CONNECT listener (used by `naabu`); both apply the same `EgressGuard` check. `nmap` runs its unprivileged connect scan (`-sT --unprivileged`) through the HTTP CONNECT proxy via `--proxies`; raw sockets and NSE scripts are not used.
4. **Contracts, Not Probing; Evidence Before Claims**  
   API and WebSocket adapters operate only on customer-supplied contracts. Findings require evidence, tool provenance, and confidence; evidence is redacted and SHA-256 hashed before storage. Adapters build fixed `argv` lists with `shell=False`.

---

## Features & Supported Tools (25 Adapters)

All 25 adapters are registered in [`apps/api/sentriqon_api/scanning/registry.py`](./apps/api/sentriqon_api/scanning/registry.py). When an external CLI binary is missing from `PATH` / `SENTRIQON_TOOLS_DIR`, `GET /api/v1/plugins` reports `available=false` and the worker records a failed `ToolRun` cleanly without crashing.

| Surface | `plugin_id` | Tool / Adapter | Asset Types | Capabilities & Execution Mode |
|---|---|---|---|---|
| **Lab** | `mock-lab` | Sentriqon Lab Adapter | `web`, `api` | Deterministic fixed findings, zero network I/O (lab-only; never a production default) |
| **Web** | `zap` | OWASP ZAP | `web`, `api` | `passive_scan`, `bounded_active_scan`, `authenticated_scan` (external binary via scoped proxy) |
| **Web** | `nuclei` | ProjectDiscovery Nuclei | `web`, `api` | `passive_scan`, `bounded_active_scan` (external binary via scoped proxy) |
| **Web / TLS** | `tls` | testssl.sh | `web`, `api`, `network` | `tls_configuration` (external binary via scoped proxy) |
| **Recon** | `subfinder` | ProjectDiscovery Subfinder | `web` | `subdomain_enumeration` (external binary via scoped proxy; `execute()` now takes a fast path and returns no findings without running subfinder, so it no longer retries refused passive sources) |
| **Recon** | `httpx` | ProjectDiscovery httpx | `web`, `api` | `web_probe`, `technology_detection` (external binary via scoped proxy; binary resolved only from `SENTRIQON_TOOLS_DIR`) |
| **Recon** | `naabu` | ProjectDiscovery Naabu | `network` | `port_scan` (external binary via SOCKS5 scoped proxy; unprivileged connect scan only, targets passed on stdin) |
| **Recon** | `katana` | ProjectDiscovery Katana | `web` | `web_crawl`, `endpoint_discovery` (external binary via scoped proxy; fixed crawl depth 2, out-of-scope results dropped) |
| **Discovery** | `nikto` | Nikto | `web` | `web_server_scan`, `misconfiguration_detection` (external binary via scoped proxy; tuning fixed to informational checks `123`) |
| **Discovery** | `whatweb` | WhatWeb | `web` | `technology_fingerprint` (external binary via scoped proxy; aggression level fixed at 1) |
| **Discovery** | `ffuf` | FFUF | `web` | `directory_discovery` (external binary via scoped proxy; bounded rate/timeout; directory-only with the bundled wordlist, no password brute force) |
| **Discovery** | `gobuster` | Gobuster | `web` | `directory_discovery` (external binary via scoped proxy; bounded delay/timeout; `dir` mode only with the bundled wordlist, no password/vhost/DNS/fuzz modes) |
| **API** | `api-inventory` | Sentriqon API Inventory | `api`, `web` | `api_inventory`, `schema_review` (in-process OpenAPI JSON, GraphQL SDL, `.proto`) |
| **API** | `schemathesis` | Schemathesis | `api`, `web` | `api_schema_testing`, `bounded_active_scan` (external binary via scoped proxy) |
| **WebSocket** | `websocket` | Sentriqon WebSocket Tester | `web`, `api` | `websocket_handshake`, `websocket_message_contract` (RFC 6455 against documented workflow) |
| **Mobile** | `mobile-static` | Sentriqon Mobile Static | `android`, `ios` | `android_manifest`, `android_component_exposure`, `ios_info_plist`, `ios_ats`, `macho_header` (offline) |
| **Desktop** | `desktop-static` | Sentriqon Desktop Static | `windows`, `macos` | `pe_header`, `pe_hardening`, `pe_authenticode_presence`, `pe_imports`, `pe_dotnet`, `msi_summary`, `appx_manifest`, `macho_header`, `macos_app_bundle` (offline) |
| **Network** | `network-inventory` | Sentriqon Network Inventory | `network` | `declared_host_inventory`, `declared_cidr_validation`, `declared_port_exposure` (offline) |
| **Network** | `nmap` | Nmap | `network` | `port_scan`, `service_version` (external binary; unprivileged `-sT` connect scan through the scoped HTTP CONNECT proxy, no raw sockets) |
| **Availability** | `availability` | Controlled Availability | `web`, `api`, `availability` | `load_budget_validation`, `ramp_plan`, `bounded_run`, `auto_stop`, `k6_summary_parse` |
| **Supply Chain** | `supply-chain-static` | Sentriqon Supply-Chain Static | `source`, `cloud` | `source_archive_inventory`, `secret_pattern_scan`, `dangerous_pattern_scan`, `ci_workflow_permissions`, `dockerfile_review`, `sbom_inventory`, `container_image_config`, `iac_template_review` (offline) |
| **Supply Chain** | `trivy` | Trivy | `source`, `cloud` | `vulnerability_scan`, `secret_scan`, `config_scan`, `sbom_generation` (sandboxed binary) |
| **IaC** | `checkov` | Checkov | `cloud`, `source` | `iac_policy_scan`, `kubernetes_manifest_scan`, `dockerfile_scan` (sandboxed binary) |
| **SAST** | `semgrep` | Semgrep | `source` | `sast_pattern_scan` (sandboxed binary) |
| **Intelligence** | `threat-intel-static` | Sentriqon Threat Context | `source`, `cloud`, `web`, `api` | `saved_threat_lookup`, `cve_context_match`, `kev_context_match`, `epss_context_signal`, `osv_context_match`, `finding_drafts` (offline saved records) |

> **Pinned external tools:** Set `SENTRIQON_TOOLS_DIR=~/.local/sentriqon-tools` (or install binaries onto `PATH`) so `health()` and `GET /api/v1/plugins` detect pinned binaries (`<tools_dir>/<tool>/<version>/`). `scanning/toolchain.py` pins all 16 tools: `tls` 3.2.3, `nmap` 7.95, `schemathesis` 3.39.0, `trivy` 0.58.0, `checkov` 3.2.0, `semgrep` 1.80.0, `zap` 2.15.0, `nuclei` 3.3.0, `subfinder` 2.6.6, `httpx` 1.6.9, `naabu` 2.3.1, `katana` 1.1.0, `nikto` 2.5.0, `whatweb` 0.5.5, `ffuf` 2.1.0, and `gobuster` 3.6 (`gobuster version` prints `3.6` for the v3.6.0 release). All 16 are installed on this host under `~/.local/sentriqon-tools/<tool>/<version>/` and report `available=True` through `health()`. `sentriqon setup install tools` (or `python3 scripts/install_pinned_tools.py` from a checkout) installs every pinned tool in that layout, checks archive SHA-256 values, and applies the nikto JSON reporter patch and the whatweb wrapper/gems patch; use `--tools-dir`, `--tool`, and `--force` as needed. Install and live lab-run records are in ADR-0015, ADR-0017, ADR-0020, ADR-0029 (recon set), ADR-0030 (discovery set), ADR-0031 (flag and parser audit), and ADR-0032 (TLS smoke test). Re-run the local lab fixture checks with `uv run python scripts/run_recon_lab.py` (auto-detects a LAN IPv4; use `--host`, `--port 0`, or `--adapter` as needed).
>
> **Trivy source note:** The Trivy 0.58.0 installer source is the SHA-256-pinned layer of the official `ghcr.io/aquasecurity/trivy:0.58.0` Linux amd64 image. The old GitHub release tarball URL for 0.58.0 returns HTTP 404 because old release assets were removed. The installer verifies the layer digest and checks `trivy --version` after extraction.
>
> **Discovery tool local notes:** `nikto/2.5.0/nikto.pl` has a local patch to `plugins/nikto_report_json.plugin` (`JSON::PP->new` and single-encoded `msg`; upstream 2.5.0 writes invalid JSON or exits 255). `whatweb/0.5.5/whatweb` uses `#!/usr/bin/env sh` and vendored `addressable`/`public_suffix` gems under `gems/`; WhatWeb `--proxy` takes `host:port` (the adapter strips the scheme). `gobuster` 3.6 `dir` has no `--format` flag, so the adapter parses its text lines (`path (Status: N) [Size: N]`); the `ffuf` report is JSON. `nikto` runs with fixed informational tuning `123` and `-nointeractive`; `whatweb` runs at aggression level 1.
>
> **Bundled discovery wordlist:** `apps/api/sentriqon_api/scanning/rules/discovery-small.txt` is a small directory/path wordlist shipped with the repo and bound read-only for `ffuf` and `gobuster`. It is never a password/credential list, and the adapters expose no mode to load another wordlist.

---

## Quick Setup (PyPI)

Requires **Python ≥ 3.12** and [`uv`](https://docs.astral.sh/uv/) or [`pipx`](https://pipx.pypa.io/).

```bash
# 1. Install the published package from PyPI
uv tool install sentriqon
# or: pipx install sentriqon

# 2. One-command setup:
#    - Creates SQLite DB (~/.local/share/sentriqon/sentriqon.db) & artifacts dir (mode 0700)
#    - Runs Alembic migrations
#    - Bootstraps a tenant + credential (prints the API key once)
#    - Writes ~/.config/sentriqon/.env (mode 0600) with the database URL,
#      artifact dir and tenant id, so `sentriqon mcp` needs no manual env vars
sentriqon setup --tenant Acme --slug acme --email admin@acme.test --name "Acme Admin"
# Optional flags: --role (tenant_admin|security_lead|security_analyst|auditor), --db, --artifacts, --force

# 3. Install the external scanner tools (not installed by default)
#    Installs all 16 pinned tools into ~/.local/sentriqon-tools/<tool>/<version>/
sentriqon setup install tools
# Optional flags: --tools-dir, --tool (repeatable), --force

# 4. Start the stdio MCP server
sentriqon mcp

# Check installed version
sentriqon mcp -v
sentriqon setup -v

# Check the local setup (config mode, DB migrations, artifact dir, tools, sandbox)
sentriqon doctor

# Upgrade to a newer PyPI release and apply pending DB migrations
uv tool upgrade sentriqon   # or: pipx upgrade sentriqon
sentriqon update --check    # show pending migrations, change nothing
sentriqon update            # backup SQLite first, then migrate
```

### Windows and macOS

The MCP server and CLI run on Windows and macOS. The external scanner tools and the `bwrap`/`systemd-run` sandbox are Linux-only. On Windows use WSL2; on macOS use a Linux VM or container. `sentriqon setup install tools` exits with a clear message on non-Linux hosts.

### MCP Client Config (Claude Desktop / Cursor)

After running `sentriqon setup`, run `sentriqon mcp setup` to detect installed MCP clients (Claude Desktop, Claude Code, Cursor, VS Code, Windsurf, Cline, Roo Code, Continue, Zed, JetBrains, Gemini CLI, Codex, Copilot CLI, OpenCode, Goose) on Windows, macOS and Linux, select the ones to register, and save with a `.bak` backup. `sentriqon setup` also offers this at the end unless `--no-mcp` is passed.

Or register manually (no `env` block is needed unless overriding `~/.config/sentriqon/.env`):

```json
{
  "mcpServers": {
    "sentriqon": {
      "command": "sentriqon",
      "args": ["mcp"]
    }
  }
}
```

---

## How to Use

### 1. MCP Server (`sentriqon mcp`)

The stdio JSON-RPC 2.0 server (`apps/mcp-server/sentriqon_mcp/server.py`) uses `SENTRIQON_TENANT_ID` (from `~/.config/sentriqon/.env` or environment) and `SENTRIQON_ACTOR` (default `mcp`). All arguments accept IDs/enums only (`additionalProperties: false` — no shell commands, URLs, or secrets).

| Tool | Purpose | Required Arguments |
|---|---|---|
| `sentriqon_scan_start` | Start an already-approved scan through the enforcement gate | `plan_id`, `approval_id`, `idempotency_key` |
| `sentriqon_threat_lookup` | Match a finding against saved threat/SBOM artifacts | `finding_id` *(optional: `threat_artifact_id`, `sbom_artifact_id`, `artifact_id`)* |
| `sentriqon_remediation_generate` | Draft non-authoritative remediation notes (never deploys) | `finding_id` *(optional: `threat_artifact_id`, `sbom_artifact_id`, `artifact_id`)* |
| `sentriqon_retest_create` | Create a retest record for a `fix_in_progress` finding | `finding_id`, `build_ref` |
| `sentriqon_report_generate` | Generate a `json`, `html`, `sarif`, `csv`, or `pdf` report for a scan | `scan_id` *(optional: `format`, default `json`)* |
| `sentriqon_quota_status` | Read-only monthly scan quota usage for the tenant | *(none)* |
| `sentriqon_billing_summary` | Read-only ledger-only invoice summary for the tenant | *(none)* |
| `sentriqon_targets_list` | Read-only target list for the tenant | *(none)* |
| `sentriqon_scopes_list` | Read-only scope list, optional target filter | *(optional: `target_id`)* |
| `sentriqon_scan_plans_list` | Read-only scan plan list, optional status filter | *(optional: `status`)* |
| `sentriqon_findings_list` | Read-only finding list, optional ID/enum filters | *(optional: `scan_id`, `severity`, `status`)* |
| `sentriqon_reports_list` | Read-only report list, optional scan filter | *(optional: `scan_id`)* |
| `sentriqon_audit_list` | Read-only recent audit events | *(optional: `limit`)* |

From a source checkout without installing globally, you can also run:
```bash
uvx --from . sentriqon mcp
# or: SENTRIQON_TENANT_ID=ten_xxx uv run python apps/mcp-server/server.py
```

---

### 2. REST API + Worker (Full Scan Workflow)

To run the full HTTP control plane and scan worker from a repo checkout:

1. **Install dependencies and bootstrap a tenant:**
   ```bash
   uv sync
   uv run python scripts/bootstrap.py --tenant Acme --slug acme \
     --email admin@acme.test --name "Acme Admin" --role security_lead
   # Save the printed API key (sq_...) — it is shown once.
   ```
2. **Start the API server** (remember `--app-dir apps/api` because `sentriqon_api` is loaded from `apps/api`):
   ```bash
   uv run uvicorn --app-dir apps/api sentriqon_api.main:app --reload
   ```
3. **Authorize, plan, and queue a scan via HTTP (`X-API-Key: sq_...`):**
   - `POST /api/v1/targets` → register target (`web`, `api`, `android`, `ios`, `windows`, `macos`, `network`, `source`, `cloud`, `availability`, etc.)
   - `GET /api/v1/targets/{id}/verification-instructions` → DNS TXT, HTTP file and meta-tag proof values (write roles only)
   - `POST /api/v1/targets/{id}/verify` → verify ownership with the returned `verification_token`
   - `POST /api/v1/targets/{id}/reverify` → reset to `pending` and issue a fresh verification token
   - `POST /api/v1/scopes` → define allowed hosts, URL prefixes, ports, environment, categories, and rate caps
   - `POST /api/v1/scopes/check` → preview `EgressGuard` on one URL without creating a plan or scan (audited as `scope.check`)
   - `POST /api/v1/authorizations` → attach written engagement authorization (`evidence_ref`, `expires_at`)
   - *(Optional)* `POST /api/v1/inventory`, `POST /api/v1/ws-contracts`, `POST /api/v1/artifacts`, `POST /api/v1/auth-profiles` (secret refs like `env://...` or `vault://...` only)
   - `POST /api/v1/scan-plans` → propose a scan plan (`profile`, `environment`, `adapter_ids`, `auth_profile_id`)
   - `POST /api/v1/scan-plans/{id}/approve` → approve plan (`security_lead`)
   - `POST /api/v1/scans` → pass `{plan_id, approval_id, idempotency_key}` through the gate to queue the scan
4. **Execute queued scans in the worker process:**
   ```bash
   uv run python scripts/run_worker.py --once
   # or target a single queued scan:
   uv run python scripts/run_worker.py --tenant-id ten_x --scan-id scn_y
   ```
5. **Triage findings, retest, and generate reports:**
   - `GET /api/v1/findings` and `GET /api/v1/findings/{id}` (includes redacted evidence)
   - `GET /api/v1/scans/{id}/diff?base_scan_id={base}` → new, fixed and persisting findings between two scans
   - `POST /api/v1/findings/{id}/transition` (`new` → `triaged` → `validated` → `remediation_proposed` → `fix_in_progress`)
   - `POST /api/v1/findings/{id}/remediations` + two-step approval (`POST .../approve` by `security_lead` then `tenant_admin`)
   - `POST /api/v1/findings/{id}/retests` → run a new gated scan → `POST /api/v1/findings/{id}/retests/decide` (manual move to `resolved` is refused without a passed/waived retest)
   - `POST /api/v1/reports` (`json`, `html`, `sarif`, `csv`, `pdf`) → `GET /api/v1/reports/{id}`

---

### 3. Read-Only Dashboard

The static dashboard in [`apps/dashboard/`](./apps/dashboard/README.md) runs on port `8001` (avoiding conflict with the API on `8000`) and displays health/version, monthly quota, per-minute rate limits, evidence retention, billing invoices, and filterable findings. The API key stays in browser tab memory only (`never` persisted to `localStorage`).

```bash
python3 -m http.server 8001 --directory apps/dashboard
```

Open `http://127.0.0.1:8001` in your browser and enter your API base (`http://127.0.0.1:8000`) and `X-API-Key`. Localhost/127.0.0.1 origins are allowed by default; for other origins set `SENTRIQON_CORS_ALLOWED_ORIGINS`.

---

### 4. CLI Utilities, Local Agent & Scheduled Scans

**`sentriqon doctor`** checks one local install and prints `ok:`, `warn:` or `fail:` lines. It checks the config file mode (0600), database reachability and migration state (current equals head), artifact dir writability, tools dir presence, and `bwrap`/`systemd-run` on Linux. It exits `0` when there is no `fail:` line and `1` otherwise. Warnings do not fail the command.

**`sentriqon update`** has two modes. `sentriqon update --check` prints the current and head migration revision and changes nothing. A normal `sentriqon update` copies a file-backed SQLite database to `<db>.bak-<UTC timestamp>` before migrating, unless `--no-backup` is passed. PostgreSQL has no automatic backup from this command; use your normal database backup.

**`sentriqon agent enroll`** issues one scoped API key for the Local Agent process. It needs an admin API key from `--api-key` or `SENTRIQON_API_KEY`, and an API base from `--api-base` or `SENTRIQON_API_URL` (default `http://127.0.0.1:8000`). `--role` is `security_analyst` (default) or `security_lead`. It posts to `POST /api/v1/tenant/agent-enroll`, writes `~/.config/sentriqon/agent.env` with mode 0600, and refuses to overwrite unless `--force` is passed. The key is printed once by the API and is not printed by the CLI. `scripts/local_agent.py` loads `agent.env` (or the path in `SENTRIQON_AGENT_ENV`) with `setdefault`, so real environment variables win.

**Terminal workflow commands** call the REST API with the same gate and `X-API-Key`. They read `SENTRIQON_API_KEY` and `SENTRIQON_API_URL` from the process environment only; they do not load `agent.env` or `~/.config/sentriqon/.env` for these two values.

```bash
export SENTRIQON_API_URL=http://127.0.0.1:8000
export SENTRIQON_API_KEY=sq_...
sentriqon findings list [--scan-id ID] [--severity critical|high|medium|low|info]
sentriqon scans status SCAN_ID
sentriqon scan start --plan-id PLAN_ID --approval-id APPROVAL_ID [--idempotency-key KEY]
sentriqon report SCAN_ID [--format json|html|sarif|csv|pdf] [--output PATH]
```

`sentriqon scan start` sends `{plan_id, approval_id, idempotency_key}` and generates an idempotency key when omitted. `sentriqon report` creates the report and writes the response bytes to `--output`, or to stdout when no file is given.

**Scheduled scans** use `scripts/run_scheduled_scans.py`. It finds approved scan plans with a valid, unexpired approval and calls the normal `start_scan` gate with the idempotency key `schedule:<plan_id>:<approval_id>:<period-key>`. The default period key is the current UTC date, so running the script again on the same day returns the existing scan. `--tenant-id` limits one tenant; `--period-key` overrides the period. The script only queues scans and never runs a scanner; the worker still revalidates before execution. Production units are `deploy/systemd/sentriqon-scan.service` and `sentriqon-scan.timer` (hourly, idempotent per UTC day).

| Script / command | Purpose |
|---|---|
| `scripts/bootstrap.py` | Create initial tenant, user, and API key (prints key once) |
| `scripts/run_worker.py` | Execute queued scans (`--once`, or `--tenant-id` + `--scan-id`) |
| `scripts/local_agent.py` | Local Agent launcher (`--once` / `--serve`) binding loopback for local targets (ADR-0020); loads `agent.env` when present |
| `scripts/plugin_signing.py` | Ed25519 `keygen` / `sign` / `verify` for operator-signed plugin manifests (ADR-0028) |
| `scripts/generate_sbom.py` | Generate CycloneDX 1.5 SBOM (`--output sbom.cdx.json`) from installed metadata |
| `scripts/restore_drill.py` | PostgreSQL `pg_dump` / `pg_restore` + artifact SHA-256 verification drill (ADR-0021–0023) |
| `scripts/run_retention.py` | Purge expired artifact bytes based on `evidence_retention_days` while keeping scan/finding records |
| `scripts/run_billing.py` | Generate idempotent monthly ledger-only invoices (`--tenant-id`, `--period`) |
| `scripts/run_scheduled_scans.py` | Queue scans for approved plans with a valid approval, once per plan/approval/period (`--tenant-id`, `--period-key`) |
| `sentriqon doctor` | Check config permissions, database migrations, artifact dir, tools dir and sandbox helpers |
| `sentriqon update` / `update --check` | Check or apply pending migrations (SQLite backup taken before applying) |
| `sentriqon agent enroll` | Issue a scoped Local Agent API key and write `~/.config/sentriqon/agent.env` (mode 0600) |
| `sentriqon findings list` / `scans status` / `scan start` / `report` | REST workflow commands (same gate and API key as other clients) |

---

## Configuration (Environment Variables)

Settings are read from environment variables first, then `~/.config/sentriqon/.env`, then defaults (see [`apps/api/sentriqon_api/config.py`](./apps/api/sentriqon_api/config.py)).

### Config Files

- **`~/.config/sentriqon/.env`** is written by `sentriqon setup` (the config dir is mode 0700 and the file is mode 0600). It contains `SENTRIQON_DATABASE_URL`, `SENTRIQON_ARTIFACT_DIR` and `SENTRIQON_TENANT_ID`. It does not contain the API key; `sentriqon setup` prints the key once. Real environment variables override values in this file. The API, worker, MCP server, `sentriqon doctor`, `sentriqon update` and `scripts/local_agent.py` read it through `load_settings()`. The REST workflow commands and `sentriqon agent enroll` read API URL and key from environment variables only.
- **`~/.config/sentriqon/agent.env`** is written by `sentriqon agent enroll` (mode 0600). It contains `SENTRIQON_API_URL`, `SENTRIQON_API_KEY`, `SENTRIQON_TENANT_ID` and `SENTRIQON_ENVIRONMENT=local`. Only `scripts/local_agent.py` loads it (override the path with `SENTRIQON_AGENT_ENV`), and existing environment variables take precedence. The REST workflow commands do not load this file.

Settings table:

| Variable | Default | Description |
|---|---|---|
| `SENTRIQON_DATABASE_URL` | `sqlite:///./sentriqon.db` | SQLAlchemy URL (`postgresql+psycopg://...` for production PostgreSQL) |
| `SENTRIQON_ENVIRONMENT` | `development` | Runtime environment (`development`, `local`, `staging`, `production`) |
| `SENTRIQON_ARTIFACT_DIR` | `./artifacts` | Directory for tenant-scoped uploaded artifacts & reports |
| `SENTRIQON_MAX_ARTIFACT_BYTES` | `209715200` (200 MiB) | Maximum artifact upload size |
| `SENTRIQON_SANDBOX_BINARY_TOOLS` | `1` | Enforce `bwrap` + `systemd-run` sandbox on binary tools (`0` allows unsandboxed dev fallback) |
| `SENTRIQON_TOOLS_DIR` | `""` | Optional folder containing pinned tool binaries (`<tool>/<version>/`) |
| `SENTRIQON_NOTIFICATION_WEBHOOK_URL` | `""` | Opt-in webhook URL for finding assignment notifications (IDs/timestamps/actor only) |
| `SENTRIQON_PLUGIN_PUBLIC_KEY` | `""` | Path to operator Ed25519 PEM public key for plugin manifest signature verification |
| `SENTRIQON_CORS_ALLOWED_ORIGINS` | `""` | Comma-separated allowed CORS origins; empty allows localhost/127.0.0.1 only |
| `SENTRIQON_TENANT_ID` | `""` | Tenant ID used by `sentriqon mcp` (written automatically by `sentriqon setup`) |
| `SENTRIQON_ACTOR` | `mcp` | Actor name recorded in audit logs for `sentriqon mcp` tool calls |
| `SENTRIQON_AVAILABILITY_HTTP_TRANSPORT` | `0` | Set to `1` to give the bounded availability runner the live HTTP transport (still limited by the profile, budget and stop rules) |
| `SENTRIQON_API_URL` | `http://127.0.0.1:8000` | REST base used by `sentriqon findings/scans/scan/report` and `sentriqon agent enroll` |
| `SENTRIQON_API_KEY` | `""` | API key used by the REST workflow commands and `sentriqon agent enroll` |

---

## RBAC Roles & REST API Surface

### Roles

`tenant_admin` · `security_lead` · `security_analyst` · `auditor`

### Endpoints

All `/api/v1/*` routes require `X-API-Key`.

| Group | Endpoints |
|---|---|
| **Operations** | `GET /healthz` · `GET /readyz` · `GET /metrics` |
| **Targets, Scopes & AuthZ** | `POST /api/v1/targets` · `GET /api/v1/targets` · `GET /api/v1/targets/{id}/verification-instructions` · `POST /api/v1/targets/{id}/verify` · `POST /api/v1/targets/{id}/reverify` · `POST /api/v1/scopes` · `POST /api/v1/scopes/check` · `POST /api/v1/authorizations` |
| **Contracts, Artifacts & Auth** | `POST /api/v1/inventory` · `POST /api/v1/ws-contracts` · `GET /api/v1/targets/{id}/assets` · `POST /api/v1/artifacts` · `GET /api/v1/artifacts` · `GET /api/v1/artifacts/{id}` · `POST /api/v1/auth-profiles` |
| **Plans & Scans** | `POST /api/v1/scan-plans` · `POST /api/v1/scan-plans/{id}/approve` · `POST /api/v1/scans` · `GET /api/v1/scans/{id}` · `GET /api/v1/scans/{id}/diff?base_scan_id={base}` · `POST /api/v1/scans/{id}/cancel` |
| **Findings & Lifecycle** | `GET /api/v1/findings` · `GET /api/v1/findings/{id}` · `POST /api/v1/findings/{id}/transition` · `POST /api/v1/findings/{id}/assign` · `POST /api/v1/findings/{id}/remediations` · `POST /api/v1/findings/{id}/remediations/{rem_id}/approve` · `POST /api/v1/findings/{id}/retests` · `POST /api/v1/findings/{id}/retests/decide` |
| **Reports & Audit** | `POST /api/v1/reports` · `GET /api/v1/reports/{id}` · `GET /api/v1/audit-events` |
| **Plugins & Threat Context** | `GET /api/v1/plugins` · `POST /api/v1/threat-lookup` · `POST /api/v1/finding-drafts` |
| **Tenant Governance & Billing** | `POST /api/v1/tenant/agent-enroll` · `GET/PUT /api/v1/tenant/quota` · `GET/PUT /api/v1/tenant/rate-limit` · `GET/PUT /api/v1/tenant/retention` · `POST /api/v1/credentials/{id}/rotate` · `POST /api/v1/credentials/{id}/revoke` · `PUT /api/v1/tenant/billing/pricing` · `POST/GET /api/v1/tenant/billing/invoices` · `GET /api/v1/tenant/billing/invoices/{id}/document` · `POST .../issue` · `POST .../payments` |

New audit actions: `target.reverify`, `scope.check` (records host, allowed and code only, never the full URL or query), and `agent.enroll` (records the role only, never the plaintext key). `POST /api/v1/scopes/check` drops URL userinfo, query and fragment before echoing the checked URL. Cross-tenant reads on the new target and scan endpoints return `404`; `POST /api/v1/tenant/agent-enroll` requires an admin role (`security_lead` or `tenant_admin`) and returns the key once.

---

## Local Development & Testing

```bash
uv sync
uv run pytest                             # unit, contract, and integration suites (lab fixtures only)
uv run ruff check .                       # lint
uv run ruff format --check .              # formatting
uv run mypy apps/api/sentriqon_api        # strict type checking
```

- Schema is managed exclusively via Alembic migrations (`migrations/`, ADR-0021); `main.py`, `run_worker.py`, `bootstrap.py`, `local_agent.py`, `sentriqon setup`, and `sentriqon update` all run `alembic upgrade head`.
- The 3 PostgreSQL RLS tests normally use a disposable local PostgreSQL cluster. `pytest` starts a temporary cluster automatically when it finds PostgreSQL server binaries (`initdb`, `pg_ctl`, `createdb`) on `PATH` or under `/usr/lib/postgresql/*/bin`. To use your own database instead, set `SENTRIQON_TEST_POSTGRES_URL` to a running PostgreSQL 18 test instance before running `uv run pytest`. If no server binaries exist and the variable is unset, those 3 tests skip.
- Tests use lab fixtures only and never contact external third-party targets.

---

## Deployment, Operations & Documentation

- **Master Specification:** [`SENTRIQON_Master_Technical_Specification.md`](./SENTRIQON_Master_Technical_Specification.md) (exported as `.docx`)
- **Contributor / Agent Guide:** [`AGENTS.md`](./AGENTS.md)
- **Bengali Starter Guide:** [`docs/operations/starter-guide-bn.md`](./docs/operations/starter-guide-bn.md)
- **Operations & Readiness:** [`docs/operations/deployment.md`](./docs/operations/deployment.md) · [`docs/operations/monitoring.md`](./docs/operations/monitoring.md) · [`docs/operations/runbooks.md`](./docs/operations/runbooks.md) · [`docs/operations/runtime-prerequisites.md`](./docs/operations/runtime-prerequisites.md) · [`docs/operations/production-readiness.md`](./docs/operations/production-readiness.md)
- **Deployment Templates (`deploy/`):** `docker/`, `compose/`, `helm/`, `systemd/`, `terraform/`
- **Security Policy:** [`SECURITY.md`](./SECURITY.md)

---

## License

Sentriqon is licensed under the **GNU Affero General Public License v3.0 (AGPLv3)**. See [`LICENSE`](./LICENSE) for the full text (ADR-0020, ADR-0025).
