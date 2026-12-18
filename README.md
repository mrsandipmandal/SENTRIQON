# Sentriqon

**Universal Security Intelligence & Testing Platform**
*One Platform. Every Attack Surface. Verified Security.*

> **Status: Phases 1–10 implemented (bounded slices).** The enforcement core
> and scanning pipeline are in place. Adapters that execute on this host are
> `mock-lab`, `api-inventory`, the contract-driven `websocket` tester, the
> offline static adapters (mobile, desktop, network inventory, supply-chain,
> threat-intel on saved records, availability); `tls`, ZAP, Nuclei
> and Schemathesis run live in the lab through the scoped proxy
> (ADR-0020); Nmap refuses by design (raw sockets).
> Trivy and Checkov have run live in the lab sandbox (ADR-0015, ADR-0017).
> Nothing here scans the Internet: every network check is bound by the
> approved scope, and network tools (ZAP, Nuclei, TLS, Nmap, Schemathesis)
> refuse until a scoped-network sandbox decision exists (ADR-0014) — now superseded by ADR-0020 for lab use.
> Do not use this to assess real systems yet.

## Read this first

The authoritative document is
[`SENTRIQON_Master_Technical_Specification.md`](./SENTRIQON_Master_Technical_Specification.md)
(also exported as `.docx`). Agent/contributor guidance is in
[`AGENTS.md`](./AGENTS.md).

## Quick install (PyPI)

Requires Python ≥ 3.12 and [`uv`](https://docs.astral.sh/uv/) or [`pipx`](https://pipx.pypa.io/).

```bash
# 1. Install the published package
uv tool install sentriqon
# or: pipx install sentriqon

# 2. One-command setup (creates DB, runs migrations, bootstraps tenant,
#    prints the API key once, and writes ~/.config/sentriqon/.env with mode 0600)
sentriqon-setup --tenant Acme --slug acme --email admin@acme.test --name "Acme Admin"
# Optional: --role, --db, --artifacts, --force

# 3. Start the stdio MCP server (reads ~/.config/sentriqon/.env automatically)
sentriqon-mcp

# Check installed version
sentriqon-mcp -v
sentriqon-setup -v

# Upgrade to a new release and apply pending DB migrations
uv tool upgrade sentriqon   # or: pipx upgrade sentriqon
sentriqon-update
```

### MCP client config

After running `sentriqon-setup`, register the stdio server in Claude Desktop or Cursor (no extra `env` needed because `~/.config/sentriqon/.env` is loaded automatically):

```json
{
  "mcpServers": {
    "sentriqon": {
      "command": "sentriqon-mcp"
    }
  }
}
```

## What exists

| Area | State |
|---|---|
| Specification | ✅ v1.0 proposed baseline |
| Repo skeleton (§21) | ✅ |
| CI: lint, typecheck, tests, secret scan | ✅ |
| ADRs | ✅ 0001–0017 |
| Threat model | 🟡 Initial STRIDE/abuse cases |
| Data model (Phases 1–10 tables) | ✅ |
| API-key auth + RBAC | ✅ (OIDC deferred, ADR-0003) |
| Targets, scopes, authorizations | ✅ |
| Plans, approvals, scan-start gate | ✅ |
| Audit trail | ✅ |
| Worker process + adapter contract | ✅ (separate process, ADR-0004) |
| Egress guard (scope, SSRF, metadata, ws/wss) | ✅ in-process (proxy/firewall still required) |
| Lab adapter, findings, redacted evidence, JSON/HTML reports | ✅ |
| Offline static adapters (mobile, desktop, network, supply-chain, threat-intel, availability) | ✅ |
| Finding lifecycle, retest, SARIF/CSV reports (Phase 9) | ✅ |
| Per-tenant scan quota, credential rotation (Phase 10) | ✅ |
| Trivy / Checkov sandbox (bwrap, ADR-0014) | ✅ live lab runs done (ADR-0015, ADR-0017) |
| ZAP / Nuclei / testssl.sh adapters | 🟡 live in lab via scoped proxy (ADR-0020); scope-bound |
| API inventory (OpenAPI JSON, GraphQL SDL, protobuf) | ✅ |
| Schemathesis adapter | 🟡 live lab run done (ADR-0024); scope-bound |
| WebSocket contract tester (RFC 6455) | ✅ against lab fixture server |
| Auth profiles (secret-manager references) | ✅ gate + `env://`/`vault://` resolver (ADR-0021) |
| MCP transport, dashboard | ✅ stdio MCP server + read-only dashboard (ADR-0018, ADR-0022) |
| Worker sandbox | ✅ bubblewrap for file tools (ADR-0014); network tools via host proxy + sandbox (ADR-0020) |

Phase 10 exit work: SSO/OIDC, SAML, MFA dropped by owner decision
(no IdP, ADR-0020); billing provider and pen-test still open (ADR-0022).
PostgreSQL restore drills are recorded (ADR-0022, ADR-0023), and
PostgreSQL row-level security is proven against a real PostgreSQL instance
including API isolation (ADR-0026). Production readiness preparation is in
`docs/operations/production-readiness.md` and ADR-0025/ADR-0026; §26
approval is not claimed.

## Safety model

Four rules are enforced in code, not in prose:

1. **The gate.** `POST /api/v1/scans` creates a scan only when the plan is
   approved, the target ownership is verified, the scope is active/unexpired and
   belongs to the target, the approval matches and is unexpired, and an
   engagement authorization is active. Otherwise a problem-details error is
   returned and no scan row exists.
2. **Revalidation at execution.** The worker re-checks all of the above before
   running anything, plus the auth-profile requirement. Approval and
   authorization can lapse while a scan waits in the queue; the worker then marks
   the scan `cancelled` (`scan.refused`) instead of executing it.
3. **Egress allowlist.** `EgressGuard` restricts workers to the approved hosts,
   URL prefixes, ports and schemes (`http`, `https`, `ws`, `wss`), resolves DNS
   immediately before use and checks every resolved address. Loopback,
   link-local, multicast, reserved and metadata addresses (including
   `169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`) are always
   blocked. Private ranges require `allow_private` on a `lab`/`local` scope.
4. **Contracts, not probing.** API and WebSocket coverage comes from documents
   the customer supplies (`POST /api/v1/inventory`, `POST /api/v1/ws-contracts`).
   Inventory findings only assert what the contract states, and the WebSocket
   adapter refuses to run without a documented message workflow (§5.3).

Nothing in the API process executes a scanner. Adapters run only in
`scripts/run_worker.py`, receive an immutable `JobSpec` built from the approved
scope plus the approved inventory, and are invoked with an argv list
(`shell=False`).

## Local development

Requires Python ≥ 3.12 and [`uv`](https://docs.astral.sh/uv/).

```bash
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
uv run mypy apps/api/sentriqon_api

# bootstrap a tenant and print an API key once
uv run python scripts/bootstrap.py --tenant Acme --slug acme \
  --email admin@acme.test --name "Acme Admin" --role security_lead

# start the API (module is not installed; --app-dir is required)
uv run uvicorn --app-dir apps/api sentriqon_api.main:app --reload

# execute queued scans in a separate process
uv run python scripts/run_worker.py --once
uv run python scripts/run_worker.py --tenant-id ten_x --scan-id scn_y
```

Storage defaults to SQLite at `./sentriqon.db`; set
`SENTRIQON_DATABASE_URL=postgresql+psycopg://…` for PostgreSQL.
Schema is built by Alembic migrations only (`migrations/`;
ADR-0021); `main.py`, the worker and bootstrap run
`alembic upgrade head` at startup.

## API surface

```
POST /api/v1/targets                      register target
POST /api/v1/targets/{id}/verify          complete ownership challenge
GET  /api/v1/targets/{id}/assets          inventory operations for a target
POST /api/v1/scopes                       create scope (tenant_admin/security_lead)
POST /api/v1/authorizations               attach engagement authorization
POST /api/v1/inventory                    ingest OpenAPI JSON / GraphQL SDL / .proto
POST /api/v1/ws-contracts                 store a documented WebSocket workflow
POST /api/v1/auth-profiles                register a secret reference (never plaintext)
POST /api/v1/scan-plans                   propose a plan (+ adapter_ids, auth_profile_id)
POST /api/v1/scan-plans/{id}/approve      approve (security_lead only)
POST /api/v1/scans                        start approved scan (the gate)
GET  /api/v1/scans/{id}                   status
POST /api/v1/scans/{id}/cancel            cancel
GET  /api/v1/findings?scan_id=&severity=  list normalised findings
GET  /api/v1/findings/{id}                finding + redacted evidence
POST /api/v1/reports                      generate json/html report
GET  /api/v1/reports/{id}                 fetch report (includes coverage.test_plan)
GET  /api/v1/adapters                     adapter ids known to this build
GET  /api/v1/plugins                      adapter health, version and capabilities
GET  /api/v1/audit-events                 audit history (auditor/admin)
```

All endpoints require `X-API-Key`. Roles come from spec §3.1.

## Testing

`uv run pytest` covers unit (keys, gate, egress, redaction, adapter argv and
parsers, scope rules, OpenAPI/GraphQL/proto inventory, WebSocket contract and
live handshake against a loopback fixture server), contract (MCP schemas) and
integration (HTTP flow, roles, tenant isolation, worker → findings → report,
revalidation refusal, inventory ingest → API scan → test plan). Tests use lab
fixtures only; none contact a third-party target.

## License

Sentriqon is licensed under the GNU Affero General Public License
v3.0 (AGPLv3). The full text is in [`LICENSE`](./LICENSE) (official
GNU AGPLv3 text; see ADR-0020 and ADR-0025).
