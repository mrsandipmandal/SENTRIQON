# ADR-0024: Plan item verification against the repo (2026-12-14)

- **Status:** Verification record. No product decision is made here.
- **Date:** 2026-12-14
- **Phase:** Remaining work, phases 2–5 checked item by item
- **Spec refs:** §8.3, §9.2, §9.4, §12, §13, §16, §25, §26

## Why this record exists

A previous turn reported "the plan code is already complete". That
was a claim, not evidence. The owner asked for each plan item to be
shown in a file, a test, or a live command. This ADR records what was
checked, the exact evidence, and what is still blocked on an owner
decision. Items not proven are named as not proven.

## Path convention in this record

Every file path below is relative to the repo root. Earlier ADRs write
`services/x.py` as shorthand; the real module is
`apps/api/sentriqon_api/services/x.py`, and `security/x.py` means
`apps/api/sentriqon_api/security/x.py`. The top-level `services/` and
`workers/` folders are still `.gitkeep` placeholders only (checked with
`git ls-files services workers`).

## Phase 2 — database and storage foundation

| Plan item | Evidence |
|---|---|
| Alembic migrations exist | `migrations/versions/acbcfb66823f_baseline_schema.py` (baseline) and `b7c1d9e2a450_tenant_rls.py` (head) |
| No `create_all` in app code | `apps/api/sentriqon_api/main.py` calls `db.migrate.upgrade_head()`; `db/migrate.py` states there is no fallback. Only `tests/conftest.py` uses `create_all`, for throwaway SQLite fixtures |
| RLS in a migration | `b7c1d9e2a450` enables RLS and creates the `tenant_isolation` policy on 20 tenant tables; no setting fails closed |
| Tenant isolation under real RLS | `SENTRIQON_TEST_POSTGRES_URL=postgresql+psycopg://sandip@127.0.0.1:55432/sentriqon_drill3_src uv run pytest tests/integration/test_rls_postgres.py -v` → **2 passed**; re-run on 2026-12-16 on a fresh local PostgreSQL 18.7 cluster (database `sentriqon_rls`, non-owner role `sentriqon_app`) → **3 passed** (direct RLS, API over `sentriqon_app`, pool reset) |
| Object storage + retention | `apps/api/sentriqon_api/services/storage.py` (`ArtifactStorage`, `LocalStorage`, path-escape refusal), `apps/api/sentriqon_api/services/retention.py` (`evidence_retention_days`, `retention_expiry_for`, `purge_expired_artifacts`, `retention_status`); `GET`/`PUT /api/v1/tenant/retention` in `api/v1/router.py`; `scripts/run_retention.py` runs the purge; tests `tests/unit/test_storage.py`, `tests/unit/test_secrets_and_retention.py`, `tests/integration/test_quota_flow.py` |
| Secret resolver + literal 422 | `apps/api/sentriqon_api/security/secrets.py` resolves `env://` and `vault://` and refuses a literal; `services/inventory.py` raises `secret_ref_required`; `tests/integration/test_api_inventory_flow.py:151` asserts the 422 |

## Phase 3 — remaining tools, scoped network sandbox, probes

Tool availability was checked through the product's own code path
(`scanning/toolchain.binary_health`), not by hand:

```
SENTRIQON_TOOLS_DIR=~/.local/sentriqon-tools uv run python /tmp/vercheck/health.py
checkov      available=True version='3.2.0'  .../checkov/3.2.0/checkov
nmap         available=True version='7.95'   .../nmap/7.95/nmap
nuclei       available=True version='3.3.0'  .../nuclei/3.3.0/nuclei
schemathesis available=True version='3.39.0' .../schemathesis/3.39.0/schemathesis
semgrep      available=True version='1.80.0' .../semgrep/1.80.0/semgrep
tls          available=True version='3.2.3'  .../tls/3.2.3/testssl.sh
trivy        available=True version='0.58.0' .../trivy/0.58.0/trivy
zap          available=True version='2.15.0' .../zap/2.15.0/zap-baseline.py
```

Without `SENTRIQON_TOOLS_DIR` every entry reports `available=False`
with detail `not found`, because the folder is not on `PATH`. That is
the documented behaviour (`tools_dir` empty means PATH-only), but an
operator must set the variable or `GET /plugins` shows every tool
unavailable. ADR-0017's "put the folder on PATH for the test process"
note is superseded by this variable.

Live lab runs were repeated on 2026-12-14 through the real adapter
`execute` path, sandboxed (`bwrap` + 1 GiB `systemd-run` scope) and
pointed at the host egress proxy. Fixtures: a local HTTP server on
`192.168.1.19:18080`, a self-signed TLS server on `192.168.1.19:18443`,
and one hand-written nuclei template. Scope opted in to the private
range (`allow_private=True`); loopback stays blocked.

| Tool | Result on 2026-12-14 |
|---|---|
| nuclei | 1 finding (`sentriqon-lab-marker`, low, `http://192.168.1.19:18080/`) |
| tls | 22 findings from testssl.sh against the HTTPS fixture |
| schemathesis | 0 findings (fixture honours its schema) |
| zap | 4 findings (10038 CSP, 10020 anti-clickjacking, 10036 Server header, 10021 X-Content-Type-Options) |
| nmap | 1 finding (`Open port 18080 (unknown service)`,
|      | `network:192.168.1.19:18080`) via unprivileged connect scan
|      | (`-sT --unprivileged`) through the scoped proxy |

One failure was found and explained during this run: the first TLS
attempt exited 245/246 because the fixture server had died, not
because of the adapter. With the fixture kept alive the adapter
returned 22 findings. No adapter code changed.

Re-run on 2026-12-16 against fresh fixtures (the same LAN HTTP and
self-signed HTTPS fixture, and the lab template folder
`~/.local/sentriqon-tools/nuclei-lab-templates` for nuclei): nuclei 1
finding (`lab-detect-title`, info, "Lab Title Detector",
`http://192.168.1.19:18080/`), tls 22 findings, schemathesis 0
findings, zap 4 findings (same four rule ids), nmap 1 finding
(`Open port 18080 (unknown service)`). The earlier nuclei row's
name/severity are superseded by this observed template output. A sandbox defect found
during this re-run was fixed: the sandboxed child inherited the
caller's stdin, so nuclei blocked waiting for input when stdin was an
open pipe; `scanning/sandbox.py` now passes `stdin=DEVNULL` to both
the sandboxed and the unsandboxed runner. The scoped proxy was also
checked live: an in-scope plain HTTP request returned 200, an
out-of-scope port and loopback returned 403.

Script-tool version probes: `toolchain.py` keeps a `needs_tool_dir`
flag and `probe_name` per tool, and `sandbox.tool_dir_bind` raises the
bind root to the first ancestor with a `lib` folder, so testssl.sh,
ZAP, schemathesis and semgrep prove a version with their support tree
bound. The probes above ran that path (they returned real versions
from inside the sandbox).

## Phase 4 and 5 — interfaces and services

| Plan item | Evidence |
|---|---|
| OIDC sign-on | **Closed: dropped by owner decision** (ADR-0020 decision 4: identity provider `na`). OIDC, SAML and MFA are out of scope; no SSO code or route exists and none is claimed. Future SSO needs a new ADR |
| Local Agent | `scripts/local_agent.py` (whole-process launcher, loopback stays blocked for the remote API shape) |
| Billing | `apps/api/sentriqon_api/services/billing.py` ledger (invoice draft→issued→paid, payments) with routes and tests; no payment provider (owner decision) |
| Per-minute rate limit | `apps/api/sentriqon_api/services/rate_limit.py`, wired at `apps/api/sentriqon_api/services/scans.py:80`, column `tenants.max_scans_per_minute`, tests `tests/unit/test_phase10_slices.py` |
| MCP server | `apps/mcp-server/server.py` (stdio, contract tools + billing summary); `tests/unit/test_pdf_and_mcp.py`, `tests/contract/test_mcp_contract.py` |
| Dashboard | `apps/dashboard/index.html`; now covered by `tests/integration/test_interfaces.py` |
| Packages | `packages/client-sdk/sentriqon_client.py`, `packages/common-schemas/plugin.json`, `packages/report-templates/default.html`; covered by the same test file |
| Plugin catalog | `GET /api/v1/plugins` in `api/v1/router.py`; covered by the same test file |

`tests/integration/test_interfaces.py` is new in this change. It
asserts that the plugin catalog lists every cataloged adapter, that
the dashboard calls only routes the API serves and stores no key, that
the SDK exposes the routes' methods, and that the package schema and
report template keep their required fields.

## Still blocked on the owner (not built, not claimed)

- **Payment provider and card charging.** The ledger is mechanical
  only (ADR-0022). Invoice documents, the monthly invoice script and
  duplicate `provider_ref` refusal are built; charging a card still
  waits for the owner to pick a provider (ADR-0027 when decided).
- **Independent human pen-test.** Not done by this project itself.
  `docs/operations/pentest-scope.md` prepares the engagement scope,
  and `scripts/restore_drill.py` repeats the restore drill.
- **§26 production approval** (approved threat model, independent
  review, legal review, encryption/retention proof, SBOM/dependency
  scans).
- **Remote object storage (S3/GCS), notifications, multi-step
  remediation approval.**
- **Nmap.** Now runs as an unprivileged connect scan (`-sT
  --unprivileged`) through the scoped proxy; raw-socket SYN scans
  remain unavailable. Out-of-scope host and port return
  `EgressDenied` (verified).
