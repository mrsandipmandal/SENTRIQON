# ADR-0023: Approved plan close-out audit (Phases 0-5)

- **Status:** Recorded 2026-12-12. Code verified by the full check
  suite on this date; open items below stay open.
- **Date:** 2026-12-12
- **Phase:** Close-out audit of the approved remaining-work plan
- **Spec refs:** §22, §25, §26, ADR-0015, ADR-0020, ADR-0021,
  ADR-0022

## Context

The approved remaining-work plan has Phases 0 to 5 plus the §26
production gate. This ADR lists every phase and step with its
evidence or its blocker. Nothing below claims an item that did not
run.

## Phase 0 - undecided work

| Step | Status | Evidence |
|---|---|---|
| Review 4 changed files; accept Trivy points | Done | Commits `c4e02dc`, `f2c2994`; Trivy flags and cache overlay recorded in ADR-0015 |
| Clean commit, no push | Done | `f2c2994` (Phase 0). Later commits `c9bd96d`, `9748dc1`. No push made |

## Phase 1 - §25 owner decisions (8 items) - ADR-0020

| # | Decision | Owner answer | Status |
|---|---|---|---|
| 1 | License | AGPLv3 | Done: official GNU AGPLv3 `LICENSE` restored 2026-12-15 (sha256 `0d96a4ff...cb0`, ADR-0025) |
| 2 | Deployment | As MCP (stdio shape) | Done |
| 3 | AI provider | `na` (none wired) | Done |
| 4 | Identity provider | `na` (none; API key stays) | Done; SSO dropped |
| 5 | Retention days | Unchanged (keep forever by default) | Done; per-tenant value is owner-set |
| 6 | Burp/Nessus | None sought | Done |
| 7 | Local Agent scope | Whole process | Done; launcher in ADR-0022 |
| 8 | MCP client | Stdio shape accepted; no IDE certified | Done |


## Phase 2 - database and storage - ADR-0021

| Step | Status | Evidence |
|---|---|---|
| Alembic migrations; no `create_all` in production code | Done | `acbcfb66823f` baseline; `main.py`, worker, bootstrap run `upgrade_head()`; fresh-DB tests pass |
| PostgreSQL row-level security | Done (lab proof) | `b7c1d9e2a450`; disposable PG tests pass; deployment must use non-owner role |
| Object storage + retention | Done (local backend) | `services/storage.py`; per-tenant retention from ADR-0020 |
| Secret resolver; literal secret = 422 | Done | `env://`, `vault://`; 422 codes kept; tests pass |

Open inside Phase 2: remote object store (S3/GCS) waits for a
deployment decision. Per-engagement retention needs an engagement
table first.

## Phase 3 - remaining tools live - ADR-0020

| Step | Status | Evidence |
|---|---|---|
| Semgrep decision | Done | Committed offline ruleset; `--config auto` dropped |
| Install 6 pinned tools | Done | Versions and checks in ADR-0020 table |
| Scoped network sandbox | Done | Host proxy + sandbox; guard stays the allowlist |
| Script-tool version probes | Done | `toolchain.py` probes; lab runs in ADR-0020 |
| One live lab run per tool | Done | semgrep 2, nuclei 1, tls findings, schemathesis 0, zap 3; nmap 1 finding via unprivileged connect scan |

No step is open.
## Phase 4 - Phase 10 exit - ADR-0022

| Step | Status | Evidence or blocker |
|---|---|---|
| SSO (OIDC/SAML/MFA) | Dropped by decision | ADR-0020 decision 4: no IdP. Blocker if reversed: owner picks an IdP |
| Local Agent | Done | `scripts/local_agent.py`; whole process |
| Billing: invoice, payment | Done (ledger only) | `services/billing.py` + routes + tests. Blocker for real charges: owner picks a payment provider; no card is charged here |
| Per-minute rate limit | Done | `services/rate_limit.py`; routes + tests |
| Pen-test of Sentriqon | Blocked on owner | Needs independent human tester. Not run; not claimed |
| Restore drill | Done (SQLite + PostgreSQL, incl. live API and old-scan findings) | SQLite: dump -> empty DB -> row read back. PostgreSQL basic restore (`pg_restore` exit 0, stamp `b7c1d9e2a450`) run 2026-12-12. **Live proof** 2026-12-12 on disposable PG port 55432: seeded tenant `ten_406851defb7b0524`, artifact `art_d371bfe970467e0a` sha256 `0f06e3311c82e421fc32f8863388bf367314ae8527825b15325bccf611e04ec6` via `ingest_artifact`; `pg_dump -F c` + artifact tar; restored DB `sentriqon_drill2_dst` + artifacts_dst; `GET /healthz` 200 `{"status":"ok","version":"0.0.0"}` twice; authenticated `GET /tenant/quota` 200 for seeded tenant; post-restore `read_artifact` sha256 == DB sha256, match=True. **Scan-findings proof** 2026-12-14 on disposable PG port 55432: seeded tenant `ten_fc4d0d10fa2fe98b`, completed scan `scn_c5e3298b5b48d123` (mock-lab, 2 findings: `fnd_abb615e84fc950ac` low, `fnd_8289b7d34c9c8eb3` medium; 2 evidence rows); pre-restore fingerprint digest `57ac8ed3ca36dd3b2a5ae7f00fdf98024b77da0e1b05ebee60014fc568da7879` over scan + tool_runs + findings (fingerprint/title/severity/description hash/CWE/refs/provenance) + evidence hashes; `pg_dump -F c` (82432 bytes) -> `pg_restore` exit 0 into empty `sentriqon_drill3_dst`, stamp `b7c1d9e2a450`; post-restore digest equal (`digest_equal=True`, all parts equal); live API on the restored DB: `GET /healthz` 200, `GET /scans/{id}` 200 status `completed`, `GET /findings?scan_id=` 200 with both findings. Seeding also exposed and fixed a pooled-connection defect: the checkin `RESET app.current_tenant` left a psycopg connection in transaction, so the next checkout ping failed (`INTRANS`); the listener now rolls back after the RESET (`db/session.py`), covered by `test_pooled_connection_reusable_after_commit_with_tenant_reset` |

## Phase 5 - services and interfaces - ADR-0022

| Step | Status | Evidence |
|---|---|---|
| Dashboard (`apps/dashboard`) | Done | Read-only page with billing section |
| MCP server (`apps/mcp-server`) | Done | Stdio server; tenant bound per call; billing summary tool |
| Client SDK + common schemas + report templates | Done | `packages/client-sdk`, `packages/common-schemas/plugin.json`, `packages/report-templates/default.html` |
| Plugin catalog and schema | Done | `GET /api/v1/plugins`; manifest signing in `plugin_signing.py` |
| Assignment notifications, multi-step approval | Blocked on owner | Needs a notification provider and a product decision. Not built; not claimed |

## §26 production gate

Not claimed. §26 needs: approved threat model, independent review,
legal review, encryption/retention proof, and SBOM and dependency
scans. Each waits on a person or a provider choice, not on code in
this repo. The `/healthz` and artifact-hash parts of the restore
proof ran live on 2026-12-12 (see Phase 4 row).

## Verification for this ADR

Full suite run 2026-12-12 (see commit message): pytest, ruff check,
ruff format --check, mypy. A pass is evidence for the code above;
it is not evidence for the blocked rows.
