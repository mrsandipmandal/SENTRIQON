# §26 Production readiness preparation

Status: **Preparation record, updated 2026-12-15. §26 production approval is
NOT claimed.** This checklist maps every §26 Definition-of-Done bullet to
verified evidence in this repository and clearly marks what remains blocked
on an owner decision or independent review.

License state: `LICENSE` at the repo root is the GNU AGPLv3 official text
(SHA-256 `0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0`),
matching ADR-0020/ADR-0025.

Identity state: there is no identity provider (owner decision,
ADR-0020 decision 4). Single sign-on (OIDC, SAML) and MFA are
dropped; the API key stays the only login. Any future SSO needs a
new ADR and owner approval before any code.

| §26 requirement | Verified state | Evidence | Still needed (blocked) |
|---|---|---|---|
| Threat model and security architecture review approved | Draft ready for review; **not approved** | `docs/threat-model/README.md`, `docs/architecture/README.md` | Owner approval + independent review sign-off |
| Authorization, scope, egress, approval verified by adversarial tests | Tested in code | `tests/security/test_security_controls.py`, `tests/unit/test_scan_gate.py`, `tests/unit/test_egress.py`, `tests/integration/test_scan_worker.py` | Independent review; independent human pen-test |
| Cross-tenant isolation tested and independently reviewed | **Verified against real PostgreSQL 18 RLS** on 2026-12-15: 3 tests passed, including API isolation under non-owner `sentriqon_app` role | `tests/integration/test_rls_postgres.py` (needs `SENTRIQON_TEST_POSTGRES_URL`), migration `c4f1a2b3d4e5_api_rls_bootstrap.py`, ADR-0021/ADR-0026 | Independent review |
| Worker sandboxing, plugin signing, supply-chain controls | Implemented (bounded) | `scanning/sandbox.py`, `scanning/plugin_signing.py`, ADR-0014/0015/0020; `tests/unit/test_pdf_and_mcp.py` | Release signing key ownership (owner decision) |
| MCP and REST authentication/authorization tested | Tested | `tests/security/test_security_controls.py`, `tests/contract/test_mcp_contract.py`, `tests/integration/test_interfaces.py` | None known |
| Secrets and evidence encrypted, redacted and retained under policy | Redaction, hashing, secret refs and retention verified; **at-rest encryption not built** | `security/secrets.py`, `scanning/normalizer.py`, `services/retention.py`, `scripts/run_retention.py`, `tests/unit/test_redaction.py`, `tests/unit/test_secrets_and_retention.py` | Encryption-at-rest design + key-management choices (owner decision) |
| Adapters pinned, licensed, monitored, reproducibly deployable | Pinned and licensed; deploy files hardened (non-root + healthcheck); **monitoring not built** | `THIRD_PARTY_NOTICES.md`, ADR-0016/0020/0024, `scripts/generate_sbom.py`, `deploy/` | Monitoring/alerting stack and production deploy shape (owner decision) |
| Target-side tests default to passive or bounded safe profiles | Passive default; bounded budgets enforced | `services/approvals.py`, `tests/unit/test_scope_rules.py`, `tests/security/test_security_controls.py` | None known |
| Availability tests have hard limits and automatic stop conditions | Budget/stop logic implemented and tested; no live load sent | `scanning/network.py`, `scanning/adapters/availability.py`, `tests/security/test_security_controls.py` | Bounded runner wiring (separate approved change) |
| Android/iOS/Windows/macOS runtime prerequisites documented | Documented | `docs/operations/runtime-prerequisites.md` | Keep current with releases |
| Finding confidence and false-positive workflow | Implemented | `services/findings.py` states/transitions, `tests/unit/test_findings_lifecycle.py` | None known |
| AI output evidence-grounded, cannot confirm exploit | Not applicable: no AI provider (`na`, owner decision) | ADR-0020 decision 3; `scanning/intelligence.py` deterministic | Re-open if an AI provider is chosen (owner decision) |
| Reports include scope, exclusions, limitations, methodology, tool versions | Verified for JSON/HTML/PDF/SARIF/CSV | `scanning/reports.py`, `scanning/pdf.py`, `tests/security/test_security_controls.py`, `tests/e2e/test_primary_flow.py` | None known |
| Unit, contract, integration, E2E, regression, security suites pass | All four checks pass on this host: 305 tests collected, 0 failures, 0 errors, 4 skipped without PostgreSQL (3 PostgreSQL RLS tests, which passed 3/3 with a temporary PostgreSQL 18 cluster, plus 1 cryptography-only test); E2E added | `tests/unit`, `tests/contract`, `tests/integration`, `tests/e2e/test_primary_flow.py`, `tests/security` | Independent review sign-off |
| SBOM, vulnerability scanning, backup/restore, incident runbooks published | **CI `dependency-scan` job wired on every CI run**; SBOM script + CI artifact; restore drills and incident runbook published | `.github/workflows/ci.yml`, `scripts/generate_sbom.py`, `docs/operations/runbooks.md`, ADR-0022/0023/0026. Local equivalents on 2026-12-15: pip-audit 0 vulns; Trivy 0.58.0 requirements scan 0 HIGH/CRITICAL; Checkov 3.2.0 `deploy/` 65 passed, 0 failed; Trivy config 0 failures. GitHub Actions run itself not triggered here | Confirm first GitHub Actions run; monitoring/alerting (owner decision) |
| Privacy policy, terms, authorization agreement, vulnerability disclosure reviewed by counsel | Drafts prepared only; **not reviewed** | `policies/legal/*.md`, `SECURITY.md` | Qualified counsel review and owner sign-off |
| Pen-test engagement scope prepared | Scope, limits, lab fixtures, stop conditions and report format written; **pen-test not commissioned** | `docs/operations/pentest-scope.md` | Independent tester, owner approval and result record |

## Release checks verified on this host (2026-12-15)

```bash
uv run pytest -q
uv run ruff check .
uv run ruff format --check .
uv run mypy apps/api/sentriqon_api
uv run python scripts/generate_sbom.py --output sbom.cdx.json
uv run pip-audit
uv export --format requirements-txt --no-hashes --all-groups > requirements.txt
trivy fs --scanners vuln --severity HIGH,CRITICAL --exit-code 1 --no-progress requirements.txt
checkov -d deploy --quiet --compact
```

PostgreSQL RLS proof (temporary PostgreSQL 18 cluster on port 55432, removed
after the run):

```bash
SENTRIQON_TEST_POSTGRES_URL=postgresql+psycopg://USER@127.0.0.1:55432/DB \
  uv run pytest tests/integration/test_rls_postgres.py -q
# 3 passed: direct RLS, API isolation over sentriqon_app, pooled connection reset
```

## Decision-independent plan items verified

Each item below is present in the repository, wired to the running surface, and
covered by a test. Items that wait for a named owner decision are in the next
section instead.

| Plan item | Wired location | Test evidence |
|---|---|---|
| Alembic migrations replace `create_all` at startup | `apps/api/sentriqon_api/db/migrate.py`, `main.py`; revisions `acbcfb66823f`, `b7c1d9e2a450`, `c4f1a2b3d4e5`; `migrations/versions/` | `tests/unit/test_migrations.py` (fresh DB, idempotent upgrade, downgrade/re-upgrade); `tests/e2e/test_primary_flow.py` |
| Per-minute rate limit | `services/rate_limit.py`, wired in `services/scans.py::start_scan` after the gate and replay return; `GET`/`PUT /api/v1/tenant/rate-limit` | `tests/unit/test_phase10_slices.py`; `tests/integration/test_quota_flow.py` |
| Secret resolver for `auth_profiles.secret_ref` | `security/secrets.py` (`env://`, `vault://`); worker-only resolution in `scanning/worker.py::_job`; literal refs refused with 422 | `tests/unit/test_secrets_and_retention.py`; `tests/security/test_security_controls.py`; `tests/integration/test_api_inventory_flow.py` |
| PostgreSQL RLS and tenant isolation | `migrations/versions/b7c1d9e2a450_tenant_rls.py`, `c4f1a2b3d4e5_api_rls_bootstrap.py`; tenant binding in `db/session.py`, `auth.py`, `scanning/worker.py` | `tests/integration/test_rls_postgres.py` (3/3 passed on temporary PostgreSQL 18); `tests/integration/test_api_flow.py`; `tests/security/test_security_controls.py` |
| Object storage interface, local backend, retention policy mechanics | `services/storage.py`, `services/artifacts.py`, `services/retention.py`, `scripts/run_retention.py`; `GET`/`PUT /api/v1/tenant/retention` | `tests/unit/test_storage.py`; `tests/unit/test_secrets_and_retention.py`; `tests/integration/test_quota_flow.py` |
| Local Agent | `scripts/local_agent.py` (whole worker process locally, loopback API on explicit `--serve`; no egress or gate exception) | `tests/unit/test_local_agent.py` |
| Billing ledger mechanics | `services/billing.py` (pricing, invoices, manual payment records, draft→issued→paid), `invoices`/`payments` tables, tenant billing routes and MCP summary tool | `tests/unit/test_billing.py`; `tests/integration/test_billing_api.py`; `tests/unit/test_pdf_and_mcp.py` |
| Dashboard | `apps/dashboard/index.html` read-only health, quota, rate-limit, retention, billing and findings panels | `tests/integration/test_interfaces.py` |
| MCP server | `apps/mcp-server/server.py` stdio JSON-RPC with contract tools, tenant binding before the first query and read-only billing summary | `tests/unit/test_pdf_and_mcp.py`; `tests/contract/test_mcp_contract.py`; `tests/security/test_security_controls.py` |
| Client SDK, common schemas, report templates | `packages/client-sdk/sentriqon_client.py`, `packages/common-schemas/plugin.json`, `packages/report-templates/default.html` | `tests/integration/test_interfaces.py` |
| Plugin catalog and manifest schema/signing | `GET /api/v1/plugins` in `api/v1/router.py`; static snapshot `plugins/catalog/catalog.json`; `scanning/toolchain.py` pin catalog; `scanning/plugin_signing.py`; manifest schema in `packages/common-schemas/plugin.json` and `plugins/schemas/plugin-manifest.schema.json` | `tests/integration/test_interfaces.py`; `tests/unit/test_toolchain.py`; `tests/unit/test_pdf_and_mcp.py`; `tests/security/test_security_controls.py` |
| SBOM and CI dependency scanning | `scripts/generate_sbom.py`, `.github/workflows/ci.yml` `dependency-scan` job | `tests/unit/test_release_sbom.py`; local pip-audit/Trivy/Checkov equivalents on 2026-12-15 |
| Monthly invoice script | `scripts/run_billing.py` runs `billing.generate_invoice` for one or every tenant (idempotent, UTC month) | `tests/unit/test_billing.py`; `tests/unit/test_run_billing.py` |
| Invoice PDF document | `billing.invoice_document`, `scanning/pdf.py::render_invoice_pdf`, `GET /api/v1/tenant/billing/invoices/{id}/document` | `tests/unit/test_billing.py`; `tests/integration/test_billing_api.py` |
| Duplicate `provider_ref` refused | `services/billing.py::record_payment` raises 400 `duplicate_provider_ref` per tenant | `tests/unit/test_billing.py`; `tests/integration/test_billing_api.py` |
| Repeatable restore drill script | `scripts/restore_drill.py` (dump, empty-target guard, restore, artifact copy, digest and file-hash check) | `tests/unit/test_restore_drill.py`; live drill result in `docs/operations/runbooks.md` |

## Blocked on an owner decision or external review (outstanding)

The §25 decisions already given (license AGPLv3, deployment as MCP, no AI
provider, no identity provider, keep-forever default retention, no Burp/Nessus,
whole-process Local Agent, stdio MCP client shape) are recorded in ADR-0020 and
ADR-0025. The decisions below are still open and are not guessed here.

| Open item | Decision needed | Current safe state |
|---|---|---|
| Payment provider and real card charging | Choose a payment provider and its credentials/webhook shape; approve storing provider references | Ledger only; invoices and manual payment records work; no card is charged (`services/billing.py`) |
| Remote object storage | Choose S3, GCS or another backend and its credential/encryption policy | Local filesystem backend behind `ArtifactStorage`; no remote backend |
| Assignment notifications | Choose a notification provider/channel and approve outbound event content | No notifications are sent; assignments are stored and audited |
| Multi-step remediation approval | Approve the product workflow (who approves, how many steps, what state transitions are allowed) | Single-step remediation notes exist; no multi-step approval state machine |
| Encryption at rest and key management | Choose database/file/object encryption approach and KMS/key-rotation ownership | Redaction, hashing, secret references and retention exist; at-rest encryption is not built |
| Production deployment shape | Approve the production worker-cluster/API topology, non-owner PostgreSQL role, and Local Agent enrollment model | Hardened Dockerfile/compose and local/MCP shape exist; no production cluster is provisioned |
| Monitoring and alerting stack | Choose metrics/log aggregation and alert routing, and who owns on-call | Audit trail and `/healthz` exist; no monitoring stack is wired |
| Release/plugin signing key ownership | Assign the trusted Ed25519 key owner and rotation process | Signing verification exists; production refuses unsigned manifests; no key is issued |
| Concrete evidence retention periods | Set default/per-engagement retention durations and any legal-hold policy | Per-tenant `evidence_retention_days` and purge tool exist; default is keep forever |
| Independent human pen-test of Sentriqon | Commission a tester who did not build the system and approve the engagement scope (`docs/operations/pentest-scope.md`) | Not run; not claimed |
| Independent review/approval of threat model, security architecture and RLS design | Name an independent reviewer and record sign-off | Drafts and PostgreSQL RLS proof exist; no sign-off |
| Legal counsel review of privacy policy, terms, authorization agreement and vulnerability disclosure policy | Engage qualified counsel and provision a security contact channel | Drafts in `policies/legal/`; not reviewed; contact channel not provisioned |
| §26 production approval signature | Owner gives final production approval after the rows above close | Not given and not claimed |

The ordered owner-decision queue is in `docs/operations/decision-queue.md`.
