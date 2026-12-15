# §26 Production readiness preparation

Status: **Preparation record, updated 2026-12-15. §26 production approval is
NOT claimed.** This checklist maps every §26 Definition-of-Done bullet to
verified evidence in this repository and clearly marks what remains blocked
on an owner decision or independent review.

License state: `LICENSE` at the repo root is the GNU AGPLv3 official text
(SHA-256 `0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0`),
matching ADR-0020/ADR-0025.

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
| Unit, contract, integration, E2E, regression, security suites pass | All four checks pass on this host: 304 tests collected, 0 failures, 0 errors, 4 skipped without PostgreSQL (3 PostgreSQL RLS tests, which passed 3/3 with a temporary PostgreSQL 18 cluster, plus 1 cryptography-only test); E2E added | `tests/unit`, `tests/contract`, `tests/integration`, `tests/e2e/test_primary_flow.py`, `tests/security` | Independent review sign-off |
| SBOM, vulnerability scanning, backup/restore, incident runbooks published | **CI `dependency-scan` job wired on every CI run**; SBOM script + CI artifact; restore drills and incident runbook published | `.github/workflows/ci.yml`, `scripts/generate_sbom.py`, `docs/operations/runbooks.md`, ADR-0022/0023/0026. Local equivalents on 2026-12-15: pip-audit 0 vulns; Trivy 0.58.0 requirements scan 0 HIGH/CRITICAL; Checkov 3.2.0 `deploy/` 65 passed, 0 failed; Trivy config 0 failures. GitHub Actions run itself not triggered here | Confirm first GitHub Actions run; monitoring/alerting (owner decision) |
| Privacy policy, terms, authorization agreement, vulnerability disclosure reviewed by counsel | Drafts prepared only; **not reviewed** | `policies/legal/*.md`, `SECURITY.md` | Qualified counsel review and owner sign-off |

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

## Blocked on an owner decision or external review (outstanding)

- **Owner decisions:** payment provider (billing is a ledger only), remote
  object storage (S3/GCS), notification provider, multi-step remediation
  approval, encryption-at-rest key management, production deployment shape,
  monitoring/alerting stack.
- **Independent human work:** independent human pen-test of Sentriqon itself,
  independent review/approval of the threat model, security architecture and
  RLS design.
- **Legal:** qualified counsel review of privacy policy, terms, authorization
  agreement, and vulnerability disclosure policy; security contact channel is
  not provisioned.
- **§26 production approval signature** — not given and not claimed.
