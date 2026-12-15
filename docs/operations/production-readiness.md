# §26 Production readiness preparation

Status: **Preparation record, 2026-12-15. §26 production approval is NOT
claimed.** This checklist maps every §26 Definition-of-Done bullet to the
evidence in this repository and names what still needs an owner, an
independent reviewer, or qualified counsel.

| §26 requirement | State | Evidence | Still needed |
|---|---|---|---|
| Threat model and security architecture review approved | Draft ready for review | `docs/threat-model/README.md`, `docs/architecture/README.md` | Owner approval + independent review sign-off |
| Authorization, scope, egress, approval verified by adversarial tests | Tested in code | `tests/security/test_security_controls.py`, `tests/unit/test_scan_gate.py`, `tests/unit/test_egress.py`, `tests/integration/test_scan_worker.py` | Independent review; human pen-test |
| Cross-tenant isolation tested and independently reviewed | Tested in code; PG RLS test exists | `tests/integration/test_security_controls.py`, `tests/integration/test_rls_postgres.py` (needs `SENTRIQON_TEST_POSTGRES_URL`) | Independent review |
| Worker sandboxing, plugin signing, supply-chain controls | Implemented (bounded) | `scanning/sandbox.py`, `scanning/plugin_signing.py`, ADR-0014/0015/0020; `tests/unit/test_pdf_and_mcp.py` | Release signing key ownership |
| MCP and REST authentication/authorization tested | Tested | `tests/security/test_security_controls.py`, `tests/contract/test_mcp_contract.py`, `tests/integration/test_interfaces.py` | None known |
| Secrets and evidence encrypted, redacted and retained under policy | Redaction, hashing, secret refs, retention done; **at-rest encryption not built** | `security/secrets.py`, `services/redaction`, `services/retention.py`, `scripts/run_retention.py` | Encryption-at-rest design + key-management owner decision |
| Adapters pinned, licensed, monitored, reproducibly deployable | Pinned/licensed; deploy files lab-only; monitoring not built | `THIRD_PARTY_NOTICES.md`, ADR-0016/0020/0024, `scripts/generate_sbom.py`, `deploy/` | Monitoring/alerting stack and production deploy shape (owner) |
| Target-side tests default to passive or bounded safe profiles | Passive default; bounded budgets enforced | `services/approvals.py`, `tests/unit/test_scope_rules.py`, `tests/security/test_security_controls.py` | None known |
| Availability tests have hard limits and automatic stop conditions | Budget/stop logic implemented and tested; no live load sent | `scanning/network.py`, `scanning/adapters/availability.py`, `tests/security/test_security_controls.py` | Bounded runner wiring (separate approved change) |
| Android/iOS/Windows/macOS runtime prerequisites documented | Documented | `docs/operations/runtime-prerequisites.md` | Keep current with releases |
| Finding confidence and false-positive workflow | Implemented | `services/findings.py` states/transitions, `tests/unit/test_findings_lifecycle.py` | None known |
| AI output evidence-grounded, cannot confirm exploit | Not applicable: no AI provider (`na`, ADR-0020) | ADR-0020 decision 3; `scanning/intelligence.py` deterministic | Re-open if an AI provider is chosen |
| Reports include scope, exclusions, limitations, methodology, tool versions | Implemented for JSON/HTML/PDF/SARIF/CSV | `scanning/reports.py`, `scanning/pdf.py`, `tests/security/test_security_controls.py` | None known |
| Unit, contract, integration, E2E, regression, security suites pass | Unit/contract/integration/security pass on this host; **E2E folder has no cases** | `tests/unit`, `tests/contract`, `tests/integration`, `tests/security`; `tests/e2e/.gitkeep` | Add E2E/regression cases before §26 approval |
| SBOM, vulnerability scanning, backup/restore, incident runbooks published | SBOM script + CI artifact; restore drills and incident runbook published; **dependency-vulnerability scan not wired in CI** | `scripts/generate_sbom.py`, `.github/workflows/ci.yml`, `docs/operations/runbooks.md`, ADR-0022/0023 | Wire dependency/container scanner into release gate |
| Privacy policy, terms, authorization agreement, vulnerability disclosure reviewed by counsel | Drafts prepared only | `policies/legal/*.md`, `SECURITY.md` | Qualified counsel review and owner sign-off |

## Release checks that run here

```bash
uv run pytest -q
uv run ruff check .
uv run ruff format --check .
uv run mypy apps/api/sentriqon_api
uv run python scripts/generate_sbom.py --output sbom.cdx.json
```

PostgreSQL RLS proof needs a disposable PostgreSQL database:

```bash
SENTRIQON_TEST_POSTGRES_URL=postgresql+psycopg://USER@127.0.0.1:PORT/DB \
  uv run pytest tests/integration/test_rls_postgres.py -q
```

## Blocked on a person or owner decision

- Independent human pen-test of Sentriqon itself.
- Legal review of privacy policy, terms, authorization agreement, and
  vulnerability disclosure policy.
- Payment provider (billing is a ledger only).
- Remote object storage, notifications, encryption-at-rest key management.
- Final production deployment shape and §26 approval signature.
