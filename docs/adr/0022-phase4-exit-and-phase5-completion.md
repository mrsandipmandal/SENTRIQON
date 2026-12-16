# ADR-0022: Phase 4 exit work and Phase 5 completion

- **Status:** Implemented 2026-12-12 (code and one restore drill;
  billing provider, pen-test, and §26 readiness still open)
- **Date:** 2026-12-12
- **Phase:** Remaining work, Phase 4 (Phase 10 exit) and Phase 5
  (services and interfaces)
- **Spec refs:** §12, §16.1, §22, §25, §26, ADR-0018, ADR-0020,
  ADR-0021

## Context

ADR-0021 closed the database and storage foundation. ADR-0020
recorded the owner decisions: AGPLv3, MCP deployment, no AI provider,
no identity provider (so SSO is dropped), no retention period set, no
commercial integrations, Local Agent is the whole process, and the
MCP stdio shape is the supported surface.

This ADR records Phase 4 (Phase 10 exit) and Phase 5 (services and
interfaces) against those decisions. It does not claim Phase 10 exit
or §26 readiness.

## Decision

### Phase 4 — Phase 10 exit

1. **Single sign-on: dropped by decision.** ADR-0020 decision 4 says
   the identity provider is none (`na`) and the API key stays the only
   login. No OIDC, SAML, or MFA is built. `auth.py` keeps API-key
   authentication with role checks, unchanged.
2. **Local Agent: whole process.** `scripts/local_agent.py` is the
   launcher. It runs the full worker process locally (migrations,
   the worker loop with `--once`, or the API on loopback with
   `--serve`), not a scanner-only shim. It defaults
   `SENTRIQON_ENVIRONMENT` to `local` and adds no loopback exception:
   the egress guard still refuses loopback and private ranges unless
   a lab scope opts in, exactly as before.
3. **Billing: ledger mechanics, no provider charge.**
   `services/billing.py`, `invoices` and `payments` tables
   (in the baseline migration, RLS covered), tenant pricing
   (`billing_unit_price_minor`, `billing_currency`, `billing_unit`;
   default 0 = no charge), and `GET`/`PUT
   /api/v1/tenant/billing/...` routes. One invoice per tenant per UTC
   month (``YYYY-MM``), amount = quantity (scans created) x frozen
   unit price, status ``draft -> issued -> paid`` (zero-amount is paid
   at generation). Payments are records of money received, entered by
   an operator; an overpayment or a payment on a draft is refused.
   No card is charged by this system. A payment provider choice stays
   an owner decision under §25; when one is picked, its webhook
   writes the same `payments` rows.
4. **Per-minute rate limit: already built** (ADR-0018 item 2,
   `services/rate_limit.py`). Verified unchanged this round.
5. **Pen-test: not done, not claimed.** A pen-test of Sentriqon itself
   is human work by a tester who was not the builder; it has not run.
   **Restore drill: run once, on SQLite only.** A fresh database was
   migrated to head, seeded with one tenant, dumped, and restored
   into an empty database file; the restored tenant row and the
   Alembic stamp read back correctly. The runbook order matters: the
   dump restores into an empty database, then
   `alembic upgrade head` confirms the stamp (running it before the
   restore makes the dump fail). A PostgreSQL restore drill has not
   run; the runbook stays as written for that shape.

### Phase 5 — services and interfaces

1. **Dashboard** (`apps/dashboard/index.html`): read-only page,
   now with a billing section. API key stays in the tab.
2. **MCP server** (`apps/mcp-server/server.py`): the six contract
   tools, plus a read-only `sentriqon_billing_summary`. Each tool call
   now binds the tenant to its session before the first query
   (``set_tenant``), so PostgreSQL RLS (ADR-0021) holds on the MCP
   path too; the service-layer tenant filter underneath is unchanged.
3. **Client SDK** (`packages/client-sdk/sentriqon_client.py`):
   stdlib-only client over the REST surface, unchanged this round
   besides the billing surface it can now reach through the same
   endpoints.
4. **Common schemas and report templates**:
   `packages/common-schemas/plugin.json` (plugin manifest schema) and
   `packages/report-templates/default.html` (customer-facing HTML
   starting point). Present; the API renderer remains authoritative.
5. **Plugin catalog and schema**: `GET /api/v1/plugins` lists the
   adapter catalog with health; manifests verify through
   `scanning/plugin_signing.py` (ADR-0018 item 9). The plan text for
   this step was cut off in the approved-plan copy; the built slice
   is recorded here as it stands.

### Still open (not claimed)

- Billing provider (§25 owner decision). Ledger only until then.
- Pen-test of Sentriqon itself. Not run.
- PostgreSQL restore drill. Only the SQLite drill ran.
- Assignment notifications and multi-step remediation approval
  (Phase 5 step 7 in ADR-0018). Needs a notification provider
  decision and a product decision on the approval step.
- §26 production approval: approved threat model, independent
  review, legal review, encryption/retention proof. Not claimed.

## Consequences

- Phase 4 steps 2–4 and the Phase 5 interfaces now have running code
  with tests. Step 1 (SSO) is closed by owner decision, not by code.
- Billing writes audit events and filters by tenant like every other
  service. A zero price turns no refusal into an allow; it only
  stops charging.
- The restore runbook section gains one proven order fact (dump into
  an empty database first). §26 still needs its PostgreSQL proof.
