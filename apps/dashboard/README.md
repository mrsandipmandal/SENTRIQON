# Sentriqon Dashboard

Static dashboard. It calls the REST API with an `X-API-Key` header.
It never scans, never logs in, and never stores a secret in the page.

Open `index.html` from a local static server:

```bash
python3 -m http.server 8001 --directory apps/dashboard
```

Then set the API base and API key in the form. The key stays in the
browser tab only; nothing is saved to localStorage.

Views:

- Health and version (`GET /healthz`)
- Monthly quota (`GET /api/v1/tenant/quota`)
- Per-minute rate-limit status (`GET /api/v1/tenant/rate-limit`)
- Evidence retention setting (`GET /api/v1/tenant/retention`)
- Billing invoices (`GET /api/v1/tenant/billing/invoices`)
- Findings list with severity filter (`GET /api/v1/findings`)

The dashboard is read-only by design. Scan start, approvals, and
finding transitions stay in the API and MCP paths, where the gate
and audit trail live.
