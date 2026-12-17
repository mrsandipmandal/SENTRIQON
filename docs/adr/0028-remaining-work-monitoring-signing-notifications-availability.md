# ADR-0028: Remaining slice - monitoring endpoints, plugin signing tool, assignment webhook, bounded availability runner

- **Status:** Implemented and verified 2026-12-17. §26 production approval is
  still NOT claimed.
- **Date:** 2026-12-17
- **Phase:** Remaining work after ADR-0027
- **Spec refs:** §5.12, §8.5, §9.3, §16, §26

## Context

After ADR-0027 the owner reviewed the remaining work list. The owner stated
that billing, selling and renting are not part of this work (payment
provider and card charging are not needed) and asked to complete the
remaining technical items: monitoring/alerting, plugin signing key,
assignment notifications and the bounded availability runner.

The items that need independent people (independent review, human pen-test,
legal counsel review, §26 production approval) and remote object storage
stay open and are not claimed here. No host was provisioned, no key was
issued and no outbound webhook was configured.

## Decisions

1. **Monitoring endpoints and alert guidance.** The API exposes:
   - `GET /readyz` - checks the database with `SELECT 1`; `200 ready` or
     `503 not_ready`.
   - `GET /metrics` - Prometheus text format: `sentriqon_up`,
     `sentriqon_ready`, `sentriqon_uptime_seconds`, `sentriqon_info{version}`
     and `sentriqon_http_requests_total{method,status}`. No tenant data and
     no credentials are in the output.
   `docs/operations/monitoring.md` lists scrape settings and sample alert
   rules (target down, readiness failing, 5xx rate, refused scans). The
   external monitoring stack and on-call owner remain the host operator's
   choice.
2. **Plugin signing tool.** `scripts/plugin_signing.py` has three commands:
   `keygen` (Ed25519 pair, private key mode 0600), `sign` (adds the
   base64 `signature` field over the canonical manifest JSON) and `verify`
   (uses `verify_manifest_signature`, exit 0 only for `valid`). The helper
   functions live in `scanning/plugin_signing.py` and are used by the
   existing production refusal gate. The operator owns the private key and
   the trusted public key file (`SENTRIQON_PLUGIN_PUBLIC_KEY`); rotation is
   replacing that file and re-signing manifests. No production key was
   created by this repository.
3. **Assignment notification webhook (opt-in).** `services/notifications.py`
   sends one JSON event when a finding is assigned, only when
   `SENTRIQON_NOTIFICATION_WEBHOOK_URL` is set. Payload fields: `event`
   (`finding.assigned`), `tenant_id`, `finding_id`, `assignee_id`, `due_at`,
   `actor`. No title, evidence, URL or secret is sent. A delivery failure
   never fails the assignment; the audit trail records
   `notification.sent` or `notification.failed` with the event name only.
4. **Bounded availability runner.** `scanning/availability_runner.py`
   implements `run_bounded`: it walks the ramp plan stage by stage, sends
   only planned requests through an injected transport, checks the shared
   stop conditions (`evaluate_stop`) before and after every request, and
   stops on a failed stage-boundary health check. The adapter accepts an
   optional `transport` and `clock`; without a transport it stays plan-only
   and sends no traffic. A run returns an `availability_run_completed` or
   `availability_stopped` finding (and `availability_health_check_failed`
   on a failed health check). Live load is not sent by default; a caller
   must supply the transport after the separate written approval (§8.4).

## Consequences

- Decision-queue items 1, 5, 6, 7 are closed by owner direction (`1` as not
  needed: no selling or renting). Items 2, 10, 11, 12 remain open.
- `production-readiness.md`, `decision-queue.md`, `deployment.md` and the
  monitoring note record the new state.
- Still not claimed: independent review, human pen-test, legal review,
  remote object storage and §26 production approval.
