# ADR-0002: Control plane / execution plane separation

- **Status:** Accepted
- **Date:** 2026-12-10
- **Phase:** 0 (Foundation)
- **Spec refs:** §4, §9.4, §14, §21

## Context

Scanners are untrusted third-party code that makes outbound network requests
and parses hostile input. The control plane stores business records, approvals
and findings. Mixing the two gives a scanner process access to credentials, the
database and the API surface.

## Decision

Separate the system into two planes:

1. **Control plane** — API, MCP server, identity/tenant/policy, planning,
   orchestration, findings, reporting. Implemented as a **modular monolith**
   under `apps/` and `services/`, one deployable unit initially.
2. **Execution plane** — disposable, isolated scanner workers under `workers/`,
   plus the customer `agents/local-agent/`. Workers receive narrowly scoped,
   signed jobs and have no database or control-plane network access.

Hard rules:

- No plugin/scanner runs in the API or MCP process (`apps/`, `services/`).
- Workers reach the network only through the egress gateway, restricted to the
  approved destination list (§8.3).
- Splitting control-plane modules into independent services happens only when
  operational scale or team boundaries justify it — avoid premature
  microservices.

## Consequences

- A compromised worker cannot read tenant records or approvals.
- Requires a job-dispatch protocol (Temporal), signed manifests and an egress
  proxy from Phase 1 onward.
- Slightly more deployment surface than a single process; accepted for the
  isolation guarantee.
