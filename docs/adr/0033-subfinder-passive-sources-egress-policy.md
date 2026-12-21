# ADR-0033: Subfinder passive sources and egress policy

- **Status:** Accepted (Option A, in-scope-only) on 2026-12-21. The current
  in-scope-only behavior is the operating rule; no third-party passive-source
  egress is allowed.
- **Date:** 2026-12-21
- **Phase:** Remaining work, recon egress policy
- **Spec refs:** §8.2, §8.3, §9.4, §20, ADR-0020, ADR-0029, ADR-0031

## Context

Subfinder 2.6.6 runs inside the worker sandbox with `--share-net`. Its
network access goes through `ScopedProxy` via `-proxy`. `ScopedProxy` only
allows destinations accepted by `EgressGuard`: the approved target hosts,
ports and URL prefixes for the scan.

Subfinder's passive sources are third-party services, not the approved
target. The live run in ADR-0029 observed attempts to reach
`api.hackertarget.com`, `certificatedetails.com`, `crt.sh`,
`dnsdumpster.com`, `jonlu.ca`, `leakix.net` and `otx.alienvault.com` on
port 443. The proxy refused every request with HTTP 403. Subfinder still
exited 0 with an empty report, so the adapter returned 0 findings. Retries
against refused sources can consume scan time (ADR-0029, ADR-0031).

The adapter parser drops every reported hostname that is not already in
scope. Scope never expands implicitly: spec §8.2 says discovered
subdomains are out of scope until separately validated and approved.
Spec §8.3 requires an allowlist at a dedicated proxy/firewall, re-checks
for new hosts and redirects, and forbids plugins from bypassing egress
controls.

## Options

### Option A: Keep subfinder in-scope-only (recommended default)

Keep `ScopedProxy` and `EgressGuard` unchanged. Do not send target names
to third-party passive sources from the worker. Subfinder still verifies
and reports names that the operator already approved in scope; it does
not discover new subdomains.

Pros:
- Matches spec §8.2 and §8.3 with no new egress exception.
- Sends no target or engagement data to third parties.
- No new tenant setting, secret or external dependency.
- Keeps the current allowlist model simple and auditable.

Cons:
- Live passive subdomain discovery does not work.
- A run may spend time on refused source requests.
- Operators need a separate, approved path to add new names to scope.

### Option B: Explicit opt-in third-party passive-source allowlist

Add a second destination policy for a fixed, operator-owned list of
approved passive-source hosts (for example only port 443 over HTTPS).
Passive sources stay separate from target scope and are never added to
`EgressGuard` target scope automatically.

Required safeguards if this option is chosen:
- Disabled by default and explicitly enabled per deployment and per scan
  plan or tenant after owner approval.
- Only exact allowlisted source hostnames and ports. No user-supplied
  proxy or arbitrary source host. HTTPS only.
- The proxy still blocks metadata, link-local and unapproved private
  addresses, resolves DNS itself and pins the address before connect.
- No redirects to unlisted hosts. Re-check every new host or port.
- Per-run request/byte/time bounds and audit logging for each allowed
  external source request.
- A clear customer-facing warning that the queried target name is sent
  to the third party. Source API keys use existing secret refs only.
- Parser still drops discovered names outside approved scope. Adding a
  new name to scope stays a separate approval step.
- New unit/integration tests prove target scope cannot reach external
  sources and passive-source allowlist cannot reach arbitrary hosts.

Pros:
- Enables live passive discovery with an explicit policy.
- Keeps scope expansion and third-party data sharing visible.

Cons:
- Adds a second egress policy and more configuration surface.
- Needs owner review of provider terms, privacy and engagement data.
- Adds failure modes and tests around retries and source availability.

### Option C: Offline or operator-imported passive results

Do not allow the worker to reach third-party passive sources. An operator
runs passive collection outside Sentriqon, validates the results and
imports approved names or inventory through the normal approval path.
Worker egress stays in-scope-only.

Pros:
- No third-party egress from the worker.
- Keeps the current proxy and scope model unchanged.
- Allows manual review before any name enters scope.

Cons:
- Not automatic. Results are only as fresh as the last import.
- Requires an import or approval workflow for discovered names.

### Option D: Dedicated OSINT egress gateway

Run a separate operator-managed gateway for approved passive-source
traffic, outside the normal target proxy. It has its own fixed allowlist
and audit trail.

Pros:
- Separates target scanning from passive-source collection.

Cons:
- Adds a service and deployment step that is larger than the current
  MVP slice needs.
- Still needs the same data-sharing approval and parser scope filtering
  as Option B.

## Decision

**Recommended: Option A now.** Keep subfinder in-scope-only. Do not
loosen `ScopedProxy` or `EgressGuard` for third-party passive sources
until an owner decision explicitly approves Option B, C or D. This
confirms the current behavior recorded in ADR-0029 and ADR-0031.

Option B is the only live-discovery option proposed here. It needs a
separate implementation ADR or update to this ADR before any code
change.

## Consequences

- Code change: `SubfinderAdapter.execute()` now takes a fast path. It validates
  targets, then returns no findings without running subfinder, so refused
  passive-source retries do not consume scan time.
- The subfinder adapter limitation stays accurate: passive sources are
  refused, and only in-scope names are reported.
- ADR-0029 and ADR-0031 remain the live-run and parser records for the
  current behavior.
- A future owner decision for Option B must first define the allowlist
  owner, data-sharing notice, provider terms and tests for the separate
  egress policy.
