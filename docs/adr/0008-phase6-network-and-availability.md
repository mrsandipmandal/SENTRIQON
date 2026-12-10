# ADR-0008: Static network scope inventory and bounded availability planning

- **Status:** Accepted (provisional where noted)
- **Date:** 2026-12-10
- **Phase:** 6 (Network & Availability)
- **Spec refs:** §5.8, §5.12, §8.2, §8.3, §8.4, §8.5, §9.3, §22

## Context

Phase 6 covers network service assessment and controlled availability
testing. The spec calls for Nmap/Greenbone-class adapters and a k6/Locust
load workflow, but no such binary is installed in this environment and no
live target may be touched without verified scope, approval and worker
revalidation. The safe slice is therefore the same pattern as Phases 4 and
5: validate declared scope statically, parse tool output when a tool report
is supplied, and refuse to improvise traffic.

## Decision

1. **Scope rules live in one pure module.** `scanning/network.py` validates
   declared CIDRs and literal IPs: strict networks only, no whole address
   space, a 4096-address cap, no multicast/reserved/link-local/metadata
   ranges, and no private ranges unless the scope opted in for a lab/local
   environment. It also owns the declared risky-port table, exclusion
   matching, the `LoadBudget` completeness check, the gradual ramp plan, and
   the automatic stop conditions (§8.5). Nothing in the module opens a
   connection.
2. **`network-inventory` is the static default.** It reads only the approved
   scope hosts and ports from the `JobSpec`, reports declared CIDRs,
   unsafe/over-broad declarations, loopback declarations, excluded ranges
   (skipped silently) and risky declared ports, and makes no connection.
   Findings describe declaration, never observed reachability. The worker
   selects it, together with `nmap`, for `network` targets when no explicit
   adapter list is given; an explicit plan may still choose either adapter.
3. **`nmap` degrades like ZAP.** `build_argv` validates every target first
   (CIDR caps, then the egress guard per expanded address or hostname),
   builds a fixed argv list (`-Pn -sV --version-intensity 0`, explicit
   ports, `--` separator, no shell), and raises `AdapterUnavailable` when no
   `nmap` binary is installed. The worker records a failed `ToolRun`
   instead of crashing. Nmap XML is refused if it declares a DTD, and only
   open/filtered port facts become findings; no NSE vulnerability scripts
   run in this phase.
4. **Availability is planned, never fired, in this phase.** The
   `availability` adapter requires the `availability_controlled` profile
   (§8.4). It derives total-request and data-transfer caps from the scope
   rate/duration, validates the complete budget, builds a three-stage ramp
   that never exceeds the caps, checks the target URL against the egress
   guard, and returns one `availability_plan` finding stating that no
   traffic was sent. `build_argv` exists for the future bounded k6 runner
   and refuses when k6 is absent. `parse_k6_summary` maps a supplied k6
   summary to error-rate/latency findings with the same stop thresholds.
5. **The worker revalidates the budget.** `_revalidate` re-derives the load
   budget from the scope row for `availability_controlled` plans, so a scope
   edited after queueing cannot smuggle an unbounded run past the gate. The
   adapter selection also keys off the profile, so a `safe_active` plan
   never selects the availability adapter by default; forcing it still
   fails `validate_config`.

## Consequences and known gaps

- No live Nmap scan ran here: `nmap` is not installed, so the adapter's
  report parser is unit-tested with synthetic XML only. The same applies to
  k6/Locust: health reports their absence, parsers are tested, and no load
  traffic was sent anywhere.
- No Greenbone/OpenVAS, Wireshark/pcap, SSLyze, Nessus or JMeter adapter
  exists yet. DNS and TLS configuration remain with the Phase 2/3 adapters.
- CIDR scope is capped at 4096 addresses and IPv6 CIDRs are inventoried but
  not expanded for scanning. Private ranges stay lab-only behind the
  existing egress rules; loopback still requires the enrolled Local Agent.
- The load budget's total-request and data caps are derived from the scope
  rate and duration (8192 bytes per planned request) rather than stored as
  first-class scope fields; the bounded runner phase should make them
  explicit scope data before any traffic is sent.
- Production load testing still needs the separate written authorization and
  provider notification §5.12 requires; the engagement authorization record
  alone is not that permission, and this phase sends no traffic to test it.
