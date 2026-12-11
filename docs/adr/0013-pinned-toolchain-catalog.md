# ADR-0013: Pinned toolchain catalog for binary-dependent adapters

Status: accepted (bounded slice). Date: 2026-12-11.

## Context

Eight adapters need an upstream binary in the worker image: `tls`
(testssl.sh), `nmap`, `schemathesis`, `trivy`, `checkov`, `semgrep`, `zap`,
`nuclei`. Before this change each adapter did its own
`shutil.which(...)` and reported its hard-coded `version` as if it were the
installed version. A wrong-version binary on PATH therefore looked
"available", and there was no single place that said which version the
worker image must install (spec §9.2, §18.2, §20).

## Decision

1. One catalog, `scanning/toolchain.py`, records for each binary-dependent
   plugin: the plugin_id, the acceptable PATH command name(s), the pinned
   version, and the fixed version command argv. "latest" is never allowed.
2. Each such adapter's `health()` now goes through
   `toolchain.binary_health(plugin_id, missing_detail)`:
   - binary missing -> `available=False`, version = pin, detail = missing text;
   - binary present but its version output does not match the pin ->
     `available=False`, version = installed token, detail shows
     "expected <pin>, found <x> (<path>)";
   - binary present and version matches (or no version token could be read)
     -> `available=True`, version = installed token or pin, detail = binary path.
3. The version command is a fixed argv from the catalog, resolved through
   PATH by `shutil.which`, run with `shell=False` and a 10 second timeout.
   Only the first version-looking token (max 64 chars) is kept. A failing,
   hanging, or silent binary returns `None`, never an exception.
4. Adapters resolve the binary through `toolchain.require_binary(...)`
   instead of their own `shutil.which` list, so PATH names live in one
   place only. The same helper backs `toolchain_status` for `health()`.
5. `availability` is deliberately NOT in the catalog yet: it does not run k6
   (plan only, §5.12), so there is no binary to pin. Add it when the bounded
   runner lands.
6. A mismatched version is refused at run time, the same as a missing
   binary: `require_binary` raises `AdapterUnavailable` for both, so
   `build_argv` (and therefore `execute`) never runs a wrong-version
   binary. `health()` reports the same state for planning. The scan loop
   records a failed `ToolRun`; it never crashes.

## Consequences

- Upgrading a tool now means: review the new version, check the parser
  against a real report, update the pin in `toolchain.py` and the adapter's
  `version` together (a test enforces they match), then stage and promote
  (spec §9.1). Rollback = revert the pin.
- `health()` takes up to ~10s worst case per tool when a binary hangs; in
  practice version commands return immediately. `GET /adapters` calls
  `health()` per adapter, so a hung binary can delay that endpoint; the
  timeout bounds it.
- No binary was installed by this change. Live runs against a real
  testssl.sh/nmap/etc. binary still need a worker image with the pinned
  versions installed (Step 1.2 of the roadmap).

## Not in this slice

- Worker container isolation (non-root, read-only rootfs, CPU/RAM/time
  quotas, egress proxy) — §9.4, roadmap Step 1.3. Binary tools must not be
  promoted to production defaults, nor run against non-lab targets, until
  that lands.
- Plugin catalog table in the database (§12) and image digest pinning.
- Live-target runs of any binary tool.
