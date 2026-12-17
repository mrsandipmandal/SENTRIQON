# Runtime prerequisites by target OS

This page lists what the host needs for each target family and what the
static analysis deliberately does **not** do. All scanning runs only from
`scripts/run_worker.py`; the API and MCP processes never execute an adapter.

## Host baseline (Linux)

- Python 3.12+ and `uv` (this repo is tested on Linux).
- PostgreSQL for production (`SENTRIQON_DATABASE_URL`); SQLite is the lab
  default. Run migrations with `alembic -c migrations/alembic.ini upgrade head`
  or let the API/worker start path run `upgrade_head()`.
- `bwrap` (bubblewrap) and `systemd-run` for sandboxed binary adapters and
  version probes. Without them a binary tool shows available with its pin but
  a scan refuses; `SENTRIQON_SANDBOX_BINARY_TOOLS=0` is a lab-only unsandboxed
  fallback.
- Pinned tool binaries under `SENTRIQON_TOOLS_DIR` (default lookup is PATH).
  Versions and install checks are recorded in ADR-0016, ADR-0020 and ADR-0024.
- Secrets: worker environment variables referenced by `env://NAME` or Vault
  via `VAULT_ADDR` + `VAULT_TOKEN` for `vault://path#field`. Literal secrets
  are rejected.
- Production shape: systemd units in `deploy/systemd/` and the deployment note
  `docs/operations/deployment.md` (ADR-0027). OS/disk-level encryption of the
  PostgreSQL volume and artifact directory is a host prerequisite.
- Evidence retention default is 365 days (ADR-0027); the purge timer runs
  `scripts/run_retention.py`.

## Mobile targets (Android / iOS)

- **APK**: static parsing only (manifest, exported components, permissions,
  deep links, WebView flags, etc.). No Android SDK, emulator, device or ADB is
  required and none is used. DEX/native code is not decompiled.
- **IPA**: static parsing only (Info.plist, ATS settings, URL schemes,
  Mach-O header). No Xcode or macOS host is required; no iOS runtime,
  emulator or device is used. Entitlements and code signatures are not parsed.
- No sample is installed or executed on any OS.

## Desktop targets (Windows / macOS)

- **Windows**: static parsing of PE/EXE/DLL, MSI, MSIX/APPX containers
  (headers, hardening flags, Authenticode presence, imports, manifests). No
  Windows host, Wine, VM or installer execution is needed.
- **macOS**: static parsing of Mach-O binaries and `.app` bundles (headers,
  sandbox/entitlement declarations present in files). No macOS host, Xcode or
  runtime is needed.
- Optional external tools Ghidra (`ghidraRun`/`analyzeHeadless`) and BinSkim
  are reported by `health()` only; the in-process adapter does not call them.
  No dynamic/VM runner is provided.

## Network and file tools

- Network tools (ZAP, Nuclei, testssl.sh, Schemathesis) run under the sandbox
  with `--share-net` and must reach targets only through the scoped loopback
  proxy in `scanning/proxy.py`. Do not put these binaries on a host without
  the proxy path; the adapters enforce it in argv/env.
- Nmap runs as an unprivileged connect scan (`-sT --unprivileged`)
  through the scoped loopback proxy (`--proxies`); raw-socket SYN scans
  are not available. Out-of-scope destinations are refused by the guard
  before any run.
- Trivy, Checkov and Semgrep run without network in the file sandbox. Trivy
  DB cache binds as an overlay; probe flags and cache notes are in ADR-0015.
- Availability adapter validates budgets and stop conditions only; it sends no
  load traffic and k6/Locust are not required.
