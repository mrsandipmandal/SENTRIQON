# ADR-0020: Owner decisions (§25) and the scoped network sandbox

- **Status:** Implemented 2026-12-12 (lab slice)
- **Date:** 2026-12-12
- **Phase:** Remaining work, Phase 1 (§25 decisions) and Phase 3
  (remaining tools live, scoped network sandbox, script-tool probes)
- **Spec refs:** §8.3, §9.2, §9.4, §25, ADR-0013, ADR-0014, ADR-0016,
  ADR-0018

## Context

ADR-0018 built the Phase 10 code slices and left eight §25 owner
decisions, the six remaining tool installs, live network runs, the
scoped-network sandbox, and the script-tool version probes open,
because each needed an owner answer or an install approval. The
owner has now answered. This ADR records those answers and the
sandbox design they unlock. It does not claim Phase 10 exit or §26
production readiness (ADR-0018 stands for that).

## Owner decisions (§25), 2026-12-12

1. **License: AGPLv3.** The `LICENSE` file is the official GNU AGPLv3
   text (sha256 `0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0`).
   The owner removed the file in commit `269e20d` and restored it on
   2026-12-15 (ADR-0025).
   Tool licences stay upstream's own (ZAP Apache-2.0, Nuclei MIT,
   Nmap NPSL, testssl GPLv2, Schemathesis MIT, Semgrep LGPL-2.1 CE);
   they bind separately from this project's licence.
2. **Deployment: as MCP.** SENTRIQON is operated as an MCP server
   (`apps/mcp-server`, stdio JSON-RPC with the six contract tools,
   ADR-0018 item 6) against the same service layer and gate as REST.
   The modular monolith stays; there is no separate production
   worker cluster in this slice.
3. **AI provider: not applicable / `na`.** No hosted or local model
   is wired. Report intelligence remains the deterministic code in
   `scanning/intelligence.py`.
4. **Identity provider: none (`na`).** No OIDC/SAML/MFA. The API key
   remains the only login, exactly as today. Consequently Phase 4
   step 1 (SSO) is dropped. PostgreSQL row-level security is built
   in ADR-0021 as defence in depth on top of the service-layer tenant
   filter; it keys on the tenant bound from the authenticated API key,
   not on an external identity.
   This decision is closed: there is no identity provider, so OIDC,
   SAML and MFA are dropped and no SSO code exists. If the owner
   later needs SSO, it needs a new ADR and owner approval first.
5. **Evidence retention period: unchanged.** The mechanics from
   ADR-0018 item 3 stay; the period itself remains unset by default
   (keep forever) until the owner sets `evidence_retention_days`
   per tenant/engagement. No period is invented here.
6. **Commercial integrations (Burp/Nessus): none.** No licence or API
   access was sought; nothing is built for them.
7. **Local Agent scope: the whole process (`hole process`).** The
   agent runs the full worker process locally (API + worker loop),
   not a scanner-only shim. Concretely this is the existing
   `apps/api` entry point plus the worker's `_job()` loop on the
   owner's machine; the production loopback block stays for the
   *remote* API shape, and a local deployment opts in explicitly.
   No new loopback exception is added by this ADR.
8. **MCP client verification: owner-accepted stdio shape.** The stdio
   JSON-RPC server is the supported surface. No specific desktop IDE
   is certified by this ADR.

## Tool installs (Phase 3 step 2, ADR-0016 rules)

Owner approved installing the remaining six pinned tools. Each came
from an official source with a SHA-256 check recorded in the install
notes under `~/.local/sentriqon-tools/<tool>/<version>/`:

| Tool | Version | Source | Identity check |
|---|---|---|---|
| nuclei | 3.3.0 | GitHub release zip | publisher checksum matched |
| nmap | 7.95 | nmap.org tarball, built from source | tarball sha256 recorded |
| tls (testssl.sh) | 3.2.3 | upstream release tree | tree under version folder |
| semgrep | 1.80.0 | PyPI wheel + `semgrep-core` binary | wheel sha256 recorded; core identical to venv copy |
| schemathesis | 3.39.0 | PyPI (venv) | `--version` = 3.39.0 |
| zap | 2.15.0 | official Docker image layers | manifest digest recorded; `zap.sh -version` = 2.15.0 |

Per-run template/data content (nuclei templates) is fetched on the
host only, never inside a scan.

## Scoped network sandbox (Phase 3 step 3)

Probed on this host before coding:

- `bwrap --unshare-all --share-net` shares the host network namespace
  and reaches the host network; a private network namespace without
  `--share-net` has no route and no working DNS.
- DNS inside the sandbox needs the host resolver folder
  (`/run/systemd/resolve`, the 127.0.0.53 stub) bound read-only;
  bound, resolution works; unbound, it does not.
- `unshare --user --map-root-user` fails on this host
  (`Operation not permitted`), and per-destination nft/iptables rules
  need root. So a namespace-internal filter is not available.

Decision: **the enforcement point is a small host-side egress proxy**
(`scanning/proxy.py`), not the namespace.

- The network tool runs in the sandbox with `--share-net` and is
  pointed at a loopback HTTP CONNECT proxy through fixed argv/env
  only (nuclei `-proxy`, testssl `--proxy`, schemathesis
  `--request-proxy`, the ZAP upstream chain below).
- For every CONNECT the proxy re-checks the destination through the
  same `EgressGuard` allowlist the adapter checked, then resolves
  through the guard's resolver and connects to the pinned address,
  so a DNS rebind cannot swap the address after the check
  out-of-scope destinations get `403`.
- Raw-socket tools cannot use an HTTP proxy. Nmap's default SYN scan
  (`-sS`) needs raw sockets and would stay refused; instead the
  adapter now runs an **unprivileged connect scan** (`-sT
  --unprivileged`) so every probe is an ordinary TCP connect that
  nmap relays through the same scoped HTTP CONNECT proxy via
  `--proxies`. The proxy re-checks each destination through the
  same `EgressGuard` and pins the resolved address, so nmap is
  subject to the identical scope enforcement as nuclei, TLS,
  schemathesis and ZAP. `-sV` runs at `--version-intensity 0` and
  no NSE vulnerability scripts run. That is the scoped answer for
  nmap; a raw-socket scan is still not available.

ZAP specifics (verified against the installed tree): the baseline
script starts ZAP through `/zap/zap-x.sh`. It only starts ZAP inline
(no docker shell-out) when it believes it runs in a container
(`IS_CONTAINERIZED=true`); otherwise it tries docker, which does not
exist in the sandbox. With the container flag set its reports land
in `/zap/wrk`, so the adapter binds the work dir read-write at
`/zap/wrk` beside the read-only tree (tree entries bind one by one
under an empty `/zap` dir so the writable mount can sit inside).
The adapter uses `--auto` (the Automation Framework path) and passes
the scoped proxy as ZAP's upstream chain
(`connection.proxyChain.*` config keys, `-config` through the
script's `-z` option). The classic (non-AF) path is not used.

## Script-tool version probes (Phase 3 step 4)

`toolchain.py` now resolves binaries from `SENTRIQON_TOOLS_DIR`
(first) or PATH. The sandbox gained a multi-file bind
(`tool_dir=True`): the tool's install root binds read-only at the
*same host path* inside the sandbox and argv tokens keep their host
paths, because venv entry points carry absolute shebangs
(`#!/home/.../venv/bin/python`) that only resolve there, and venv
`site-packages` sits at the root's `lib/`, not in the entry's `bin/`
parent. The bind root is the entry's parent folder raised to the
first ancestor holding a `lib` folder (a venv root). The
interpreter's own symlink chain (a venv python pointing into a
uv-managed installation, mid-chain version-alias links included)
binds hop by hop at its host paths too, so the kernel resolves the
shebang inside the sandbox. Semgrep and ZAP probe a `probe_name`
file (`semgrep-core -version`, `zap.sh -version`) because neither
entry point prints a version the catalog way. Semgrep runs from its
Python 3.12 venv (`venv12`, with `setuptools<81` for
`pkg_resources`); the Python 3.14 venv is broken by an upstream
protobuf incompatibility and is not used. Its `semgrep` entry is the
python `pysemgrep` script (the osemgrep launcher execs `pysemgrep`
from PATH, which the sandbox does not provide). Because `--config
auto` cannot run with metrics off and needs registry access,
semgrep uses a committed local offline ruleset
(`scanning/rules/semgrep/sentriqon-baseline.yaml`), bound read-only.
Schemathesis probes with `--version` (verified: `run --help`'s first
version-like token is not the version). Testssl's `--severity` takes
uppercase levels (`LOW`, not `low`).

## Live lab runs (Phase 3 step 5)

One tool at a time against lab fixtures only (this host): a
self-written source archive, a local HTTP target on the LAN address
(private-range scope opt-in; loopback stays blocked by the guard),
a self-signed HTTPS target, and a self-written nuclei template.
Results, all through the real adapter `execute` path:

| Tool | Result |
|---|---|
| semgrep | 2 findings on the fixture archive |
| nuclei | 1 finding (lab template via scoped proxy, absolute-form) |
| tls | findings from testssl against the HTTPS fixture |
| schemathesis | ran clean: 0 findings (fixture honours its schema) |
| zap | 3 findings (CSP/header alerts) via AF + proxy chain |
| nmap | 1 finding (`Open port 18080 (unknown service)`,
|      | `network:192.168.1.19:18080`) via unprivileged connect scan |

The same five network tools were re-run on 2026-12-14 through
`execute` with fresh fixtures: nuclei 1 finding, tls 22 findings,
schemathesis 0 findings, zap 4 findings, nmap 1 finding
(`Open port 18080 (unknown service)`). The first TLS attempt
failed only because the fixture server had died. Out-of-scope host
and port both returned `EgressDenied` for nmap.
Exact commands, the `SENTRIQON_TOOLS_DIR` requirement and the
per-tool results are in ADR-0024.

The proxy also forwards absolute-form plain HTTP (nuclei sends it
for `http://` targets; CONNECT alone got a 405) through the same
guard check and resolver pinning as CONNECT tunnels. Out-of-scope
destinations still get 403 on both paths; origin-form requests get
400. A full nuclei-templates run (10,573 templates) exceeds the
300s run cap at lab rate limits; the lab-template run is the proof,
not a full-corpus timing claim. Testssl's full scan likewise needs
the job's full duration budget.

## Consequences

- Guard-first refusal is unchanged: an out-of-scope target is refused
  by the guard before any proxy, sandbox, or tool run.
- File-based tools (trivy/checkov/semgrep) keep the no-network
  sandbox exactly as before; `allow_network` only opens the
  namespace for the proxy-pointed tools.
- Nmap runs as an unprivileged connect scan (`-sT --unprivileged`)
  through the same scoped CONNECT proxy as the other network tools;
  raw-socket SYN scans remain unavailable. Out-of-scope host and
  port are refused by the guard before any run.
- Live lab runs happen only against lab fixtures (private-range
  opt-in scope on the LAN address), one tool at a time. No other
  live target.
- Not claimed: SSO (dropped by decision 4), pen-test, PostgreSQL
  restore drill, §26 readiness. Billing ledger mechanics and RLS
  were built later in ADR-0022 and ADR-0021 respectively; a billing
  provider is still an owner decision.
