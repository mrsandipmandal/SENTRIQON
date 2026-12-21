# ADR-0029: Recon adapters (subfinder, httpx, naabu, katana) install and live lab run

- **Status:** Verification record. No product decision is made here.
- **Date:** 2026-12-18
- **Phase:** Remaining work, recon adapter slice
- **Spec refs:** §8.3, §9.2, §9.4, §20, ADR-0020

## Installed binaries (ADR-0016 layout)

All four came from official GitHub release zips. Each zip SHA-256 matched
the publisher checksum file for that release before extraction.

| Tool | Version | Binary under `~/.local/sentriqon-tools/` | Zip SHA-256 |
|---|---|---|---|
| subfinder | 2.6.6 | `subfinder/2.6.6/subfinder` | `6fda32fe1f5750e63fa07c112b1b615d033e425c6dc6659ed8ec61035eb8eba2` |
| httpx | 1.6.9 | `httpx/1.6.9/httpx` | `c8d36461b5d736e88c3f9104fed15f2112eb7263dbda35fd08aa5a771bddfb5f` |
| naabu | 2.3.1 | `naabu/2.3.1/naabu` | `834c01c2cdd02efdddb78afee594d1782e704ea6aa7db87e613cf721e11db608` |
| katana | 1.1.0 | `katana/1.1.0/katana` | `a3af74515c79b0a3e877eab280987b7247161978c49fcad428f00f9452c5bd56` |

Source URLs follow
`https://github.com/projectdiscovery/<tool>/releases/download/v<version>/<tool>_<version>_linux_amd64.zip`.
Checksum files: `<tool>_<version>_checksums.txt` for subfinder and httpx,
`<tool>-linux-checksums.txt` for naabu and katana.

Health through the product path (`SENTRIQON_TOOLS_DIR=~/.local/sentriqon-tools`):

```
subfinder available=True version='2.6.6'
httpx     available=True version='1.6.9'
naabu     available=True version='2.3.1'
katana    available=True version='1.1.0'
```

`httpx` is marked `tools_dir_only` in `TOOLCHAIN` because a common Python
package also ships an `httpx` command on PATH.

## Live lab run

Fixtures: a local HTTP fixture on the LAN address `192.168.1.19:18080`
(`/` 200 with links to `/admin` and `/api/health`, `/admin` 401,
`/robots.txt` 200). Scope opted in to the private range
(`allow_private=True`); loopback stays blocked. Every run used the real
adapter `execute` path, sandboxed (`bwrap` + 1 GiB `systemd-run` scope),
through the scoped loopback proxy.

| Adapter | Result |
|---|---|
| httpx | 1 finding: `recon_live_host`, info, `http://192.168.1.19:18080/`, status 200, title `Sentriqon Lab`, server `SentriqonLab/1.0` |
| naabu | 1 finding: `network_open_port`, medium, `network:192.168.1.19:18080` |
| katana | 3 findings: `recon_endpoint` for `/` (200), `/api/health` (200), `/admin` (401) |
| subfinder | 0 findings (see below) |

## Subfinder passive sources through the scoped proxy

Subfinder's passive sources are external third-party services, not the
approved target. The scoped proxy only allows destinations in scope, so
those source connections are refused (HTTP 403). Subfinder still exits 0
and writes an empty report; the adapter returns 0 findings.

Observed source attempts when subfinder ran with `-d app.example.test`
through an HTTP proxy (the same CONNECT path `ScopedProxy` handles):

```
CONNECT api.hackertarget.com:443
CONNECT certificatedetails.com:443
CONNECT crt.sh:443
CONNECT dnsdumpster.com:443
CONNECT jonlu.ca:443
CONNECT leakix.net:443
CONNECT otx.alienvault.com:443
```

Result through the scoped proxy: all seven refused, exit code 0, empty
stdout, empty report. This is the intended enforcement: no external
passive source is reachable unless the scope explicitly allowed it, and
the guard has no source-allowlist concept. With the current scope model,
subfinder through `ScopedProxy` reports only names that are already in
scope (the guard check on output); it cannot discover new subdomains.
Widening the proxy to reach passive sources would need a new owner
decision and an ADR.

## Two adapter fixes found by the live run

1. **naabu input flags.** naabu 2.3.1 on this host ignored `-host` and
   `-list` (exit 0, no scan output) and only scanned hosts read from
   stdin. `NaabuAdapter` now passes the already guard-checked targets as
   stdin text; `sandbox.run_sandboxed` gained an optional `stdin_text`
   argument (default `None`, so existing callers still get `DEVNULL`).
2. **naabu proxy type.** naabu `-proxy` is SOCKS5 only; pointed at the
   HTTP proxy it sent a SOCKS5 greeting to the HTTP listener, which
   returned 400 and produced 0 findings. `ScopedProxy` now also starts a
   loopback SOCKS5 CONNECT listener (`proxy.socks_url`, same
   `EgressGuard.check_url` check and resolver pinning; refused destinations
   get SOCKS5 reply `0x02`). naabu uses the SOCKS5 listener.

Discovery adapters (`nikto`, `whatweb`, `ffuf`, `gobuster`) have their own install and live lab run record in ADR-0030.

## Tests
- `tests/unit/test_proxy.py`: added SOCKS5 allow+relay and out-of-scope
  refusal tests; the existing HTTP proxy tests still pass.
- `tests/unit/test_recon_adapters.py`: naabu argv now expects no `-host`
  and the SOCKS5 `host:port` proxy value; the fake run path asserts the
  stdin host list.
- No adapter ignores scope: out-of-scope targets still raise
  `EgressDenied` before any run, and parser output outside scope is
  dropped.

## Proxy flag verification (all eight tools, 2026-12-21)

Every adapter passes its proxy as an argv flag. The sandbox clears the host
environment (`bwrap --clearenv`) and injects no `HTTP_PROXY`, so there is no
second, unverified proxy path. This table gives the verified flag, the value
`run_report` supplies, and the transport through `ScopedProxy`.

| Tool | Flag | Value passed | Listener / transport |
|---|---|---|---|
| `subfinder` | `-proxy` | `http://127.0.0.1:<port>` (`proxy.url`) | HTTP proxy; passive source APIs use HTTPS `CONNECT` |
| `httpx` | `-proxy` | `http://127.0.0.1:<port>` (`proxy.url`) | HTTP proxy; `CONNECT` for HTTPS, absolute-form for HTTP |
| `naabu` | `-proxy` | `127.0.0.1:<port>` (`proxy.socks_url`) | SOCKS5 only; flag rejects an `http://` URL |
| `katana` | `-proxy` | `http://127.0.0.1:<port>` (`proxy.url`) | HTTP proxy; `CONNECT` / absolute-form |
| `nikto` | `-useproxy` | `http://127.0.0.1:<port>` (`proxy.url`) | HTTP proxy; `CONNECT` / absolute-form |
| `whatweb` | `--proxy` | `127.0.0.1:<port>` (scheme stripped) | HTTP proxy; `CONNECT` / absolute-form |
| `ffuf` | `-x` | `http://127.0.0.1:<port>` (`proxy.url`) | HTTP proxy; `CONNECT` / absolute-form |
| `gobuster` | `--proxy` | `http://127.0.0.1:<port>` (`proxy.url`) | HTTP proxy; `CONNECT` / absolute-form |

Live smoke on 2026-12-21: real adapter `execute()` path, sandbox (`bwrap` +
1 GiB `systemd-run` scope), through `ScopedProxy`, against a local HTTP
fixture at `192.168.1.19:18080` with scope `allow_private=True`:

| Adapter | Result |
|---|---|
| `subfinder` | OK, 0 findings (external passive sources refused by the proxy) |
| `httpx` | OK, 1 `recon_live_host` finding |
| `naabu` | OK, 1 `network_open_port` finding |
| `katana` | OK, 1 `recon_endpoint` finding |
| `nikto` | OK, 0 findings on the plain fixture |
| `whatweb` | OK, 1 `web_technology` finding |
| `ffuf` | OK, 5 `web_discovered_path` findings |
| `gobuster` | OK, 5 `web_discovered_path` findings |

### Limitations and fixes found by this verification

1. **`whatweb --proxy` takes `host:port`, not a URL.** Its parser splits the
   argument on `:`; `http://127.0.0.1:43210` became host `http`, port `0`.
   `WhatwebAdapter.build_argv` now strips the scheme and passes
   `127.0.0.1:43210`. The local wrapper also uses `#!/usr/bin/env sh` (not
   `#!/bin/sh`): a `/bin/sh` shebang makes the sandbox follow the `/bin`
   symlink and bind `/` read-only, so bwrap cannot create `/work`.
2. **`nikto -useproxy` accepts `http://host:port`.** It parses the URL into
   `PROXYHOST`/`PROXYPORT` itself. Nikto 2.5.0's JSON reporter calls
   `JSON->new` while only loading `JSON::PP` (upstream bug), so `-Format json`
   exits 255 unless `JSON.pm` is loaded; the local install patches line 102 of
   `plugins/nikto_report_json.plugin` to `JSON::PP->new` (recorded in its
   `INSTALL.txt`).
3. **`gobuster 3.6 dir` has no `--format` flag.** Passing it failed with
   `unknown flag: --format`. The adapter now omits it and parses gobuster's
   text lines (`path (Status: N) [Size: N]`), while still accepting JSON/JSONL.
   `--proxy` accepts `http://host:port`.
4. **`subfinder` passive sources cannot work through the scoped proxy.** A
   logging proxy run on 2026-12-21 confirmed `-proxy` is honoured: subfinder
   sent `CONNECT` requests for `leakix.net:443`, `api.hackertarget.com:443`,
   `otx.alienvault.com:443`, `dnsdumpster.com:443`,
   `certificatedetails.com:443` and `jonlu.ca:443` (earlier run also saw
   `crt.sh:443`), all external to the approved scope, so `ScopedProxy` refuses
   them (HTTP 403). Subfinder then returns 0 findings, and retries against the
   refused sources can use the scan timeout. The adapter only reports host
   names already in scope. Reaching third-party passive sources needs a new
   owner decision and an ADR; do not widen the proxy silently.
5. **Tunnel redirects are not re-checked.** The proxy approves the destination
   host/port at request or `CONNECT` time; redirects followed inside the
   tunnel are the tool's own business (existing `proxy.py` limitation). Output
   parsing still drops any finding outside scope.

## Fresh live lab confirmation (2026-12-21)

Repeated after the ADR-0031 parser audit. Health through the product path
reported `available=True` for all four pinned binaries. The run used the same
fixture shape at `192.168.1.19:18080` (`/` links to `/admin` and
`/api/health`, `/admin` 401, `/api/health` 200), scope `allow_private=True`,
the real `execute()` path, `bwrap` + 1 GiB `systemd-run` sandbox and
`ScopedProxy`:

| Adapter | Time | Result |
|---|---|---|
| httpx | 1.5s | 1 `recon_live_host`: `http://192.168.1.19:18080/` |
| naabu | 2.7s | 1 `network_open_port`: `network:192.168.1.19:18080` |
| katana | 12.0s | 3 `recon_endpoint`: `/`, `/admin`, `/api/health` |
| subfinder | 1.5s | 0 findings |

For subfinder, the run instrumented the real proxy connect check while keeping
`ScopedProxy` enforcement active. Subfinder exited 0 with an empty report and
made 7 `CONNECT` attempts through the proxy:

```
CONNECT api.hackertarget.com:443  refused
CONNECT leakix.net:443            refused
CONNECT certificatedetails.com:443 refused
CONNECT dnsdumpster.com:443        refused
CONNECT jonlu.ca:443               refused
CONNECT otx.alienvault.com:443     refused
CONNECT crt.sh:443                 refused
```

All 7 were refused because they are outside the approved scope. Passive
sources do not work through the current scope model; widening the proxy needs
a new owner decision and an ADR.
