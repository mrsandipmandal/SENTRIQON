# ADR-0030: Discovery adapters (nikto, whatweb, ffuf, gobuster) install and live lab run

- **Status:** Verification record. No product decision is made here.
- **Date:** 2026-12-21
- **Phase:** Remaining work, discovery adapter slice
- **Spec refs:** §8.3, §9.2, §9.4, §20, ADR-0020, ADR-0029, ADR-0031

## Installed binaries (ADR-0016 layout)

All four came from official GitHub release archives or tagged source trees.
`ffuf` and `gobuster` release SHA-256 values matched the publisher checksum
files. The archived source trees for `nikto` and `whatweb` were recorded by
their SHA-256.

| Tool | Version | Entry point under `~/.local/sentriqon-tools/` | Archive SHA-256 |
|---|---|---|---|
| nikto | 2.5.0 | `nikto/2.5.0/nikto.pl` | `fb0dc4b2bc92cb31f8069f64ea4d47295bcd11067a7184da955743de7d97709d` |
| whatweb | 0.5.5 | `whatweb/0.5.5/whatweb` | `96dedb6a377184fb8f5fd3f2a81c26ff8c92c4dc1503ce409793a1e7ab23695d` |
| ffuf | 2.1.0 | `ffuf/2.1.0/ffuf` | `fc2c82736c14dcbea4daf3d3cf3878c1c4773008ba45c2bc0fceba7d17b40bb5` |
| gobuster | 3.6 | `gobuster/3.6/gobuster` | `871be404ce5f80c96b864586b3caa90f894598d1a8222ae316c19e5f70e04cfc` |

Sources:

- nikto: `https://github.com/sullo/nikto/archive/refs/tags/2.5.0.tar.gz`
  (`program/` copied to the version folder so `nikto.pl` is at the root).
- whatweb: `https://github.com/urbanadventurer/WhatWeb/archive/refs/tags/v0.5.5.tar.gz`
  (source tree copied to the version folder; `addressable` and `public_suffix`
  gems installed under `gems/`, and the `whatweb` wrapper sets `GEM_PATH`).
- ffuf: `https://github.com/ffuf/ffuf/releases/download/v2.1.0/ffuf_2.1.0_linux_amd64.tar.gz`
  (publisher checksums matched).
- gobuster: `https://github.com/OJ/gobuster/releases/download/v3.6.0/gobuster_Linux_x86_64.tar.gz`
  (publisher checksums matched; `gobuster version` prints `3.6`, so the pinned
  version is `3.6`).

Each tool folder has an `INSTALL.txt` with the source URL, hash and local
patch notes. The installs, SHA-256 checks and local patches are reproduced
by `scripts/install_pinned_tools.py`.

Health through the product path (`SENTRIQON_TOOLS_DIR=~/.local/sentriqon-tools`):

```
nikto     available=True version='2.5.0'
whatweb   available=True version='0.5.5'
ffuf      available=True version='2.1.0'
gobuster  available=True version='3.6'
```

## Local install fixes

1. **nikto JSON reporter.** Nikto 2.5.0 ships a reporter with two upstream
   bugs: it calls `JSON->new` while loading only `JSON::PP` (exit 255), and it
   escapes quotes manually, encodes with JSON, then wraps the result in quotes
   again (invalid JSON). The local install patches
   `plugins/nikto_report_json.plugin` to use `JSON::PP->new` once and writes
   `"msg":<encoded>` so the report is valid JSON.
2. **whatweb wrapper.** The wrapper uses `#!/usr/bin/env sh` (not
   `#!/bin/sh`). A `/bin/sh` shebang makes the sandbox follow the `/bin`
   symlink and bind `/` read-only, so bwrap cannot create `/work`.
3. **whatweb `--proxy`.** WhatWeb parses `--proxy` by splitting on `:`, so it
   takes `host:port`, not a URL. `WhatwebAdapter.build_argv` strips the
   scheme and passes `127.0.0.1:<port>`.
4. **gobuster 3.6 output.** `gobuster dir` has no `--format` flag. The adapter
   omits it and parses gobuster's text result lines, while still accepting
   JSON/JSONL.
5. **nikto parser path.** Nikto 2.5.0 JSON entries often leave `url` empty or
   null and put the path at the start of `msg` (`"/.git/HEAD: Git HEAD file found."`).
   `parse_nikto_json` takes the path from that prefix when `url` is empty or null.

## Live lab run

Fixtures: a local HTTP fixture on the LAN address `192.168.1.19:18080`
(`/` 200, `/admin/` 200, `/api/health` 200, `/backups/` 301, `/docs` 200,
`/login` 200, `/health` 200, `/robots.txt` 200, `/.git/HEAD` 200, `/.env` 200).
Scope opted in to the private range (`allow_private=True`); loopback stays
blocked. Every run used the real adapter `execute` path, sandboxed (`bwrap` +
1 GiB `systemd-run` scope), through the scoped loopback proxy.

| Adapter | Result |
|---|---|
| nikto | 10 findings: `nikto_finding`, medium, e.g. missing X-Frame-Options and X-Content-Type-Options headers, `/robots.txt` entries, `/admin/` and `/admin/index.html`, `/.git/HEAD`, `/.env`, outdated SimpleHTTP banner |
| whatweb | 1 finding: `web_technology`, info, `http://192.168.1.19:18080/`, plugins `Country, HTTPServer, IP, Python 3.14.4, Title` |
| ffuf | 9 findings: `web_discovered_path`, info, `/admin` (301), `/login` (200), `/api` (301), `/docs` (200), `/robots.txt` (200), `/.git/HEAD` (200), `/.env` (200), `/backups` (301), `/health` (200) |
| gobuster | 9 findings: same 9 paths with the same statuses, reported as `web_discovered_path` |

## Fresh live lab run (2026-12-21, after the ADR-0031 parser audit)

The pinned binaries were present under `~/.local/sentriqon-tools/`;
health through the product path with
`SENTRIQON_TOOLS_DIR=~/.local/sentriqon-tools` reported:

```
nikto     available=True version='2.5.0' detail='.../nikto/2.5.0/nikto.pl'
whatweb   available=True version='0.5.5' detail='.../whatweb/0.5.5/whatweb'
ffuf      available=True version='2.1.0' detail='.../ffuf/2.1.0/ffuf'
gobuster  available=True version='3.6'   detail='.../gobuster/3.6/gobuster'
```

A fresh fixture ran on the LAN address `192.168.1.19:18080` with scope
`allow_private=True` and `environment=lab`. Routes: `/` 200, `/admin` -> 301
`/admin/`, `/admin/` and `/admin/index.html` 200 (admin login page),
`/api/health` 200, `/backups` -> 301 `/backups/`, `/backups/` 200, `/docs` 200,
`/login` 200, `/health` 200, `/robots.txt` 200 (with `Disallow: /admin` and
`Disallow: /backups`), `/.git/HEAD` 200, `/.env` 200; other paths 404. The
server used Python's `SimpleHTTPRequestHandler` banner.

Each adapter ran through the real `execute()` path with `bwrap` + 1 GiB
`systemd-run` scope and the scoped loopback proxy. Flags and report parsers
for these versions were checked in ADR-0031.

| Adapter | Time | Result |
|---|---|---|
| nikto | 7.0s | 11 `nikto_finding` findings: missing X-Frame-Options and X-Content-Type-Options headers (`/`), `/robots.txt` entries for `/backups/` and `/admin/` plus "2 entries" notice, outdated `SimpleHTTP/0.6` banner, server banner change on `OPTIONS` (`BaseHTTP Python/3.15.2`), `/admin/`, `/admin/index.html`, `/.git/HEAD`, `/.env` |
| whatweb | 4.0s | 1 `web_technology` finding on `http://192.168.1.19:18080/`: `Country, HTTPServer, IP, Python 3.14.4, Title` |
| ffuf | 4.0s | 8 `web_discovered_path` findings: `/admin` (301), `/login` (200), `/docs` (200), `/robots.txt` (200), `/.git/HEAD` (200), `/.env` (200), `/backups` (301), `/health` (200) |
| gobuster | 2.5s | 8 `web_discovered_path` findings: same 8 paths with the same statuses and sizes as ffuf |

This confirms the earlier run in this ADR: the text parser for gobuster 3.6,
the Nikto JSON reporter patch, the WhatWeb `host:port` proxy value and the
FFUF JSON report all work through the sandbox and scoped proxy after the
ADR-0031 parser fixes. The same 11/1/8/8 results were repeated after commit
`5777870` on the same fixture.

## Re-run confirmation (2026-12-21, after the proxy limitation note)

Health through the product path reported `available=True` for all four pinned
binaries (`nikto` 2.5.0, `whatweb` 0.5.5, `ffuf` 2.1.0, `gobuster` 3.6). A
fresh fixture on `192.168.1.19:18080` used `/admin` -> 301 `/admin/`, `/backups`
-> 301 `/backups/`, 200 routes for `/admin/`, `/admin/index.html`, `/api/health`,
`/backups/`, `/docs`, `/login`, `/health`, `/robots.txt`, `/.git/HEAD`, `/.env`,
and 404 otherwise. Every adapter ran through the real `execute()` path, `bwrap`
+ 1 GiB `systemd-run` sandbox and `ScopedProxy`:

| Adapter | Time | Result |
|---|---|---|
| nikto | 7.0s | 10 `nikto_finding` findings: missing X-Frame-Options and X-Content-Type-Options headers, `/robots.txt` entries and notice, server banner change on `OPTIONS`, `/admin/`, `/admin/index.html`, `/.git/HEAD`, `/.env` |
| whatweb | 4.0s | 1 `web_technology` finding on `http://192.168.1.19:18080/` |
| ffuf | 9.0s | 8 `web_discovered_path` findings: `/admin` (301), `/login` (200), `/docs` (200), `/robots.txt` (200), `/.git/HEAD` (200), `/.env` (200), `/backups` (301), `/health` (200) |
| gobuster | 4.5s | 8 `web_discovered_path` findings: the same 8 paths and statuses as ffuf |

The re-run matched the fresh run above (ffuf 8, gobuster 8, whatweb 1). Nikto
returned 10 instead of 11 because this fixture did not emit the separate
outdated `SimpleHTTP/0.6` banner finding; it still reported the banner change
from `BaseHTTP/0.6 Python/3.14.4` to `BaseHTTP Python/3.15.2`.

## Proxy flags

Proxy flag verification (flag names, values and HTTP CONNECT / SOCKS5
transport) is recorded in ADR-0029's "Proxy flag verification" section.
In short: `nikto -useproxy http://...`, `whatweb --proxy host:port`,
`ffuf -x http://...`, and `gobuster --proxy http://...` all reach the target
through `ScopedProxy`'s HTTP listener; no `HTTP_PROXY` environment variable is
injected.

## Tests

- `tests/unit/test_discovery_adapters.py`: argv/proxy, bundled wordlist, text
  and JSON report parsers, sandbox/proxy run path, missing-binary refusal.
- `tests/integration/test_recon_flow.py`: plan API accepts the four discovery
  adapters; worker runs only the selected discovery adapters, parses their
  findings, binds the tool tree for nikto/whatweb and the wordlist for
  ffuf/gobuster.
