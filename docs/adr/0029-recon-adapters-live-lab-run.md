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

## Tests

- `tests/unit/test_proxy.py`: added SOCKS5 allow+relay and out-of-scope
  refusal tests; the existing HTTP proxy tests still pass.
- `tests/unit/test_recon_adapters.py`: naabu argv now expects no `-host`
  and the SOCKS5 `host:port` proxy value; the fake run path asserts the
  stdin host list.
- No adapter ignores scope: out-of-scope targets still raise
  `EgressDenied` before any run, and parser output outside scope is
  dropped.
