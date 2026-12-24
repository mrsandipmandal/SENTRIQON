# ADR-0031: Recon/discovery adapter flags and report parsers checked against installed tool versions

- **Status:** Verification record. No product decision is made here.
- **Date:** 2026-12-21
- **Phase:** Remaining work, recon/discovery adapter audit
- **Spec refs:** §8.3, §9.2, §9.4, §20, ADR-0020, ADR-0022, ADR-0029, ADR-0030

## Scope

Checked the eight recon/discovery adapters against the installed pinned tools:

- subfinder 2.6.6
- httpx 1.6.9
- naabu 2.3.1
- katana 1.1.0
- nikto 2.5.0
- whatweb 0.5.5
- ffuf 2.1.0
- gobuster 3.6

Each tool's `-h`/`--help` was compared with `build_argv`. Each tool also ran
directly (outside the sandbox) against a local HTTP fixture on
`127.0.0.1:18081` with the adapter's exact flags. The captured output files were
then fed to the adapter parsers.

## Flag check

No flag mismatch was found. All flags in the adapters are documented in the
installed versions:

| Tool | Flags used by the adapter | Checked against |
|---|---|---|
| subfinder | `-silent -json -disable-update-check -o <file> -d <host> -proxy <url>` | `subfinder -h` (`-json` is the `-oJ` alias) |
| httpx | `-silent -json -no-color -disable-update-check -o <file> -rate-limit N -threads N -u <url> -proxy <url>` | `httpx -h` (`-j`, `-nc`, `-rl`, `-t`, `-http-proxy` aliases) |
| naabu | `-silent -json -disable-update-check -scan-type connect -rate N -p <ports> -o <file> -proxy <socks5>`; targets on stdin | `naabu -h` (`-proxy` is SOCKS5 only; no `-host` target argv) |
| katana | `-silent -jsonl -no-color -disable-update-check -d 2 -rate-limit N -concurrency N -o <file> -u <url> -proxy <url>` | `katana -h` (`-j`, `-nc`, `-rl`, `-c` aliases) |
| nikto | `-h <url> -Format json -output <file> -nointeractive -Tuning 123 -maxtime <N>s -useproxy <http-url>` | `nikto.pl -Help` and `nikto_core.plugin` |
| whatweb | `-a 1 --color=never --no-errors --max-threads N --log-json <file> --proxy <host:port> <url>` | `whatweb --help` (`--proxy` takes `hostname[:port]`) |
| ffuf | `-noninteractive -s -u <url>/FUZZ -w <wordlist> -o <file> -of json -rate N -t N -timeout 10 -mc <codes> -x <url>` | `ffuf -h` |
| gobuster | `dir --url <url> --wordlist <wordlist> --output <file> --threads N --delay <N>ms --timeout 10s --no-error --no-color --proxy <url>` | `gobuster dir --help` (no `--format` flag in 3.6) |

## Actual report shapes and parser check

| Tool | Captured report shape | Parser result |
|---|---|---|
| subfinder | JSONL with `host`, `input`, `source` (passive source APIs were refused by the proxy, so the line shape was checked against the `-json` flag and documented JSONL fields; live run in ADR-0029 returned 0 findings) | reads `host`/`source`, drops out-of-scope hosts |
| httpx | JSONL: `url`, `input`, `status_code`, `title`, `webserver`, `tech` (list of strings, e.g. `Python:3.14.4`) | 1 finding; `title`/`tech`/`server` in evidence |
| naabu | JSONL: `host` present for hostname input, absent for IP input (`ip`, `port`, `protocol`, `tls`, `timestamp`) | hostname and IP-only lines parsed; out-of-scope dropped |
| katana | JSONL: `request.endpoint`, `request.method`, `response.status_code`, `response.technologies` (list of strings) | all endpoints found; out-of-scope dropped |
| nikto | JSON object: `host`, `ip`, `port`, `banner`, `vulnerabilities[]` with `id`, `method`, `url` (often empty), `msg` starting with the path (`"/.git/HEAD: ..."`); unknown banner still prints the CIRT submission prompt, stdin EOF closes it | 13 findings from the fixture; path taken from `msg` when `url` is empty/null |
| whatweb | JSON array (even for multiple targets): `target`, `http_status`, `plugins{Name:{version:[...], string:[...]}}` | 1 finding; labels plus versions |
| ffuf | JSON object: `results[]` with `input.FUZZ`, `url`, `status`, `length`, `redirectlocation` | all matched paths parsed; out-of-scope paths dropped; out-of-scope redirect targets recorded on the kept finding |
| gobuster | text file (no JSON format flag in 3.6): `/path (Status: N) [Size: N] [--> /redirect/]`; terminal output can also carry `\r\x1b[2K` erase prefixes even with `--no-color` | all lines parsed from the report file; ANSI/CR prefixes now ignored; out-of-scope redirect targets recorded on the kept finding |

## Proxy flag and transport check

Re-checked against each installed tool's help and adapter argv (full proxy table in
ADR-0029). All eight pass the proxy as an argv flag; the sandbox clears the host
environment, so there is no environment-proxy fallback.

| Tool | Flag | Value passed | Transport through `ScopedProxy` |
|---|---|---|---|
| subfinder | `-proxy` | `http://127.0.0.1:<port>` | HTTP proxy; HTTPS passive sources use `CONNECT` |
| httpx | `-proxy` | `http://127.0.0.1:<port>` | HTTP proxy; `CONNECT` for HTTPS, absolute-form for HTTP |
| naabu | `-proxy` | `127.0.0.1:<port>` | SOCKS5 only; adapter uses `proxy.socks_url`, not HTTP CONNECT |
| katana | `-proxy` | `http://127.0.0.1:<port>` | HTTP proxy; `CONNECT` / absolute-form |
| nikto | `-useproxy` | `http://127.0.0.1:<port>` | HTTP proxy; `CONNECT` / absolute-form |
| whatweb | `--proxy` | `127.0.0.1:<port>` (scheme stripped) | HTTP proxy; `CONNECT` / absolute-form |
| ffuf | `-x` | `http://127.0.0.1:<port>` | HTTP proxy; `CONNECT` / absolute-form |
| gobuster | `--proxy` | `http://127.0.0.1:<port>` | HTTP proxy; `CONNECT` / absolute-form |

Subfinder passive sources were checked live through the real proxy: 7 `CONNECT`
attempts (`api.hackertarget.com`, `leakix.net`, `certificatedetails.com`,
`dnsdumpster.com`, `jonlu.ca`, `otx.alienvault.com`, `crt.sh`) were all refused,
subfinder exited 0 with an empty report, and the adapter returned 0 findings.
Passive enumeration cannot find new names through the current scope model;
reaching third-party sources needs a new owner decision and ADR.

Proxy limitations recorded in the adapter `limitations` strings:

- `ScopedProxy` checks a destination once per request or `CONNECT`.
- Redirects followed inside a `CONNECT` tunnel are not re-checked by the proxy;
  adapter parsers drop any finding outside scope. A finding whose own location is in
  scope is kept when its redirect target is out of scope; the parser records that
  target and does not follow it.
- A live integration test (`tests/integration/test_proxy_redirect_refusal.py`) has a
  lab server redirect to an out-of-scope host through `ScopedProxy`; the second
  destination gets a 403 refusal and the second lab server receives no request.
- `subfinder` external passive sources are refused; retries can use the scan timeout.
- `naabu` uses the SOCKS5 listener, not the HTTP proxy listener.
- `whatweb --proxy` takes `host:port`; passing a URL makes WhatWeb connect to host
  `http` on port 0.

## Redirect-target validation (2026-12-23)

Earlier parser checks read a broad list of guessed redirect field names and dropped a
finding when its redirect target was out of scope. That was narrowed to documented
per-tool fields only, and a kept finding now records an out-of-scope redirect target
instead of being dropped:

| Tool | Documented redirect field read by the parser |
|---|---|
| ffuf | `results[].redirectlocation` |
| gobuster | `[--> /redirect/]` from the text result line (stored as `redirect`) |
| httpx | `location` JSON field |
| katana | `response.headers.location` |
| nikto | none (the JSON reporter documents no redirect field) |
| whatweb | none (redirects are disabled with `--follow-redirect=never`; no redirect field is documented) |

Katana's `Location` header lookup ignores key case, because HTTP header names are
case-insensitive. No other header name is read.

A finding whose own URL/endpoint is in scope is always kept when its redirect target
fails `check_redirect`. The parser resolves the target against the finding URL with
`urljoin` first, so relative and protocol-relative targets are checked as full URLs.
The resolved target is recorded in the finding evidence and in
`raw["out_of_scope_redirect"]`. It is never followed and never expands scope. An
in-scope redirect target is not marked as out of scope and does not change the
finding.

The live proxy refusal test (`tests/integration/test_proxy_redirect_refusal.py`) starts
two loopback HTTP servers. The in-scope server returns a 302 to
`http://other.example.test:<port>/secret`. The test reads the `Location` header and
sends that URL through `ScopedProxy` again. It asserts the proxy answers `403`, the
second server receives no request, and the proxy log records the refused destination.

A second live test, `tests/integration/test_recon_redirect_refusal.py`, runs the real
installed `httpx` 1.6.9 binary through the adapter `execute()` path, the
`bwrap`/`systemd-run` sandbox and `ScopedProxy` against the same two-server lab
shape. The adapter does not follow redirects; the test adds httpx's documented `-fr`
flag to the real argv so the tool actually requests the redirect target. The proxy
refuses `other.example.test:<port>` with a logged `host_not_in_scope` refusal, the
second server receives no request, and the adapter returns one in-scope finding with
status 403. The test looks for pinned tools in the host `SENTRIQON_TOOLS_DIR`
first, then in `~/.local/sentriqon-tools`; it sets the variable itself because
the test fixture clears host values. A wrong host value does not hide an installed
binary. The test skips only when `bwrap`, `systemd-run` or the pinned `httpx` binary
is absent from both folders.

A third live test, `test_real_ffuf_run_refuses_out_of_scope_redirect_destination`
in the same file, does the same with the real installed `ffuf` 2.1.0 binary and
the bundled discovery wordlist. The test adds ffuf's documented `-r` flag to the
real argv so ffuf follows each 302. The proxy refuses `other.example.test:<port>`
with a logged `host_not_in_scope` refusal, the second server receives no request,
and the adapter keeps the in-scope discovered paths with status 403. The test
uses the same tool folder lookup and skips only when `bwrap`, `systemd-run` or
the pinned `ffuf` binary is absent from both folders.

## Parser fixes from this audit

1. `gobuster_scan.py`: strip ANSI escape sequences and `\r` from each result
   line before matching `_GOBUSTER_TEXT`. The `--output` file was already clean,
   but the tool's terminal output carries erase prefixes; the parser is now
   tolerant of both.
2. All eight parsers use `or` fallback for optional string fields
   (`url`, `input`, `host`, `source`, `endpoint`, `method`, `target`, `path`,
   `msg`). A JSON `null` or empty value can no longer become the literal
   string `None` in a location or host. Speculative aliases not present in the
   installed tool output (`message`, `uri`, `osvdb`, `technologies`) were
   removed so each parser reads only documented fields.

## Notes for the sandbox and worker

- With stdin left open, `httpx` and `katana` waited for input even when `-u`
  was passed. With stdin closed (`< /dev/null`) both finish normally. The
  sandbox already supplies `DEVNULL` when `stdin_text` is not set, so the
  adapter run path is not affected; the observed wait was only from the direct
  shell check.
- `nikto -nointeractive` suppresses its interactive pauses, but Nikto 2.5.0
  still prints the CIRT.net banner-submission prompt for an unknown server
  banner. On stdin EOF it exits 0 and writes the JSON report. The sandbox
  `DEVNULL` path gives the same behavior.
- The local Nikto JSON reporter patch from ADR-0030 is still needed and
  present (`JSON::PP->new`, single encoding of `msg`).

## Full live rerun after parser cleanup (2026-12-21)

All eight adapters ran again through the real `execute()` path, `bwrap` + 1 GiB
`systemd-run` sandbox and `ScopedProxy` against one local fixture on
`192.168.1.19:18080` with scope `allow_private=True`, job ports `(18080,)` and
rate 4. The scope allowed ports `18080` and `443` so subfinder could attempt its
HTTPS passive-source connections and receive proxy refusals. Fixture routes:
`/` 200 with links to `/admin` and `/api/health`, `/admin` 301 -> `/admin/`,
`/admin/` and `/admin/index.html` 200, `/api/health` 200, `/backups` 301 ->
`/backups/`, `/backups/` 200, `/docs` 200, `/login` 200, `/health` 200,
`/robots.txt` 200, `/.git/HEAD` 200, `/.env` 200; other paths 404.

| Adapter | Time | Result |
|---|---|---|
| subfinder | 1.5s | 0 findings; 7 passive-source `CONNECT` attempts refused (`api.hackertarget.com`, `leakix.net`, `certificatedetails.com`, `dnsdumpster.com`, `jonlu.ca`, `otx.alienvault.com`, `crt.sh`) |
| httpx | 1.5s | 1 `recon_live_host`: `http://192.168.1.19:18080/` |
| naabu | 2.7s | 1 `network_open_port`: `network:192.168.1.19:18080` |
| katana | 13.0s | 4 `recon_endpoint`: `/`, `/api/health`, `/admin`, `/admin/`; one `burpsuite:80` proxy connection refused |
| nikto | 7.0s | 10 `nikto_finding`: headers, `/robots.txt` entries, banner change, `/admin/`, `/admin/index.html`, `/.git/HEAD`, `/.env`; 17 metadata/link-local/out-of-scope attempts refused |
| whatweb | 4.0s | 1 `web_technology`: `http://192.168.1.19:18080/` |
| ffuf | 9.0s | 8 `web_discovered_path`: `/admin` (301), `/login` (200), `/docs` (200), `/robots.txt` (200), `/.git/HEAD` (200), `/.env` (200), `/backups` (301), `/health` (200) |
| gobuster | 4.5s | 8 `web_discovered_path`: same 8 paths and statuses as ffuf |

The parsers accepted every report without error. The removed speculative field
aliases (`message`, `uri`, `osvdb`, `technologies`, `request.url`) were not needed
by any real report.

## Tests
- `tests/unit/test_discovery_adapters.py`:
  `test_gobuster_parser_handles_real_output_with_leading_slash_and_ansi`,
  `test_nikto_parser_accepts_null_url_from_reporter`,
  `test_ffuf_parser_keeps_finding_and_records_out_of_scope_redirect_target`,
  `test_gobuster_parser_keeps_finding_and_records_out_of_scope_redirect_target`,
  `test_whatweb_parser_ignores_undocumented_redirect_field`,
  `test_nikto_parser_ignores_undocumented_redirect_field`.
- `tests/unit/test_recon_adapters.py`:
  `test_naabu_parser_accepts_ip_only_real_output`,
  `test_httpx_parser_keeps_finding_and_records_out_of_scope_redirect_target`,
  `test_katana_parser_keeps_finding_and_records_out_of_scope_redirect_target`.
- `tests/integration/test_proxy_redirect_refusal.py`:
  `test_proxy_refuses_redirect_to_out_of_scope_host`.
- `tests/integration/test_recon_redirect_refusal.py`:
  `test_real_httpx_run_refuses_out_of_scope_redirect_destination`,
  `test_real_ffuf_run_refuses_out_of_scope_redirect_destination`.
- The kept-finding tests also cover in-scope relative targets (finding kept, no
  out-of-scope record) and a protocol-relative target resolved before the check.
- Existing parser/argv tests still cover the other output shapes.
- Focused run:
  `uv run pytest tests/unit/test_recon_adapters.py tests/unit/test_discovery_adapters.py tests/integration/test_recon_flow.py tests/integration/test_interfaces.py tests/integration/test_proxy_redirect_refusal.py -q`
