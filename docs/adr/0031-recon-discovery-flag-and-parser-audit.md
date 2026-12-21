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
| ffuf | JSON object: `results[]` with `input.FUZZ`, `url`, `status`, `length`, `redirectlocation` | all matched paths parsed; out-of-scope dropped |
| gobuster | text file (no JSON format flag in 3.6): `/path (Status: N) [Size: N] [--> /redirect/]`; terminal output can also carry `\r\x1b[2K` erase prefixes even with `--no-color` | all lines parsed from the report file; ANSI/CR prefixes now ignored |

## Parser fixes from this audit

1. `gobuster_scan.py`: strip ANSI escape sequences and `\r` from each result
   line before matching `_GOBUSTER_TEXT`. The `--output` file was already clean,
   but the tool's terminal output carries erase prefixes; the parser is now
   tolerant of both.
2. All eight parsers now use `or` fallback for optional string fields
   (`url`, `input`, `host`, `source`, `endpoint`, `method`, `target`, `path`,
   `message`). A JSON `null` or empty value can no longer become the literal
   string `None` in a location or host.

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

## Tests

- `tests/unit/test_discovery_adapters.py`:
  `test_gobuster_parser_handles_real_output_with_leading_slash_and_ansi`,
  `test_nikto_parser_accepts_null_url_from_reporter`.
- `tests/unit/test_recon_adapters.py`:
  `test_naabu_parser_accepts_ip_only_real_output`.
- Existing parser/argv tests still cover the other output shapes.
- Focused run:
  `uv run pytest tests/unit/test_recon_adapters.py tests/unit/test_discovery_adapters.py tests/integration/test_recon_flow.py tests/integration/test_interfaces.py -q`
