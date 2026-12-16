# Third-Party Notices

Sentriqon integrates third-party security tooling through adapters. Each
adapter records the upstream license, version, source URL, attribution
obligations, trademark requirements, redistribution rights, and whether a
commercial or customer-provided license is required (spec §20).

## Status

No third-party binaries are bundled in this repository or the default
container image. Each host installs pinned binaries separately under
`SENTRIQON_TOOLS_DIR` following ADR-0016 and ADR-0020 (official source,
SHA-256 check, owner approval). Tool licenses stay upstream's own and bind
separately from this project's GNU AGPLv3 license.

Python dependencies installed with `uv` are recorded in `uv.lock`. Generate
an SBOM for the installed environment with:

```bash
uv run python scripts/generate_sbom.py --output sbom.cdx.json
```

## Adapter license register

| Adapter | Upstream | Version | License | Redistribute? | Notes |
|---|---|---|---|---|---|
| trivy | Trivy | 0.58.0 | Apache-2.0 | no | Installed per host; sandboxed file scan |
| checkov | Checkov | 3.2.0 | Apache-2.0 | no | Installed per host; sandboxed file scan |
| semgrep | Semgrep CE | 1.80.0 | LGPL-2.1 | no | Installed per host; local offline ruleset |
| nuclei | Nuclei | 3.3.0 | MIT | no | Installed per host; scoped proxy only |
| tls | testssl.sh | 3.2.3 | GPL-2.0 | no | Installed per host; scoped proxy only |
| zap | ZAP | 2.15.0 | Apache-2.0 | no | Installed per host; scoped proxy only |
| schemathesis | Schemathesis | 3.39.0 | MIT | no | Installed per host; scoped proxy only |
| nmap | Nmap | 7.95 | NPSL | no | Installed per host; refuses raw-socket runs |
| availability | k6 / Locust | not installed | upstream terms | no | Adapter validates budgets only; no load traffic |

Versions, source checks and live lab evidence are recorded in ADR-0015,
ADR-0016, ADR-0020 and ADR-0024. Commercial products (Burp Suite
Professional, Nessus) are optional customer-managed integrations only; none
are integrated and no binary or license is redistributed.

## Rules

- Commercial products (e.g. Burp Suite Professional, Nessus) must be **optional
  customer-managed integrations**; never redistribute binaries or licenses
  without permission.
- Do not copy OWASP/standard text into this repository or product materials
  beyond permitted licensing — store requirement IDs and links with attribution.
- Generate and retain an SBOM for every release image.
