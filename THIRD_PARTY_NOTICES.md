# Third-Party Notices

Sentriqon bundles or integrates third-party security tooling. Each adapter must
record upstream license, version, source URL, attribution obligations,
trademark requirements, redistribution rights, and whether a commercial or
customer-provided license is required (spec §20).

## Status

No third-party code or binaries are bundled yet (Phase 0). This file must be
updated **before** any adapter or container image that embeds a third-party tool
is added.

## Adapter license register

| Adapter | Upstream | License | Redistribute? | Notes |
|---|---|---|---|---|
| _none yet_ | — | — | — | — |

## Rules

- Commercial products (e.g. Burp Suite Professional, Nessus) must be **optional
  customer-managed integrations**; never redistribute binaries or licenses
  without permission.
- Do not copy OWASP/standard text into this repository or product materials
  beyond permitted licensing — store requirement IDs and links with attribution.
- Generate and retain an SBOM for every release image.
