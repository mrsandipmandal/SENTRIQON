# Security Testing Authorization Agreement (DRAFT — not legal advice)

**Status: DRAFT template for qualified counsel review. Not effective until
signed by authorized representatives and approved by counsel.** Last prepared
2026-12-15.

## Parties

- **Asset owner / authorized representative**: `[name, title, entity, email]`
- **Testing organization / tester**: `[name, entity, email]`
- **Customer account / tenant**: `[tenant id, if different]`

## Authorization

The asset owner authorizes the tester and its Sentriqon account to perform
the security tests listed below during the stated window. The asset owner
confirms it is legally able to grant this authorization for every target.

## Authorized scope

| Field | Value |
|---|---|
| Target names / URLs / CIDRs | `[list; exact hosts, URL prefixes, ports, CIDRs]` |
| Environment | `[lab / staging / production]` |
| Test profile | `[passive / safe_active / authenticated / artifact_static / lab_fuzz / availability_controlled / manual_assisted]` |
| Start date/time (UTC) | `[ ]` |
| End date/time (UTC) | `[ ]` |
| Exclusions | `[hosts, paths, data, maintenance windows]` |
| Rate / concurrency / duration limits | `[ ]` |
| Maximum load budget (availability tests only) | `[requests, RPS, concurrency, duration, data]` |
| Credentials / test accounts (by secret reference only) | `[secret_ref; never plaintext]` |
| Third-party / cloud providers requiring separate consent | `[provider, consent ref]` |

Any target, path, host or credential not listed is out of scope. Scope does
not expand implicitly from redirects, DNS aliases, discovered assets or
findings. Scope changes need a written amendment and a new approval in the
platform.

## Rules

- Testing must follow the approved profile and hard limits, stop on the
  automatic stop conditions, and avoid denial-of-service or data destruction
  except where explicitly approved and bounded.
- The asset owner names an emergency contact and may order an immediate stop.
- The tester reports suspected critical impact promptly: `[contact, channel]`.
- Findings and evidence are confidential to the parties and handled under
  `[contract / NDA reference]`.
- No exploit is used to exceed the authorized scope or to exfiltrate data.

## Emergency stop

| Role | Name | Contact | Authority |
|---|---|---|---|
| Asset owner representative | `[ ]` | `[ ]` | Order stop |
| Tester representative | `[ ]` | `[ ]` | Execute stop |

## Signatures

- Asset owner: `[signature]` — `[name/title]` — `[date]`
- Tester: `[signature]` — `[name/title]` — `[date]`

This template is not a substitute for legal advice. Qualified counsel should
review it before use, including liability, indemnity, confidentiality and
applicable law terms.
