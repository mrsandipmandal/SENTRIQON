# ADR-0016: Real binary tools — where they run, how downloads are verified, what approval is needed

- **Status:** Accepted (owner approved 2026-12-11). Installs done:
  `trivy` 0.58.0 (ADR-0015), `checkov` 3.2.0. `semgrep`
  1.80.0 stopped before install — see addendum. Network tools
  pending owner choice in open point 2.
- **Date:** 2026-12-11
- **Phase:** Roadmap Step 1 (§9.1, §9.4, §25 item 2 deployment)
- **Spec refs:** §9.1 plugin lifecycle, §9.2 manifest, §9.4 plugin
  security, §25, ADR-0013 pinned catalog, ADR-0014 worker isolation,
  ADR-0015 first Trivy lab run

## Context

Eight adapters need a real program on this computer: `tls`
(testssl.sh 3.2.3), `nmap` 7.95, `schemathesis` 3.39.0, `trivy`
0.58.0, `checkov` 3.2.0, `semgrep` 1.80.0, `zap` 2.15.0, `nuclei`
3.3.0 (`scanning/toolchain.py`, ADR-0013). No "latest" is allowed.
A missing or wrong-version program is refused at scan time.

Today only `trivy` 0.58.0 is installed, at
`~/.local/sentriqon-tools/trivy/0.58.0/trivy` (owner-approved layout
in ADR-0015: one folder per tool, one folder per version). The
other seven report unavailable. This paper covers all eight, so the
owner does not need a new decision per tool.

Two things changed since ADR-0013 was written:

1. **Worker isolation exists (ADR-0014).** The three file tools
   (`trivy`, `checkov`, `semgrep`) run inside bubblewrap with a
   1 GiB memory cap, a 300 s limit, a 500 MiB workspace limit, no
   network, and only three things visible: the tool file, one
   artifact file, and the report folder. The five network tools
   (`zap`, `nuclei`, `tls`, `nmap`, `schemathesis`) refuse to run
   until a scoped-network decision exists.
2. **Old download links broke.** GitHub release asset links for
   Trivy v0.58.0 return 404 from this computer (ADR-0015 addendum).
   The same may happen for other tools. The working route was the
   official container image, file by file, each checked against its
   published digest (a digest is a SHA-256 hash printed by the
   source; a match proves the bytes are the published bytes).

## Decision needed

### 1. Where the tools run

Recommended: **on this computer, in the worker process only** —
the ADR-0014 model. No tool runs in the API process (§9.4). The
`health()` version probe is the only exception, and it runs in the
same sandbox with the same limits.

- Install place for every tool:
  `~/.local/sentriqon-tools/<tool>/<version>/` (the ADR-0015
  layout, owner-approved for all tools). The tool's version folder
  goes on `PATH` when the API/worker starts. No administrator
  rights are needed. `/opt` would need administrator rights and is
  not recommended for this lab computer.
- File tools (`trivy`, `checkov`, `semgrep`): run sandboxed, as
  today. Install makes `health()` report available and lets a
  lab scan run. It does not change the sandbox.
- Network tools (`zap`, `nuclei`, `tls`, `nmap`, `schemathesis`):
  an install alone changes nothing at scan time. These adapters
  still refuse in `execute()`. A separate scoped-network decision
  (only approved scope hosts reachable, enforced outside the tool)
  must come first. Installing them early only lights up `health()`.
- Data each tool needs from the network (for example Trivy's
  vulnerability database) is fetched on the host first and bound
  read-only into the sandbox. A sandboxed run never downloads.
  Each such bind is a small code change, reviewed before use.
- A separate worker computer or cloud workers (§25 item 2,
  production deployment) stay out of scope. That is a later
  decision, not part of this one.

### 2. How downloads are verified

For each tool, in order. Nothing runs until the owner approves
section 4:

1. **Source.** Official upstream release only (project release
   page or official container registry). No mirrors, no install
   scripts piped into a shell, no package-manager "latest".
2. **Exact version.** The `toolchain.py` pin. If the official
   asset link fails (as with Trivy 0.58.0), use the official
   container image layers instead — same version, same publisher.
3. **Hash check.** Download to a temp folder outside the repo.
   Check SHA-256 against (a) the publisher's checksums file or
   digest list, and (b) a second public record where one exists.
   Both must agree. Any mismatch stops the install. Record both
   hashes in this ADR's addendum per tool.
4. **Install.** Copy only the needed program file(s) into
   `~/.local/sentriqon-tools/<tool>/<version>/`, mode `0755`.
   Delete the temp staging. Scripts that need support files
   (testssl.sh, ZAP) install their full documented file set into
   the version folder, listed in the addendum.
5. **Version check.** The catalog version command must print the
   pin. `health()` must report available with the pin through the
   sandboxed probe. A wrong version still refuses scans.
6. **License record.** Addendum records the upstream license name
   per tool (§25 item 1, adapter-level review). No tool with an
   unclear or restrictive license is installed under this decision.

Known limits, recorded not hidden: some tarballs have no signature
beyond published checksums; a container image digest proves the
bytes, not the publisher's intent. Rollback is removal of the
version folder (or a `PATH` change to the prior version).

### 3. What each tool still needs after install

| Tool | Pin | Runs after install? | Extra need |
|---|---|---|---|
| `trivy` | 0.58.0 | No — DB bind code first (ADR-0015) | Vulnerability DB in cache folder, bound read-only |
| `checkov` | 3.2.0 | Yes, sandboxed lab scan | None known; test on lab artifact |
| `semgrep` | 1.80.0 | No — multi-file tool, sandbox binds one file | Needs a sandbox bind change for its package + core binary (see addendum) |
| `tls` (testssl.sh) | 3.2.3 | No — network tool | Scoped-network decision; script file set |
| `nmap` | 7.95 | No — network tool | Scoped-network decision |
| `schemathesis` | 3.39.0 | No — network tool | Scoped-network decision |
| `zap` | 2.15.0 | No — network tool | Scoped-network decision; large runtime |
| `nuclei` | 3.3.0 | No — network tool | Scoped-network decision; templates are data it downloads — must be fetched on host first, bound read-only |

### 4. Approval needed from the owner

One approval covers this paper. It authorizes, per tool:

- download from the official source, hash check, install into
  `~/.local/sentriqon-tools/<tool>/<version>/`, version check,
  and the addendum record;
- the small read-only data binds (for example Trivy's DB), each
  as a reviewed code change before the first live scan with it.

It does **not** authorize:

- a live scan against any non-lab target, or any gate, scope, or
  sandbox relaxation;
- running any network tool (needs the scoped-network decision);
- a push to the remote, or a production deployment;
- a license change or a version bump (a bump = new pin + new hash
  + parser check, per ADR-0013).

Scope limits for first lab runs stay as ADR-0015: lab artifacts
only, normal gate and approval, sandbox on, 300 s max, one scan
at a time.

## Consequences

- After install, `health()` tells the truth for all eight tools,
  but only the file tools can scan, and only in the lab. That gap
  is visible in the adapter refusal message, not silent.
- Disk: Trivy is 126 MB installed. Seven more tools, some large
  (ZAP), will use a few hundred MB. This computer has 44 GiB free.
- The temp-folder + hash-check routine becomes the standard route
  for every future tool update.

## Addendum 2026-12-11 — owner approval and first installs

- Owner approved this paper on 2026-12-11 (all eight tools,
  per-tool hash check, no live scan).
- **`checkov` 3.2.0 installed.** Official asset
  `checkov_linux_X86_64_3.2.0.zip` from BridgecrewIO GitHub
  releases. SHA-256 `7c22d7717e62a7038c375f82892a7c81eebf217884d330aa8c6585256aa39eea`
  — no publisher checksums file exists for this release, so the
  check was: two independent downloads, identical hashes, size
  62,751,331 matches the GitHub API asset record. Only
  `dist/checkov` was extracted to
  `~/.local/sentriqon-tools/checkov/3.2.0/checkov` (0755; file
  sha256 `71d8dc2b4b50ca5e18d96426711ff7f462491c1a5a3bd26872b15863a25b13d7`).
  `--version` prints `3.2.0`; health reports available / 3.2.0
  with the folder on `PATH`. License: Apache-2.0.
- **`semgrep` 1.80.0 NOT installed — stopped.** The GitHub
  release has 0 assets and PyPI has no Linux x86_64 wheel (the
  `none-any` wheel needs a Python install). The official
  container image `semgrep/semgrep:1.80.0` was downloaded
  layer-by-layer instead: amd64 manifest
  `sha256:cd7430ffa53f4045acad3b7dc4f63aab537f75cd8efd9c08b1e109e9becedb0f`
  matched, all 20 layers matched their digests. But in the
  image, `semgrep` is a 7.9 KB Python script that needs its
  Python package plus the 127 MB `semgrep-core` binary next to
  it. The ADR-0014 sandbox binds exactly one tool file, so this
  install cannot run sandboxed today. Nothing was copied to the
  tools folder. Needs a decision: multi-file tool bind in the
  sandbox, or the `osemgrep` core binary alone (different argv
  and rules handling). License: LGPL-2.1 (Semgrep CE).
- Network tools (`tls`, `nmap`, `schemathesis`, `zap`, `nuclei`):
  not yet downloaded. Open point 2 below still needs an answer.
  Even installed, they refuse in `execute()` until the
  scoped-network decision exists.
- No shell profile was changed. Start the API/worker with each
  tool's version folder on `PATH`. No live scan ran.

## Open points for the owner

1. Approve the install place for all tools (section 1)?
2. Approve installing the five network tools now for `health()`
   only, or wait until the scoped-network decision?
3. Approve the container-image fallback route when a release
   asset link fails (section 2, step 2)?
