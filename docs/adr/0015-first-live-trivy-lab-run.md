# ADR-0015: First live Trivy lab run — install place, download and hash check, scope limits

- **Status:** Accepted for install place and scope limits (install done 2026-12-11; DB bind and first live scan done 2026-12-12; overlay bind replaces the hard-link form — see addenda)
- **Date:** 2026-12-11
- **Phase:** Roadmap Step 1.1 follow-up (§9.1, §9.2, §9.4, §25)
- **Spec refs:** §9.1 (plugin lifecycle), §9.2 (manifest), §9.4 (plugin
  security), §25 (open decisions), ADR-0013 (pinned catalog),
  ADR-0014 (worker isolation)

## Context

The Trivy adapter is pinned at 0.58.0 (`scanning/toolchain.py`, tested
against the adapter `version`). No real `trivy` binary is installed on
this host, so `health()` reports unavailable and every scan refuses.
The fake-binary lab test proves the gate, worker, sandbox, and parser
path end to end, but no live tool has run yet.

Three facts from the host and the code shape this decision:

1. **Host.** User `sandip`, x86_64 Linux. `/opt` is root-owned
   (`drwxr-xr-x root root`); the user cannot write there without
   administrator rights. `~/.local` exists and is user-owned.
   `~/.local/bin` is already on `PATH`. Disk: 44 GiB free on `/`.
2. **Version DB.** A real `trivy fs` run needs Trivy's vulnerability
   database. On first run Trivy downloads it from a registry
   (`ghcr.io/aquasecurity/trivy-db:2`). Inside the ADR-0014 sandbox
   there is no network, so a scan run cannot download it. The DB must
   be fetched on the host first and bound read-only, or the first live
   run will fail before it scans anything. The same applies to the
   misconfiguration checks bundle unless `--skip-check-update` is used
   (embedded checks then apply).
3. **Current argv.** `TrivyAdapter.build_argv` is
   `trivy fs --scanners vuln,secret,config --format json --output
   <report> -- <one artifact file>`. It has no `--cache-dir`,
   `--skip-db-update`, or `--offline` flags. The sandbox binds only
   the binary file, the one artifact file, and the `/work` report
   folder. There is no DB bind today.

## Decision needed

### 1. Install place

Recommended (owner-approved 2026-12-11, extended to all tools):
**`~/.local/sentriqon-tools/<tool>/<version>/`**, e.g.
`~/.local/sentriqon-tools/trivy/0.58.0/trivy`. Every binary tool
uses the same two-level layout. Reasons:

- No administrator rights needed. `/opt/sentriqon/tools/` would need
  `sudo` once, and this project never uses `sudo` without an explicit
  prompt (AGENTS.md rules).
- Versioned folder: `0.58.0/` makes the pin visible on disk. A future
  upgrade lands in `0.59.0/` beside it; rollback is a `PATH` change.
- One binary file per tool matches the sandbox bind (only the binary
  file itself binds ro). No multi-file install is expected for Trivy
  (single static binary in the tarball).
- Disk cost is small: the Linux-64bit tarball is tens of MB; the
  extracted binary is ~100 MB. The DB cache is larger (hundreds of MB
  to ~1 GB) and gets its own folder (below).

Alternatives considered:

- `/usr/local/bin/trivy` — needs administrator rights; a plain `PATH`
  entry a user can overwrite is a weaker story (spec §9.4 wants a
  pinned, reviewed entrypoint). Rejected for the lab host.
- Project folder (`tools/trivy/` in the repo) — risks an accidental
  commit of a ~100 MB binary and mixes tooling with source. Rejected.
- `~/.local/bin/trivy` directly — works, but loses the version folder
  and the rollback story. Acceptable fallback if the owner prefers a
  flat layout.

The DB cache folder: **`~/.local/sentriqon-tools/trivy-db-cache/`**,
fetched once on the host with
`trivy fs --download-db-only --cache-dir <that folder>` (and
`--download-java-db-only` only if Java artifacts are in scope; the
first lab artifact is a source zip, so checks bundle + vuln DB).
The scan argv then needs three fixed additions, reviewed before any
live run: `--cache-dir <db folder>`, `--skip-db-update`,
`--skip-check-update` (or a fetched checks bundle in the same cache).
The sandbox must bind that folder read-only. That bind is a code
change (sandbox + adapter argv) and must land before the install is
used for a scan. Until it lands, the installed binary serves
`health()` only.

### 2. Download and hash check approval

Exact pin (from the Trivy 0.58.0 release and a public package index
that records release hashes):

- URL: `https://github.com/aquasecurity/trivy/releases/download/v0.58.0/trivy_0.58.0_Linux-64bit.tar.gz`
- SHA256: `eb79a4da633be9c22ce8e9c73a78c0f57ffb077fb92cb1968aaf9c686a20c549`

Approval steps, in order. No step runs until the owner approves this
document:

1. Owner confirms the install place above (or picks an alternative).
2. Download the tarball to a temp folder outside the repo
   (`/tmp`, deleted after). HTTPS only; no proxy bypass.
3. Check `sha256sum` against the pin above. Also fetch the release's
   own `checksums.txt` from the same release page and confirm both
   hashes agree. Any mismatch stops the install.
4. Extract `trivy` only, into
   `~/.local/sentriqon-tools/trivy/0.58.0/`. Set mode `0755`. No
   other file from the tarball is installed.
5. `trivy --version` must print `0.58.0`. Then
   `GET /plugins` must report `trivy` available with version `0.58.0`
   (the sandboxed probe). A wrong version still refuses scans.
6. Record in this ADR (as an addendum): date, URL, both hashes,
   installer, and the `trivy --version` output.

Spec §9.1 also asks for license and provenance review. Apache-2.0
(Trivy) is permissive; the addendum records the license name. No
signature check exists for the tarball beyond the published checksums
in this slice; that gap is recorded, not hidden.

Updates later follow the same steps: new version, new hash, new
folder, `PATH` switch, pin bump in `toolchain.py` plus adapter
`version` together (tested), parser check against the new JSON.

### 3. Scope limits for the first live run

The first live run uses the existing gate unchanged. No gate rule is
relaxed for it.

- **Target kind:** `source` (lab artifact only). One uploaded source
  zip with a known dependency file (e.g. `requirements.txt` with a
  pinned old package), stored through the normal artifact ingest.
  No image, no registry pull, no remote clone (adapter limitations).
- **Environment:** `lab`. `allow_private` stays false; hosts are
  irrelevant for an artifact scan and stay empty or `lab.test`.
- **Profile:** `artifact_static`. Adapter list: `["trivy"]` only.
- **Duration:** scope `max_duration_seconds` must be ≤ 300 (worker
  revalidation `duration_exceeds_worker_limit` refuses more). Use
  300 for the first run; the DB is pre-fetched, so the scan itself
  should finish well inside it.
- **Rate/concurrency:** irrelevant to a file scan; keep the lab
  defaults (1 rps, 1 concurrency).
- **Authorization/approval:** normal engagement authorization +
  verified target + approved plan, all unexpired at queue time and
  at worker revalidation. Approval expiry must cover the run window.
- **Sandbox:** default config (`SENTRIQON_SANDBOX_BINARY_TOOLS` on).
  The run must record a completed `ToolRun` with findings stored
  through the normal worker path. If the DB bind code (above) has
  not landed, the run is expected to fail with a DB error and must
  not be "fixed" by turning the sandbox off.
- **Quota:** counts as one scan against the tenant monthly quota,
  like any other scan.
- **Stop rule:** if the live report shape differs from the fake
  report, the parser gap is fixed and re-tested before any second
  live run. No live run against a real customer artifact in this
  slice.

## Consequences and open points

- Until the DB bind lands, an installed Trivy improves `health()`
  reporting only; scans still cannot complete live. That is a
  deliberate, visible state (health available, scan fails on DB),
  not a silent unsandboxed fallback.
- The DB goes stale. Refresh cadence (manual `download-db-only`
  before a lab run) is acceptable for the lab; a scheduled refresh
  is a later ops decision.
- Trivy telemetry/update checks: the pre-fetch runs on the host with
  network; the sandboxed scan has none. `--skip-version-check` and
  `--disable-telemetry` should join the fixed argv in the DB-bind
  change so no run depends on the network at all.

## Addendum 2026-12-11 — install done, download route changed

- **404 finding:** the GitHub release *asset download* URLs for
  v0.58.0 (and v0.57.1–v0.69.1) return HTTP 404 from this host,
  while v0.69.2+ return 200. The release page and asset list exist;
  the direct asset route is broken for old versions. The API also
  returns `Not Found` for the v0.58.0 release object.
- **Route used instead:** the official container image
  `ghcr.io/aquasecurity/trivy:0.58.0`, pulled layer-by-layer over
  the OCI registry API (no Docker on this host). Every object was
  hash-checked against its published digest before use:
  - index `sha256:b88012e2a0a309d6a8a00463d4e63e5e513377fb74eccbc8f9b0f8f81940ebeb` — match
  - amd64 manifest `sha256:6e7f515a46af13a01d534734c666261de65c6e6fe389fa2309e9e2d07470f3a8` — match
  - all 4 layers — each sha256 equals its manifest digest
- **Installed:** only `/usr/local/bin/trivy` from the image layers
  was copied to `~/.local/sentriqon-tools/trivy/0.58.0/trivy`
  (mode 0755, 126 MB, file sha256
  `e940e3fc624c9a1b1681cf565b82eb844f1352453c96b12d1dd837d26e4199d6`).
  `trivy --version` prints `Version: 0.58.0`.
  `toolchain_status('trivy')` and `binary_health('trivy', …)` with
  the folder on `PATH` report available / 0.58.0. Temp staging in
  `/tmp` was deleted.
- **Not done:** no vulnerability DB was fetched, no `PATH` change
  was written to any shell profile (start the API/worker with the
  folder on `PATH`, or add it yourself), and no live scan ran.
  The DB bind code change (Decision §1) is still required before
  the first live scan.
- **License:** Apache-2.0 (Trivy upstream).

## Addendum 2026-12-11 — DB bind code change; literal flags impossible on 0.58.0

- **DB fetched on the host:** `trivy fs --download-db-only
  --cache-dir ~/.local/sentriqon-tools/trivy-db-cache` (repo
  `mirror.gcr.io/aquasec/trivy-db:2`). Folder holds
  `db/trivy.db` (2,001,174,528 bytes) and `db/metadata.json`.
  Refresh by re-running the same fetch. No scan downloads it.
- **Requested flags `--skip-version-check` and
  `--disable-telemetry` do not exist in pinned 0.58.0.** The binary
  refuses both (`FATAL unknown flag`, absent from `trivy fs --help`).
  Fixed argv therefore sends `--cache-dir`, `--skip-db-update`,
  `--skip-check-update` and `--offline-scan` only. Sending the two
  missing names would fail every live run; omitting them is the
  only form the pinned binary accepts. The owner accepted this
  deviation and the overlay-bind replacement in the Phase 0 review
  (ADR-0023).
- **Read-only bind does not work for this DB.** The database is
  BoltDB, not SQLite, and BoltDB opens read-write. A read-only bind
  fails live: `failed to open db: ... read-only file system`.
  No read-only switch exists in the 0.58.0 binary.
- **Form used instead (hard-link view):** the sandbox has a generic
  `ro_dir` bind at `/ro/<name>` (tested), but Trivy does not use it.
  `execute` unpacks the artifact into `/work/input` (safe reader,
  as Checkov), hard-links `db/trivy.db` and `db/metadata.json` into
  `/work/cache/db` (same inode as the host cache; no 1.9 GiB copy),
  and passes `/work/cache` as `--cache-dir`. The work dir lives next
  to the cache (`<cache parent>/trivy-work/`): the link needs one
  filesystem, and this host's `/tmp` is a quota tmpfs. If the link
  fails the scan refuses with `AdapterUnavailable`; it never copies
  the database into `/work`.
- **Host-file guard:** a write through the linked path reaches the
  shared host file, so `execute` records host size and mtime before
  the run and raises `RuntimeError` (result refused) if either
  changed. The sandbox workspace count skips files with more than
  one hard link (shared inode, not fresh bytes); fresh bytes stay
  capped at 500 MiB.
- **Gate unchanged.** No gate, scope, or sandbox-limit rule changed.
  `build_argv` now takes the cache path as a parameter; tests pass
  the host cache path, `execute` passes the `/work/cache` path.

## Addendum 2026-12-12 — first live Trivy lab run done

- **Run:** real `trivy` 0.58.0 through `TrivyAdapter.execute`,
  sandboxed (bwrap, 1 GiB cap, no network), one lab zip
  (`requirements.txt`, `requests==2.19.1`), folder on `PATH` for
  the test process only. No shell profile edited. One run.
- **Result:** 5 `dependency_vulnerability` findings stored by the
  parser: CVE-2018-18074 (high), CVE-2023-32681, CVE-2024-35195,
  CVE-2024-47081, CVE-2026-25645 (medium), all `requests 2.19.1`.
  Matches the host (unsandboxed) run of the same input and DB.
- **Host DB unchanged:** size and mtime of `db/trivy.db` and
  `db/metadata.json` identical before and after the run.
- **Gap found and fixed first (adapter only):** Trivy does not
  look inside a stored zip — a direct zip scan returns 0 findings.
  `execute` now unpacks with the safe source-archive reader into
  `/work/input` and scans that directory, like Checkov. The zip
  file itself still binds read-only as `/input/<name>`.
- **Checks:** full suite green after the change (tests, lint,
  format 132 files, mypy 73 files). Fake-binary test covers the
  unpack, the cache link, and the host-file guard form.
- **Not done:** no commit, no push. The live run above called the adapter
  directly, not the full gate path used for Checkov in ADR-0017.

## Addendum 2026-12-12 — first live Trivy lab scan through the gate

- **Run:** real `trivy` 0.58.0 through the full gate and worker:
  verified target + lab scope (300 s, `lab.test`, `supply_chain`) +
  approved plan (`artifact_static`, `adapter_ids=["trivy"]`) +
  engagement authorization, then `run_scan`. Artifact: one lab
  source zip (`requirements.txt`, `requests==2.19.1`, 147 bytes),
  stored through normal ingest. Sandbox on. Folder on `PATH` for
  the process only. One run (a first identical run completed the
  scan; its output print then failed in the harness script, so the
  read-back run below is the recorded one).
- **Result:** scan `scn_51569686c5f525f9` completed. `ToolRun`:
  `trivy`, completed, `finding_count=5`. Five
  `dependency_vulnerability` findings stored with evidence:
  CVE-2018-18074 (high), CVE-2023-32681, CVE-2024-35195,
  CVE-2024-47081, CVE-2026-25645 (medium), all `requests 2.19.1`
  at `artifact:requirements.txt#requests`.
- **Host DB unchanged:** size and mtime identical before and after.
- **Limits kept:** sandbox on, no network, one lab artifact, one
  tool, 300 s scope. Temp artifact dir and work dir deleted after
  the run. No commit, no push.

## Addendum 2026-12-12 — overlay bind replaces the hard-link form

- **Why BoltDB needs the overlay:** the Trivy database is BoltDB.
  BoltDB opens its file read-write, so a plain read-only bind fails
  live with `failed to open db: ... read-only file system`. Pinned
  Trivy 0.58.0 has no read-only switch for the database. The scan
  must write somewhere; the form below gives it a write place that
  is not the host file.
- **Hard-link form replaced:** the hard-link view in the addendum
  above put host files inside `/work` as links to the same host
  inode. A write through a link reaches the host file, so that
  form needed the size and time guard to refuse the result after
  the fact. The overlay form removes that shared inode.
- **Overlay bind:** the sandbox binds the host cache at
  `/ro/<name>` as an overlay:
  `--overlay-src <host cache> --overlay <upper> <workdir> /ro/<name>`.
  The lower layer is the host cache folder. The tool never writes
  the lower layer. Tool writes land in the upper folder. The upper
  folder is a fresh per-run folder outside `/work`, next to the run
  work dir under `<cache parent>/trivy-work/`
  (`trivy-overlay-<run>/`). The work dir for the overlay sits
  beside the upper folder and must be empty and on the same
  filesystem. The fixed argv `--cache-dir` token is rewritten to
  the in-sandbox `/ro/<name>` path, as with the plain `ro_dir` bind.
- **Cost:** a write to the database copies the file up into the
  upper folder. For this cache that copy is about 1.9 GiB. The
  upper folder must sit on real disk, not on `/tmp`: this host's
  `/tmp` is a quota tmpfs, and the copy-up fails there with a disk
  quota error. The folders next to the cache are on real disk.
- **Bounds kept:** the sandbox refuses an overlay upper inside the
  work dir, because writes there would bypass the `/work` size
  watch. It also refuses the overlay form together with `ro_dir`,
  and an overlay lower with no upper or work dir. The upper bytes
  are the tool's own writes outside `/work`, so the `/work` size
  watch does not count them; the caller deletes the folders after
  the run (below). The host size and time guard on `db/trivy.db`
  stays as a backup: it runs in `finally`, every path, and refuses
  the result if the host file changed. No gate, scope, or sandbox
  limit changed.
- **Cleanup of the overlay folders:** after the run the caller
  deletes the per-run overlay tree. Overlayfs leaves a `work/work`
  folder with mode `000`. A plain delete cannot enter that folder.
  The cleanup code (`_remove_tree`) walks the tree top-down: it
  makes one folder traversable (mode `0700`), goes inside it,
  clears its children, then removes it. A link is removed as a
  link; its target is never followed or made traversable. The
  cleanup runs in `finally`, so a failed scan still cleans up. A
  failed delete raises instead of leaving folders behind in
  silence, and a failed host guard read counts as a host change
  and refuses the result. A live run
  with real Trivy 0.58.0 through `TrivyAdapter.execute` returned
  the same 5 findings, host DB size and time unchanged, and no
  leftover overlay folders.

Approving this ADR authorizes exactly one thing: the download,
hash check, and install in section 2, at the place in section 1.
It does not authorize a push, a live run against any non-lab
artifact, or any gate/sandbox relaxation. The code change for the
DB bind is a separate, reviewed step before the first scan.
