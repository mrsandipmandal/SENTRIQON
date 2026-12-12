# ADR-0017: Bounded next slice — one live lab tool run with a real pinned binary

- **Status:** Approved and executed 2026-12-11 (owner approved;
  one live Checkov run completed — see addendum)
- **Date:** 2026-12-11
- **Phase:** Roadmap Step 1 follow-up (§9.4, §25)
- **Spec refs:** §9.4 plugin security, ADR-0014 worker isolation,
  ADR-0015 first Trivy run, ADR-0016 real binary tools

## Context

Two real tools are on disk already, hash-checked (ADR-0016):

- `trivy` 0.58.0 at `~/.local/sentriqon-tools/trivy/0.58.0/trivy`
- `checkov` 3.2.0 at `~/.local/sentriqon-tools/checkov/3.2.0/checkov`

Neither folder is on `PATH` yet, and no live run has happened.
Both tools are file tools. Both would run in the ADR-0014 sandbox
(1 GiB memory cap, 300 s limit, 500 MiB workspace, no network,
one file visible at a time).

One blocker differs per tool:

- **Trivy** needs its vulnerability database for `vuln` scans.
  The sandbox has no network, and the current Trivy command has
  no database flags or bind. A live run today would fail before
  it scans. Fixing that is a code change (ADR-0015 section 1).
- **Checkov** needs no database. Its command reads one artifact
  file and writes one JSON report. No code change blocks it.

## Proposed slice

**One live run: real Checkov 3.2.0, one lab artifact, through the
normal gate and worker.** Nothing else changes.

### Install place

No new install. The binary is already at
`~/.local/sentriqon-tools/checkov/3.2.0/checkov` (0755, hash in
ADR-0016). The slice only puts that folder on `PATH` for the
API/worker process that runs the lab test. No shell profile file
is edited. Removal stays: delete the folder.

### Permission needed from the owner

Exactly one permission:

- Run the real Checkov binary, once, in the sandbox, against one
  lab artifact that you approve, through the normal gate.

This permission does not cover:

- any other tool, any live Trivy run, or any network tool;
- any non-lab target, any customer artifact, or any Internet host;
- any gate, scope, or sandbox change; the sandbox-off fallback
  (`SENTRIQON_SANDBOX_BINARY_TOOLS=0`) stays off;
- a push to the remote.

### How it stays lab-only

- **Artifact:** one source zip you approve, with a file Checkov
  can read (for example a small Terraform file with a known
  misconfiguration, or a `requirements.txt`). Stored through the
  normal artifact ingest. No other file is visible in the sandbox.
- **Gate unchanged:** verified target + active scope
  (`environment=lab`) + approved plan + unexpired approval +
  active authorization. Worker revalidation runs again at
  execution time. Any failure cancels the scan before the tool
  starts.
- **Sandbox unchanged:** `bwrap` + 1 GiB cap + 300 s max + 500 MiB
  workspace + no network. `scope.max_duration_seconds` ≤ 300
  (worker refusal `duration_exceeds_worker_limit` otherwise).
- **One scan:** one worker lock, one artifact, one tool
  (`adapter_ids=["checkov"]`). It counts against the tenant
  monthly quota like any scan.
- **Evidence:** findings store through the normal worker path
  with tool name/version provenance. The raw report is read back
  from `/work` only. No result is published anywhere.
- **Stop rule:** if the real report shape differs from the fake
  report used in tests, parsing stops there. The gap is fixed
  and re-tested before any second live run. A failed run is
  recorded as a failed `ToolRun`, not hidden.

### Steps if approved

1. Put `~/.local/sentriqon-tools/checkov/3.2.0/` on `PATH` for
   the test process only. `health()` must report available /
   `3.2.0` through the sandboxed probe.
2. Ingest the one approved lab artifact. Create target, scope,
   plan, approval through the existing API/services, with
   `adapter_ids=["checkov"]` and `max_duration_seconds=300`.
3. Queue the scan. Run the worker once (`run_worker.py --once`).
4. Read back the `ToolRun` and findings. Record the outcome in
   this ADR as an addendum: date, artifact name, tool version,
   finding count, parser match or gap.
5. Full checks (tests, lint, format, types) before any commit.
   No commit and no push without a separate owner request.

### Out of scope for this slice

- Trivy live run (needs the DB bind code change, ADR-0015).
- Semgrep (multi-file tool, ADR-0016 addendum).
- Network tools and the scoped-network decision.
- Second live run, second tool, or any production use.

## Decision needed

Approve the slice above as written, or choose a different first
tool / artifact. Until approval, nothing runs and nothing is
installed.

## Addendum 2026-12-11: executed as approved

- **Tool:** real `checkov` 3.2.0 from
  `~/.local/sentriqon-tools/checkov/3.2.0/checkov` (0755; file
  SHA-256 in ADR-0016; folder added to `PATH` for the test
  process only, no profile edited).
- **Artifact:** one lab source zip with one Terraform file: an
  S3 bucket `sentriqon-lab-bucket` with no encryption, logging,
  versioning, or access block settings.
- **Run:** verified target + lab scope (300 s) + approved plan
  (`adapter_ids=["checkov"]`) + authorization through the normal
  gate; worker ran once. Scan `scn_6f50639bf3292d91` completed.
  `ToolRun`: `checkov`, completed, `finding_count=7`. Seven
  `iac_misconfiguration` findings stored with evidence. All
  severities `info` (real Checkov sends no per-check severity).
- **Gaps found and fixed first** (adapter only; sandbox and gate
  unchanged): real Checkov treats `--output-file-path` as a
  directory and writes `results_json.json` inside it — reader
  now accepts that nested file; Checkov scans a directory, not
  the stored zip — host now unpacks with the supply-chain safe
  reader (links/oversize/`..` refused) into `/work/input`;
  real Checkov exits 1 when checks fail — fixed argv now uses
  `--soft-fail` so faults are a result, not a run failure.
  Fake-binary tests cover all three gaps.
- **Limits kept:** sandbox on (no `SENTRIQON_SANDBOX_BINARY_TOOLS=0`),
  no network, one scan, lab artifact only. Trivy live run still
  needs the DB bind code (ADR-0015).
