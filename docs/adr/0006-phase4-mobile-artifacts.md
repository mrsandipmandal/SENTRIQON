# ADR-0006: Static Android and iOS artifact analysis

- **Status:** Accepted (provisional where noted)
- **Date:** 2026-12-10
- **Phase:** 4 (Android & iOS)
- **Spec refs:** §5.4, §5.5, §9.4, §12.2, §22

## Context

Phase 4 adds static analysis of uploaded mobile packages. The spec calls for
MobSF/JADX/Apktool-class adapters plus dynamic device analysis, but no such
binary is installed in this environment and no emulator or device lab exists
here. Nothing may execute an uploaded sample.

## Decision

1. **Intake is separate from analysis.** `POST /api/v1/artifacts` accepts the
   package as the raw request body with `filename`, optional `kind` and
   optional `target_id` query parameters. This build ships no multipart parser,
   so no new dependency was added. Intake validates the ZIP container, detects
   the kind from the package shape (an `AndroidManifest.xml` member means APK;
   a `Payload/*.app/Info.plist` member means IPA), hashes the bytes with
   SHA-256, and stores them unchanged under a per-tenant directory. Nothing is
   parsed for meaning and nothing executes. `GET /api/v1/artifacts` and
   `GET /api/v1/artifacts/{id}` return intake records only; storage paths and
   bytes are never exposed.
2. **Artifact bytes never live in the database.** The `artifacts` table stores
   filename, kind, media type, hash, size, a relative storage path and status.
   Path segments are tenant IDs validated against a safe-segment pattern.
3. **The container is hostile input.** `scanning/artifacts/container.py`
   validates the central directory before decompression: unsafe paths, drive
   tricks, symlinks, encrypted entries, entry-count, decompressed-size and
   compression-ratio caps all refuse the package. Members are read into memory
   under a hard byte cap; nothing is extracted to disk.
4. **Analysis is an in-process worker adapter.** `mobile-static` runs only
   inside `scripts/run_worker.py` via `scanning/worker.py`. The worker resolves
   the plan's `artifact_ids` to read-only paths derived from the database
   record, passes them through the immutable `JobSpec`, and the adapter
   re-verifies the SHA-256 of the stored bytes before parsing. A mismatch is
   reported as `artifact_tampered`, never analysed silently.
5. **Findings assert only what the package declares.** The Android reader
   decodes binary XML (via the bounds-checked `axml.py`) or plain-text
   manifests and reports exported components without a permission guard,
   `debuggable`, allowed backup, cleartext traffic without a network security
   config, old `minSdkVersion`, and sensitive permissions. The iOS reader
   reports App Transport Security settings, custom URL schemes, missing
   `MinimumOSVersion`, and Mach-O header facts (PIE, FairPlay encryption).
   Text manifests that declare a DTD or entities are refused before parsing.
6. **The gate is unchanged and re-checked.** `POST /api/v1/scan-plans` accepts
   `artifact_ids` and refuses an `artifact_static` profile with none attached
   (`409 artifact_required`). The worker revalidates before execution and
   refuses (`artifact_missing`) a plan that lost its artifacts, exactly like a
   lapsed approval.

## Consequences and known gaps

- Text manifests are reachable only through the APK path (`manifest_tree`);
  binary AXML is decoded by `axml.py`. Both routes are covered by tests using
  synthetic in-memory packages; no real third-party binary was analysed.
- No MobSF, JADX, Apktool, Androguard or Frida adapter exists yet. DEX and
  native code are not decompiled, secrets in code are not examined, and iOS
  entitlements and code signatures are not parsed. The adapter declares these
  in its `limitations`.
- No dynamic analysis: no emulator, device, ADB or instrumentation ran. The
  spec's dynamic adapters (§5.4, §5.5) remain future work.
- AAB, APKS/XAPK, DEX-only and source bundles are not accepted at intake; only
  APK and IPA shapes pass `detect_kind`.
- Artifact storage is local disk under `SENTRIQON_ARTIFACT_DIR` with a
  `SENTRIQON_MAX_ARTIFACT_BYTES` cap (default 200 MB). Object storage and
  malware scanning of uploads (§12.2) are not implemented yet.
