# ADR-0007: Static Windows and macOS desktop artifact analysis

- **Status:** Accepted (provisional where noted)
- **Date:** 2026-12-10
- **Phase:** 5 (Windows & macOS)
- **Spec refs:** §5.6, §5.7, §9.3, §9.4, §12.2, §22

## Context

Phase 5 adds static analysis of uploaded desktop artifacts. The spec calls for
Ghidra, BinSkim and platform-native inspection plus a VM runner for dynamic
work, but no such binary or runner exists in this environment and nothing may
execute or install an uploaded sample. Phase 4 already established the safe
intake, hash-verified worker and coverage-gap pattern; this phase extends the
same slice to desktop shapes.

## Decision

1. **Intake detects kind from bytes and structure, never from the filename.**
   `services/artifacts.py::detect_kind` accepts the Phase 4 ZIP packages
   (APK, IPA) and adds, in order: a Windows MSIX/APPX ZIP (`AppxManifest.xml`),
   a macOS `.app` ZIP (`<App>.app/Contents/Info.plist`), a PE image (`MZ`
   magic; the declared kind may refine EXE vs DLL because both share the
   format), an MSI (OLE2 magic), and a standalone Mach-O (magic bytes). A
   declared kind that contradicts the detected shape is still refused with
   `422 artifact_kind_mismatch`. Storage, hashing and the raw-body upload
   contract are unchanged from ADR-0006.
2. **Analysis is one in-process worker adapter, `desktop-static`.** It runs
   only inside `scripts/run_worker.py` via `scanning/worker.py`, re-verifies
   the SHA-256 of the stored bytes before parsing (a mismatch is
   `artifact_tampered`, a missing file is `artifact_unavailable`), and never
   loads, installs or executes the sample. The worker selects it by default
   for `artifact_static` / `desktop-static` plans whose artifacts are desktop
   kinds; a mixed mobile+desktop plan runs both static adapters.
3. **Parsers assert only what the headers declare.**
   - `pe.py` reads the DOS/PE headers under strict bounds checks: machine,
     DLL vs EXE, ASLR/relocations, DEP/NX, CFG, high-entropy VA, large
     address aware, subsystem, sections, imported DLL names, .NET CLR
     directory, debug directory, and Authenticode presence (certificate
     table size, not chain trust).
   - `msi.py` follows the OLE2/CFB FAT, miniFAT and DIFAT chains to list
     streams, checks for a `DigitalCertificate` stream, and reads the
     SummaryInformation author/creating-application strings. MSI table
     contents are not analysed.
   - `windows_package.py` reads `AppxManifest.xml` (DTD refused before
     parsing, like Phase 4) and reports `runFullTrust`, other privileged
     capabilities, and a missing minimum OS version.
   - `macho.py` reuses the IPA Mach-O header reader and adds load-command
     facts: code-signature presence, linked library names (relative /
     `@rpath` loading is flagged), and encryption.
   - `macos_app.py` reads a zipped `.app` bundle's Info.plist, the
     app-sandbox entitlement boolean when an entitlements plist is present,
     and the main executable's PIE flag.
4. **External tools are reported, not run.** `DesktopStaticAdapter.health()`
   reports whether `ghidraRun`/`analyzeHeadless` and `BinSkim` are on PATH.
   Neither is installed here, so no Ghidra decompilation or BinSkim rule run
   happens in this phase; the adapter's `limitations` state this in every
   report. If a binary appears later, the adapter must degrade like ZAP:
   `available=False` in health, `AdapterUnavailable` from the build step, and
   a failed `ToolRun` in the worker instead of a crashed scan.
5. **The gate is unchanged.** `desktop-static` joins
   `scanning/worker.py::_needs_artifacts`, so a `desktop-static` plan with no
   artifacts is refused at revalidation (`artifact_missing`) exactly like a
   lapsed approval. No new network path exists: the adapter ignores the
   egress guard because it makes no calls.

## Consequences and known gaps

- Tests use synthetic in-memory PE, MSI, MSIX, Mach-O and `.app` fixtures
  built byte by byte in `tests/unit/test_desktop_artifacts.py`. No real
  third-party binary was analysed, and the PE/MSI parsers have not been run
  against a compiler-produced file.
- No Ghidra, BinSkim, Sysinternals, WinDbg, Frida, LLDB, `codesign`, `spctl`
  or `otool` adapter exists yet. Authenticode and code-signature checks are
  presence-only; chain trust, notarization and hardened-runtime flags are
  out of scope and reported as limitations.
- No VM runner, Windows or macOS dynamic analysis, or install-time behaviour
  inspection ran. The spec's dynamic requirements (§5.6, §5.7) remain future
  work, as does DMG/PKG internal inspection (accepted at intake only as a
  declared kind; the macOS `.app` reader covers the zipped-bundle shape).
- MSI analysis is limited to the container and summary stream; table rows,
  custom actions and cab extraction are not examined.
- Source bundles are not accepted at intake in this phase.
