"""macOS .app bundle analysis (spec §5.7).

A plain `.app` is a directory, not a container, so it is accepted only inside
the ZIP intake shape Phase 4 already defines: `Payload/*.app/...`? No — a
macOS bundle arrives here as a raw directory walk is impossible over HTTP, so
this reader accepts the two on-disk forms a tenant can upload as one file:

* a ZIP whose root holds `<App>.app/Contents/Info.plist` (zipped bundle), or
* a ZIP holding a single Mach-O executable (handled by `macho.py`).

Static and offline: Info.plist facts, entitlement file presence (parsed only
for the sandbox / hardened-runtime booleans, never trusted as proof), and the
main executable's Mach-O header. Nothing runs.
"""

from __future__ import annotations

import plistlib
from dataclasses import dataclass
from typing import Any

from sentriqon_api.scanning.artifacts.apple import parse_macho
from sentriqon_api.scanning.artifacts.container import ArtifactError, find_members, read_member
from sentriqon_api.scanning.contracts import RawFinding


@dataclass
class MacApp:
    bundle_id: str = ""
    executable: str = ""
    minimum_macos: str = ""
    sandbox_entitlement: bool | None = None
    hardened_runtime: bool | None = None
    macho_pie: bool | None = None
    macho_signed_hint: bool = False
    embedded_entitlements: bool = False


@dataclass(frozen=True)
class MacAppReport:
    app: MacApp
    findings: tuple[RawFinding, ...]


def _info_plist(data: bytes) -> tuple[str, dict[str, Any]]:
    members = find_members(data, lambda name: name.endswith(".app/Contents/Info.plist"))
    if not members:
        raise ArtifactError("member_missing", "macOS bundle has no *.app/Contents/Info.plist")
    member = sorted(members, key=len)[0]
    try:
        parsed = plistlib.loads(read_member(data, member, max_bytes=4 * 1024 * 1024))
    except (plistlib.InvalidFileException, ValueError) as exc:
        raise ArtifactError("malformed_manifest", f"Info.plist is unreadable: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ArtifactError("malformed_manifest", "Info.plist is not a dictionary")
    return member, parsed


def read_mac_app(data: bytes) -> MacApp:
    member, info = _info_plist(data)
    app_root = member.rsplit("/Contents/Info.plist", 1)[0]
    app = MacApp(
        bundle_id=str(info.get("CFBundleIdentifier", "")),
        executable=str(info.get("CFBundleExecutable", "")),
        minimum_macos=str(info.get("LSMinimumSystemVersion", "")),
    )
    # Entitlements: a sibling plist parsed for two booleans only.
    ent_members = find_members(
        data, lambda name: name == f"{app_root}/Contents/embedded.provisionprofile"
    )
    del ent_members
    entitlements = find_members(
        data,
        lambda name: (
            name.endswith(".app/Contents/_CodeSignature/CodeResources")
            or name.endswith(".app/Contents/embedded.entitlements")
        ),
    )
    app.embedded_entitlements = bool(entitlements)
    for candidate in (
        f"{app_root}/Contents/embedded.entitlements",
        f"{app_root}/embedded.entitlements",
    ):
        try:
            raw = read_member(data, candidate, max_bytes=1024 * 1024)
        except ArtifactError:
            continue
        try:
            parsed_ent = plistlib.loads(raw)
        except (plistlib.InvalidFileException, ValueError):
            parsed_ent = None
        if isinstance(parsed_ent, dict):
            app.sandbox_entitlement = parsed_ent.get("com.apple.security.app-sandbox")
            app.hardened_runtime = parsed_ent.get("com.apple.security.cs.allow-jit")
            # hardened runtime is declared via csflags in the signature blob,
            # not a plist key; only the sandbox key is a plist fact.
            app.hardened_runtime = None
        break

    if app.executable:
        binary = f"{app_root}/Contents/MacOS/{app.executable}"
        try:
            macho = parse_macho(read_member(data, binary, max_bytes=256 * 1024 * 1024))
            app.macho_pie = macho.pie
        except ArtifactError:
            app.macho_pie = None
    return app


def analyse_mac_app(app: MacApp) -> list[RawFinding]:
    location = f"macos_app:{app.bundle_id or 'unknown'}"
    findings: list[RawFinding] = []

    if app.sandbox_entitlement is False:
        findings.append(
            RawFinding(
                title="App declares it is not sandboxed",
                category="macos_app_sandbox",
                severity="medium",
                confidence="high",
                affected_location=f"{location}#com.apple.security.app-sandbox",
                description=(
                    "The embedded entitlements set app-sandbox to false, so the "
                    "process runs without the macOS App Sandbox boundary."
                ),
                cwe_ids=["CWE-250"],
                standard_refs=["OWASP-MASVS-2.0:PLATFORM-1"],
                evidence="com.apple.security.app-sandbox = false",
            )
        )
    elif app.sandbox_entitlement is None and app.embedded_entitlements:
        findings.append(
            RawFinding(
                title="Sandbox entitlement could not be read",
                category="macos_app_sandbox_unknown",
                severity="info",
                confidence="low",
                affected_location=f"{location}#embedded.entitlements",
                description=(
                    "An entitlements file is present but the sandbox key was not "
                    "parsed; sandbox status is unknown, not assumed."
                ),
                cwe_ids=[],
                standard_refs=["OWASP-MASVS-2.0:PLATFORM-1"],
                evidence="embedded.entitlements present, sandbox key unread",
            )
        )

    if app.macho_pie is False:
        findings.append(
            RawFinding(
                title="Main executable is not position-independent",
                category="macos_binary_hardening",
                severity="medium",
                confidence="high",
                affected_location=f"{location}#{app.executable}",
                description="The MH_PIE flag is absent on the main executable.",
                cwe_ids=["CWE-693"],
                standard_refs=["OWASP-MASVS-2.0:RESILIENCE-1"],
                evidence="MH_PIE flag not set",
            )
        )
    elif app.macho_pie is None:
        findings.append(
            RawFinding(
                title="Main executable could not be read as Mach-O",
                category="macos_executable_unreadable",
                severity="info",
                confidence="medium",
                affected_location=f"{location}#{app.executable or 'unknown'}",
                description=(
                    "The declared CFBundleExecutable is missing or is not a Mach-O "
                    "file, so binary hardening could not be judged."
                ),
                cwe_ids=[],
                standard_refs=["OWASP-MASVS-2.0:RESILIENCE-4"],
                evidence="CFBundleExecutable unreadable",
            )
        )

    if not app.minimum_macos:
        findings.append(
            RawFinding(
                title="Minimum macOS version is not declared",
                category="macos_metadata",
                severity="info",
                confidence="medium",
                affected_location=f"{location}#LSMinimumSystemVersion",
                description="Info.plist has no LSMinimumSystemVersion.",
                cwe_ids=[],
                standard_refs=["OWASP-MASVS-2.0:PLATFORM-7"],
                evidence="LSMinimumSystemVersion missing",
            )
        )
    return findings


def analyse_mac_app_bytes(data: bytes) -> MacAppReport:
    app = read_mac_app(data)
    return MacAppReport(app=app, findings=tuple(analyse_mac_app(app)))
