"""Android package analysis: manifest exposure, hardening flags, permissions.

Static, offline, no execution (spec §5.4). Findings assert only what the package
declares; anything requiring a running app is reported as a coverage gap by the
adapter instead of being guessed.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from sentriqon_api.scanning.artifacts.axml import RES_XML_TYPE, AxElement, parse_axml
from sentriqon_api.scanning.artifacts.container import ArtifactError, read_member
from sentriqon_api.scanning.contracts import RawFinding

_MANIFEST = "AndroidManifest.xml"
_ANDROID_NS = "http://schemas.android.com/apk/res/android"

#: Permissions worth calling out in a report: they widen a compromise.
_DANGEROUS_PERMISSIONS = frozenset(
    {
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.SEND_SMS",
        "android.permission.READ_CONTACTS",
        "android.permission.READ_CALL_LOG",
        "android.permission.WRITE_CALL_LOG",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_BACKGROUND_LOCATION",
        "android.permission.RECORD_AUDIO",
        "android.permission.CAMERA",
        "android.permission.READ_EXTERNAL_STORAGE",
        "android.permission.MANAGE_EXTERNAL_STORAGE",
        "android.permission.QUERY_ALL_PACKAGES",
        "android.permission.REQUEST_INSTALL_PACKAGES",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
    }
)

_COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")


@dataclass(frozen=True)
class Component:
    kind: str
    name: str
    exported: bool
    implicit_export: bool
    has_intent_filter: bool
    permission: str | None


@dataclass
class AndroidApp:
    package: str = ""
    version_name: str = ""
    min_sdk: int | None = None
    target_sdk: int | None = None
    permissions: list[str] = field(default_factory=list)
    components: list[Component] = field(default_factory=list)
    debuggable: bool = False
    allow_backup: bool = True
    uses_cleartext_traffic: bool = False
    network_security_config: str | None = None
    supports_screens: bool = False


@dataclass(frozen=True)
class ApkReport:
    app: AndroidApp
    findings: tuple[RawFinding, ...]


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _attrs(element: ET.Element) -> dict[str, str]:
    attrs: dict[str, str] = {}
    for key, value in element.attrib.items():
        if key.startswith(f"{{{_ANDROID_NS}}}"):
            attrs[f"android:{key[len(_ANDROID_NS) + 2:]}" ] = value
        elif key.startswith("{"):
            attrs[_local(key)] = value
        else:
            attrs[key] = value
    return attrs


def _from_etree(element: ET.Element) -> AxElement:
    node = AxElement(name=_local(element.tag), attrs=_attrs(element))
    node.children = [_from_etree(child) for child in element]
    return node


def manifest_tree(data: bytes) -> AxElement:
    """Decode either a compiled (binary) or a plain-text manifest."""
    if data[:2] == b"PK":
        raise ArtifactError("malformed_manifest", "manifest is unexpectedly compressed")
    if len(data) >= 2 and data[0:2] in (b"<\x00", b"<?"):
        return parse_axml(data)
    try:
        file_type = int.from_bytes(data[:2], "little")
    except ValueError as exc:  # pragma: no cover - defensive
        raise ArtifactError("malformed_manifest", "manifest header is unreadable") from exc
    if file_type == RES_XML_TYPE:
        return parse_axml(data)
    if b"<!DOCTYPE" in data.upper() or b"<!ENTITY" in data.upper():
        raise ArtifactError(
            "unsafe_manifest", "text manifest declares a DTD; refused as untrusted input"
        )
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise ArtifactError("malformed_manifest", f"manifest is not valid XML: {exc}") from exc
    return _from_etree(root)


def _int(value: str | None) -> int | None:
    if not value:
        return None
    try:
        return int(value)
    except ValueError:
        return None


def read_manifest(data: bytes) -> AndroidApp:
    root = manifest_tree(read_member(data, _MANIFEST))
    app = AndroidApp(
        package=root.get("package", default="") or "",
        version_name=root.get("android:versionName", "versionName", default="") or "",
        min_sdk=_int(
            None
            if (uses := root.child("uses-sdk")) is None
            else uses.get("android:minSdkVersion", "minSdkVersion", default="0")
        ),
        target_sdk=_int(
            None
            if uses is None
            else uses.get("android:targetSdkVersion", "targetSdkVersion")
        ),
    )
    for node in root.all("uses-permission"):
        name = node.get("android:name", "name")
        if name:
            app.permissions.append(name)
    for node in root.all("uses-permission-sdk-23"):
        name = node.get("android:name", "name")
        if name:
            app.permissions.append(name)

    application = root.child("application")
    if application is not None:
        app.debuggable = application.get("android:debuggable", "debuggable") == "true"
        app.allow_backup = (
            application.get("android:allowBackup", "allowBackup", default="true") != "false"
        )
        app.uses_cleartext_traffic = (
            application.get("android:usesCleartextTraffic", "usesCleartextTraffic") == "true"
        )
        app.network_security_config = application.get(
            "android:networkSecurityConfig", "networkSecurityConfig"
        )
        for tag in _COMPONENT_TAGS:
            for node in application.all(tag):
                explicit = node.get("android:exported", "exported")
                filters = node.all("intent-filter")
                if explicit is None:
                    exported = bool(filters)
                    implicit = exported
                else:
                    exported = explicit == "true"
                    implicit = False
                app.components.append(
                    Component(
                        kind=tag,
                        name=node.get("android:name", "name", default="") or "",
                        exported=exported,
                        implicit_export=implicit,
                        has_intent_filter=bool(filters),
                        permission=node.get("android:permission", "permission"),
                    )
                )
    return app


def analyse_manifest(app: AndroidApp) -> list[RawFinding]:
    findings: list[RawFinding] = []

    exposed = [c for c in app.components if c.exported and not c.permission]
    if exposed:
        listing = ", ".join(f"{c.kind} {c.name}" for c in exposed[:10])
        detail = " (exported implicitly via an intent filter)" if any(
            c.implicit_export for c in exposed
        ) else ""
        findings.append(
            RawFinding(
                title="Exported app component has no permission guard",
                category="android_component_exposure",
                severity="high",
                confidence="high",
                affected_location=f"apk:{app.package}#application",
                description=(
                    f"{len(exposed)} component(s) are exported without an "
                    f"android:permission requirement{detail}: {listing}"
                ),
                cwe_ids=["CWE-926"],
                standard_refs=["OWASP-MASVS-2.0:PLATFORM-1"],
                evidence=listing,
            )
        )

    if app.debuggable:
        findings.append(
            RawFinding(
                title="Application is debuggable",
                category="android_debuggable",
                severity="high",
                confidence="high",
                affected_location=f"apk:{app.package}#application",
                description=(
                    "android:debuggable=\"true\" allows attaching a debugger and "
                    "reading app-private data on a compromised device."
                ),
                cwe_ids=["CWE-489"],
                standard_refs=["OWASP-MASVS-2.0:RESILIENCE-2"],
                evidence="android:debuggable=\"true\"",
            )
        )

    if app.allow_backup:
        findings.append(
            RawFinding(
                title="Application backup is allowed",
                category="android_allow_backup",
                severity="medium",
                confidence="high",
                affected_location=f"apk:{app.package}#application",
                description=(
                    "android:allowBackup is not disabled, so app data can be "
                    "extracted through adb backup or auto-backup."
                ),
                cwe_ids=["CWE-530"],
                standard_refs=["OWASP-MASVS-2.0:STORAGE-2"],
                evidence="allowBackup defaults to true",
            )
        )

    if app.uses_cleartext_traffic and not app.network_security_config:
        findings.append(
            RawFinding(
                title="Cleartext network traffic is permitted",
                category="android_cleartext_traffic",
                severity="medium",
                confidence="high",
                affected_location=f"apk:{app.package}#application",
                description=(
                    "android:usesCleartextTraffic=\"true\" without a network security "
                    "config allows plaintext HTTP to any host."
                ),
                cwe_ids=["CWE-319"],
                standard_refs=["OWASP-MASVS-2.0:NETWORK-1"],
                evidence="usesCleartextTraffic=\"true\"",
            )
        )

    if app.min_sdk is not None and app.min_sdk < 24:
        findings.append(
            RawFinding(
                title="Minimum SDK predates current platform protections",
                category="android_min_sdk",
                severity="low",
                confidence="high",
                affected_location=f"apk:{app.package}#uses-sdk",
                description=(
                    f"minSdkVersion={app.min_sdk}; devices below API 24 miss several "
                    "platform-level hardening defaults."
                ),
                cwe_ids=["CWE-693"],
                standard_refs=["OWASP-MASVS-2.0:PLATFORM-7"],
                evidence=f"minSdkVersion={app.min_sdk}",
            )
        )

    dangerous = sorted(set(app.permissions) & _DANGEROUS_PERMISSIONS)
    if dangerous:
        findings.append(
            RawFinding(
                title="Sensitive permissions requested",
                category="android_permissions",
                severity="info",
                confidence="high",
                affected_location=f"apk:{app.package}#permissions",
                description=(
                    "The package requests permissions that widen the impact of a "
                    "compromise; confirm each is required by the product: "
                    + ", ".join(dangerous)
                ),
                cwe_ids=["CWE-250"],
                standard_refs=["OWASP-MASVS-2.0:PRIVACY-1"],
                evidence="\n".join(dangerous),
            )
        )
    return findings


def analyse_apk(data: bytes) -> ApkReport:
    app = read_manifest(data)
    return ApkReport(app=app, findings=tuple(analyse_manifest(app)))
