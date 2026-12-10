"""Phase 4 static parsers: safe container handling, APK manifest, IPA bundle.

All fixtures are synthetic packages built in memory. Nothing is an actual
third-party app binary and nothing executes.
"""

from __future__ import annotations

import hashlib
import io
import plistlib
import struct
import zipfile
from pathlib import Path

import pytest

from sentriqon_api.scanning.adapters.mobile_static import MobileStaticAdapter
from sentriqon_api.scanning.artifacts.android import analyse_apk, read_manifest
from sentriqon_api.scanning.artifacts.apple import analyse_ipa, parse_macho
from sentriqon_api.scanning.artifacts.container import ArtifactError, inspect_container
from sentriqon_api.scanning.contracts import ArtifactRef, JobSpec
from sentriqon_api.scanning.egress import EgressGuard

_MANIFEST = b"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.lab" android:versionName="1.0">
    <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="34"/>
    <uses-permission android:name="android.permission.INTERNET"/>
    <uses-permission android:name="android.permission.READ_SMS"/>
    <application android:debuggable="true" android:usesCleartextTraffic="true">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN"/>
            </intent-filter>
        </activity>
        <receiver android:name=".BootReceiver"/>
    </application>
</manifest>
"""


def _zip(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def _apk(manifest: bytes = _MANIFEST) -> bytes:
    return _zip({"AndroidManifest.xml": manifest, "classes.dex": b"dex\n035\x00"})


def _categories(findings: list) -> set[str]:
    return {finding.category for finding in findings}


def test_container_rejects_path_traversal() -> None:
    payload = _zip({"../evil.txt": b"x", "AndroidManifest.xml": _MANIFEST})

    with pytest.raises(ArtifactError) as excinfo:
        inspect_container(payload)

    assert excinfo.value.code == "unsafe_path"


def test_container_accepts_a_well_formed_apk() -> None:
    names = inspect_container(_apk())

    assert "AndroidManifest.xml" in names


def test_read_manifest_extracts_flags_and_components() -> None:
    app = read_manifest(_apk())

    assert app.package == "com.example.lab"
    assert app.min_sdk == 21
    assert app.target_sdk == 34
    assert app.debuggable is True
    assert app.uses_cleartext_traffic is True
    assert "android.permission.READ_SMS" in app.permissions

    by_name = {component.name: component for component in app.components}
    assert by_name[".MainActivity"].exported is True
    assert by_name[".BootReceiver"].exported is False


def test_analyse_apk_reports_declared_risks() -> None:
    report = analyse_apk(_apk())
    categories = _categories(list(report.findings))

    assert "android_component_exposure" in categories
    assert "android_debuggable" in categories
    assert "android_allow_backup" in categories
    assert "android_cleartext_traffic" in categories
    assert "android_permissions" in categories


def test_analyse_apk_quiet_for_a_hardened_manifest() -> None:
    manifest = b"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.safe">
    <uses-sdk android:minSdkVersion="28" android:targetSdkVersion="34"/>
    <application android:allowBackup="false" android:debuggable="false">
        <activity android:name=".MainActivity" android:exported="false"/>
    </application>
</manifest>
"""

    report = analyse_apk(_apk(manifest))

    assert list(report.findings) == []


def test_manifest_tree_refuses_dtd() -> None:
    hostile = (
        b'<?xml version="1.0"?><!DOCTYPE manifest [<!ENTITY xxe "boom">]>'
        b'<manifest package="com.example.evil"/>'
    )

    with pytest.raises(ArtifactError) as excinfo:
        analyse_apk(_apk(hostile))

    assert excinfo.value.code == "unsafe_manifest"


def _plist(payload: dict) -> bytes:
    return plistlib.dumps(payload)


def _macho(*, pie: bool, encrypted: bool = False) -> bytes:
    flags = 0x200000 if pie else 0
    encryption = struct.pack("<IIIIII", 0x2C, 24, 0, 0, 1 if encrypted else 0, 0)
    # magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved
    header = struct.pack(
        "<IiiIIIII",
        0xFEEDFACF,
        0x0100000C,
        3,
        2,
        1,
        len(encryption),
        flags,
        0,
    )
    return header + encryption + b"\x00" * 104


def _ipa(info: dict | None = None, *, pie: bool = True, encrypted: bool = False) -> bytes:
    info = info or {
        "CFBundleIdentifier": "com.example.lab",
        "CFBundleExecutable": "LabApp",
        "MinimumOSVersion": "15.0",
        "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
        "CFBundleURLTypes": [{"CFBundleURLSchemes": ["labapp"]}],
    }
    return _zip(
        {
            "Payload/LabApp.app/Info.plist": _plist(info),
            "Payload/LabApp.app/LabApp": _macho(pie=pie, encrypted=encrypted),
        }
    )


def test_parse_macho_reads_header_flags() -> None:
    info = parse_macho(_macho(pie=True, encrypted=True))

    assert info.is_64_bit is True
    assert info.pie is True
    assert info.encrypted is True


def test_analyse_ipa_reports_ats_and_url_scheme() -> None:
    report = analyse_ipa(_ipa())
    categories = _categories(list(report.findings))

    assert report.bundle.bundle_id == "com.example.lab"
    assert "ios_ats" in categories
    assert "ios_url_scheme" in categories
    assert "ios_binary_hardening" not in categories


def test_analyse_ipa_flags_non_pie_binary() -> None:
    report = analyse_ipa(_ipa(pie=False))

    assert "ios_binary_hardening" in _categories(list(report.findings))


def _write(tmp_path: Path, name: str, data: bytes) -> ArtifactRef:
    path = tmp_path / name
    path.write_bytes(data)
    return ArtifactRef(
        id=f"art_{name}",
        kind="apk" if name.endswith(".apk") else "ipa",
        filename=name,
        sha256=hashlib.sha256(data).hexdigest(),
        size_bytes=len(data),
        media_type="application/octet-stream",
        path=str(path),
    )


def _job(artifacts: tuple[ArtifactRef, ...]) -> JobSpec:
    return JobSpec(
        scan_id="scn_1",
        tenant_id="ten_1",
        target_id="tgt_1",
        profile="artifact_static",
        environment="lab",
        hosts=(),
        url_prefixes=(),
        ports=(),
        allowed_test_categories=(),
        max_requests_per_second=1,
        max_concurrency=1,
        max_duration_seconds=300,
        artifacts=artifacts,
    )


def _guard() -> EgressGuard:
    return EgressGuard(allowed_hosts=frozenset(), url_prefixes=(), allowed_ports=frozenset())


def test_adapter_refuses_an_empty_job() -> None:
    with pytest.raises(ValueError, match="at least one uploaded artifact"):
        MobileStaticAdapter().validate_config(_job(()))


def test_adapter_reports_a_tampered_artifact(tmp_path: Path) -> None:
    ref = _write(tmp_path, "app.apk", _apk())
    tampered = ArtifactRef(
        id=ref.id,
        kind=ref.kind,
        filename=ref.filename,
        sha256="0" * 64,
        size_bytes=ref.size_bytes,
        media_type=ref.media_type,
        path=ref.path,
    )

    findings = MobileStaticAdapter().execute(_job((tampered,)), _guard())

    assert [finding.category for finding in findings] == ["artifact_tampered"]


def test_adapter_reports_a_missing_file_without_crashing(tmp_path: Path) -> None:
    ref = _write(tmp_path, "app.apk", _apk())
    Path(ref.path).unlink()

    findings = MobileStaticAdapter().execute(_job((ref,)), _guard())

    assert [finding.category for finding in findings] == ["artifact_unavailable"]


def test_adapter_analyses_apk_and_ipa(tmp_path: Path) -> None:
    apk = _write(tmp_path, "app.apk", _apk())
    ipa = _write(tmp_path, "app.ipa", _ipa())

    findings = MobileStaticAdapter().execute(_job((apk, ipa)), _guard())
    categories = _categories(findings)

    assert "artifact_inventory" in categories
    assert "android_debuggable" in categories
    assert "ios_ats" in categories
