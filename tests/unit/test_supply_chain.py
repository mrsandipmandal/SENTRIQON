"""Phase 7 units: SBOM parser, source archive safety, adapter rules, tool parsers."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
import zipfile
from pathlib import Path

import pytest

from sentriqon_api.scanning.adapters.checkov_scan import CheckovAdapter, parse_checkov_report
from sentriqon_api.scanning.adapters.semgrep_scan import SemgrepAdapter, parse_semgrep_report
from sentriqon_api.scanning.adapters.supply_chain_static import SupplyChainStaticAdapter
from sentriqon_api.scanning.adapters.trivy_scan import (
    TrivyAdapter,
    _remove_tree,
    parse_trivy_report,
)
from sentriqon_api.scanning.artifacts.container import ArtifactError
from sentriqon_api.scanning.artifacts.source_archive import read_source_archive
from sentriqon_api.scanning.cloud import CloudValidationError, parse_sbom
from sentriqon_api.scanning.contracts import AdapterUnavailable, ArtifactRef, JobSpec
from sentriqon_api.scanning.egress import EgressGuard
from sentriqon_api.services.artifacts import detect_kind


def _zip(members: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, text in members.items():
            archive.writestr(name, text)
    return buffer.getvalue()


def _tar(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def _job(artifacts: tuple[ArtifactRef, ...] = ()) -> JobSpec:
    return JobSpec(
        scan_id="scn_1",
        tenant_id="ten_1",
        target_id="tgt_1",
        profile="artifact_static",
        environment="lab",
        hosts=("lab.test",),
        url_prefixes=(),
        ports=(),
        allowed_test_categories=(),
        max_requests_per_second=10,
        max_concurrency=5,
        max_duration_seconds=600,
        artifacts=artifacts,
    )


def _guard() -> EgressGuard:
    return EgressGuard(
        allowed_hosts=frozenset({"lab.test"}),
        url_prefixes=(),
        allowed_ports=frozenset(),
        resolver=lambda _h: ["93.184.216.34"],
    )


def _ref(tmp_path: Path, kind: str, filename: str, data: bytes) -> ArtifactRef:
    path = tmp_path / filename
    path.write_bytes(data)
    return ArtifactRef(
        id="art_1",
        kind=kind,
        filename=filename,
        sha256=hashlib.sha256(data).hexdigest(),
        size_bytes=len(data),
        media_type="application/octet-stream",
        path=str(path),
    )


# --- SBOM ------------------------------------------------------------------- #


def test_cyclonedx_sbom_summary() -> None:
    document = parse_sbom(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "components": [
                    {
                        "name": "requests",
                        "version": "2.32.0",
                        "purl": "pkg:pypi/requests@2.32.0",
                        "licenses": [{"license": {"id": "Apache-2.0"}}],
                    },
                    {"name": "mystery", "version": "1.0"},
                ],
            }
        )
    )
    assert len(document.components) == 2
    assert sum(1 for c in document.components if c.purl) == 1
    assert sum(1 for c in document.components if c.licenses) == 1


def test_spdx_sbom_summary() -> None:
    document = parse_sbom(
        json.dumps(
            {
                "spdxVersion": "SPDX-2.3",
                "packages": [
                    {
                        "name": "lodash",
                        "versionInfo": "4.17.21",
                        "licenseConcluded": "MIT",
                        "externalRefs": [
                            {
                                "referenceType": "purl",
                                "referenceLocator": "pkg:npm/lodash@4.17.21",
                            }
                        ],
                    }
                ],
            }
        )
    )
    assert document.format == "spdx"
    assert document.components[0].licenses == ("MIT",)


def test_invalid_sbom_is_refused() -> None:
    with pytest.raises(CloudValidationError) as exc:
        parse_sbom("{}")
    assert exc.value.code == "unsupported_sbom"


# --- source archive safety --------------------------------------------------- #


def test_source_archive_refuses_unsafe_paths() -> None:
    data = _zip({"../escape.py": "x = 1\n"})
    with pytest.raises(ArtifactError) as exc:
        read_source_archive(data)
    assert exc.value.code == "unsafe_path"


def test_source_archive_reads_tar_in_memory() -> None:
    data = _tar({"app/main.py": b"print('ok')\n"})
    members = read_source_archive(data)
    assert [member.name for member in members] == ["app/main.py"]


# --- kind detection ---------------------------------------------------------- #


def test_detects_source_sbom_and_image_kinds() -> None:
    source = _zip({"src/app.py": "x = 1\n"})
    assert detect_kind(["src/app.py"], "source", source) == "source"

    sbom = json.dumps(
        {"bomFormat": "CycloneDX", "components": [{"name": "requests", "version": "2.32.0"}]}
    ).encode()
    assert detect_kind([], None, sbom) == "sbom"

    image = _tar(
        {
            "manifest.json": b"{}",
            "abc123config.json": b'{"config": {}}',
        }
    )
    assert detect_kind([], None, image) == "image"


# --- static adapter ---------------------------------------------------------- #


def test_source_scan_flags_secrets_workflow_dockerfile_and_iac(tmp_path: Path) -> None:
    data = _zip(
        {
            "src/app.py": (
                "token = 'AKIAIOSFODNN7EXAMPLE'\n"
                "password = 'correct horse battery'\n"
                "import pickle\npickle.loads(data)\n"
            ),
            ".github/workflows/ci.yml": "permissions: write-all\n",
            "Dockerfile": "FROM python:latest\nCOPY . .\n",
            "infra/main.tf": 'resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n',
        }
    )
    artifact = _ref(tmp_path, "source", "source.zip", data)
    findings = SupplyChainStaticAdapter().execute(_job((artifact,)), _guard())
    categories = {finding.category for finding in findings}
    assert "source_secret_pattern" in categories
    assert "source_code_pattern" in categories
    assert "ci_workflow_permissions" in categories
    assert "dockerfile_unpinned_image" in categories
    assert "dockerfile_root_user" in categories
    assert "iac_public_storage" in categories
    assert "supply_chain_inventory" in categories
    assert "AKIAIOSFODNN7EXAMPLE" not in " ".join(finding.evidence for finding in findings)


def test_sbom_scan_reports_missing_purl_and_license(tmp_path: Path) -> None:
    data = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "components": [
                {"name": "requests", "version": "2.32.0"},
                {
                    "name": "lodash",
                    "version": "4.17.21",
                    "purl": "pkg:npm/lodash@4.17.21",
                    "licenses": [{"license": {"id": "MIT"}}],
                },
            ],
        }
    ).encode()
    artifact = _ref(tmp_path, "sbom", "sbom.json", data)
    findings = SupplyChainStaticAdapter().execute(_job((artifact,)), _guard())
    categories = {finding.category for finding in findings}
    assert "sbom_missing_purl" in categories
    assert "sbom_missing_license" in categories


def test_image_scan_reports_config_and_root_user(tmp_path: Path) -> None:
    data = _tar(
        {
            "manifest.json": b"{}",
            "abc123config.json": json.dumps({"config": {}}).encode(),
        }
    )
    artifact = _ref(tmp_path, "image", "image.tar", data)
    findings = SupplyChainStaticAdapter().execute(_job((artifact,)), _guard())
    categories = {finding.category for finding in findings}
    assert "image_config_present" in categories
    assert "image_root_user" in categories


def test_tampered_artifact_is_refused(tmp_path: Path) -> None:
    data = _zip({"src/app.py": "x = 1\n"})
    artifact = _ref(tmp_path, "source", "source.zip", data)
    bad = ArtifactRef(
        id=artifact.id,
        kind=artifact.kind,
        filename=artifact.filename,
        sha256="0" * 64,
        size_bytes=artifact.size_bytes,
        media_type=artifact.media_type,
        path=artifact.path,
    )
    findings = SupplyChainStaticAdapter().execute(_job((bad,)), _guard())
    assert [finding.category for finding in findings] == ["artifact_tampered"]


def test_external_tools_report_unavailable_without_binary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("shutil.which", lambda _name: None)
    for adapter in (TrivyAdapter(), CheckovAdapter(), SemgrepAdapter()):
        assert adapter.health().available is False


def test_trivy_argv_is_fixed_and_binary_free_errors_are_clean(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    adapter = TrivyAdapter()
    db_cache = tmp_path / "trivy-db-cache"
    (db_cache / "db").mkdir(parents=True)
    (db_cache / "db" / "trivy.db").write_bytes(b"db")
    monkeypatch.setattr("sentriqon_api.scanning.adapters.trivy_scan.TRIVY_DB_CACHE_DIR", db_cache)
    data = _zip({"src/app.py": "x = 1\n"})
    artifact = _ref(tmp_path, "source", "source.zip", data)
    monkeypatch.setattr(
        "sentriqon_api.scanning.adapters.trivy_scan.toolchain_status",
        lambda pid: ("/usr/bin/trivy", "0.58.0"),
    )
    argv = adapter.build_argv(_job((artifact,)), "/tmp/trivy.json", str(db_cache))
    assert argv[1] == "fs"
    assert "--scanners" in argv
    assert "--cache-dir" in argv
    assert str(db_cache) in argv
    assert "--skip-db-update" in argv
    assert "--skip-check-update" in argv
    assert "--offline-scan" in argv
    assert "--skip-version-check" not in argv
    assert "--disable-telemetry" not in argv
    assert argv[-1] == artifact.path
    assert "shell" not in argv

    monkeypatch.setattr(
        "sentriqon_api.scanning.adapters.trivy_scan.toolchain_status", lambda pid: (None, None)
    )
    with pytest.raises(AdapterUnavailable):
        adapter.build_argv(_job((artifact,)), "/tmp/trivy.json", str(db_cache))


def test_trivy_argv_refuses_without_fetched_db(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    missing = tmp_path / "no-db-cache"
    monkeypatch.setattr("sentriqon_api.scanning.adapters.trivy_scan.TRIVY_DB_CACHE_DIR", missing)
    monkeypatch.setattr(
        "sentriqon_api.scanning.adapters.trivy_scan.toolchain_status",
        lambda pid: ("/usr/bin/trivy", "0.58.0"),
    )
    adapter = TrivyAdapter()
    data = _zip({"src/app.py": "x = 1\n"})
    ref = _ref(tmp_path, "source", "source.zip", data)
    with pytest.raises(AdapterUnavailable, match="vulnerability database is not fetched"):
        adapter.build_argv(_job((ref,)), "/tmp/trivy.json", "x")


def test_trivy_argv_sends_skips_and_cache_dir(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db_cache = tmp_path / "trivy-db-cache"
    (db_cache / "db").mkdir(parents=True)
    (db_cache / "db" / "trivy.db").write_bytes(b"db")
    monkeypatch.setattr("sentriqon_api.scanning.adapters.trivy_scan.TRIVY_DB_CACHE_DIR", db_cache)
    monkeypatch.setattr(
        "sentriqon_api.scanning.adapters.trivy_scan.toolchain_status",
        lambda pid: ("/usr/bin/trivy", "0.58.0"),
    )
    data = _zip({"src/app.py": "x = 1\n"})
    artifact = _ref(tmp_path, "source", "source.zip", data)
    adapter = TrivyAdapter()
    argv = adapter.build_argv(_job((artifact,)), "/tmp/trivy.json", str(db_cache))
    assert argv[1] == "fs"
    assert "--cache-dir" in argv
    assert argv[argv.index("--cache-dir") + 1] == str(db_cache)
    assert "--skip-db-update" in argv
    assert "--skip-check-update" in argv
    assert "--offline-scan" in argv
    assert "--skip-version-check" not in argv
    assert "--disable-telemetry" not in argv
    assert artifact.path in argv


def test_remove_tree_deletes_nested_mode_000_folder(tmp_path: Path) -> None:
    """Cleanup must enter a mode-000 folder the first listing cannot see."""
    root = tmp_path / "run"
    blocked = root / "work" / "work"
    blocked.mkdir(parents=True)
    (blocked / "leaf.txt").write_text("x\n", encoding="utf-8")
    blocked.chmod(0o000)
    (root / "work").chmod(0o000)
    _remove_tree(root)
    assert not root.exists()


def test_remove_tree_unlinks_link_without_chmodding_target(tmp_path: Path) -> None:
    """A link in the tree goes; the host file it points to keeps its mode."""
    target = tmp_path / "host.txt"
    target.write_text("host\n", encoding="utf-8")
    target.chmod(0o644)
    root = tmp_path / "run"
    root.mkdir()
    (root / "link").symlink_to(target)
    _remove_tree(root)
    assert not root.exists()
    assert target.read_text(encoding="utf-8") == "host\n"
    assert target.stat().st_mode & 0o777 == 0o644


def test_trivy_execute_refuses_and_cleans_up_when_guard_read_fails(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A failed guard read refuses the result; cleanup still runs."""
    db_cache = tmp_path / "trivy-db-cache"
    (db_cache / "db").mkdir(parents=True)
    (db_cache / "db" / "trivy.db").write_bytes(b"db")
    monkeypatch.setattr("sentriqon_api.scanning.adapters.trivy_scan.TRIVY_DB_CACHE_DIR", db_cache)
    monkeypatch.setattr(
        "sentriqon_api.scanning.adapters.trivy_scan.toolchain_status",
        lambda pid: ("/usr/bin/trivy", "0.58.0"),
    )
    calls = {"n": 0}

    def flaky_state(_cache_dir: Path) -> tuple[int, int]:
        calls["n"] += 1
        if calls["n"] == 1:
            return (2, 123)  # the before value
        raise OSError("guard read failed")

    monkeypatch.setattr("sentriqon_api.scanning.adapters.trivy_scan._cache_state", flaky_state)
    data = _zip({"src/app.py": "x = 1\n"})
    artifact = _ref(tmp_path, "source", "source.zip", data)
    work_parent = db_cache.parent / "trivy-work"
    with pytest.raises(RuntimeError, match="modified the host vulnerability database"):
        TrivyAdapter().execute(_job((artifact,)), _guard())
    assert not work_parent.exists() or not any(work_parent.iterdir())


def test_tool_report_parsers() -> None:
    trivy = parse_trivy_report(
        {
            "Results": [
                {
                    "Target": "app",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2024-0001",
                            "PkgName": "requests",
                            "Severity": "HIGH",
                            "InstalledVersion": "2.0",
                            "FixedVersion": "2.1",
                        }
                    ],
                }
            ]
        }
    )
    assert trivy[0].category == "dependency_vulnerability"
    assert trivy[0].severity == "high"

    checkov = parse_checkov_report(
        {
            "results": {
                "failed_checks": [
                    {
                        "check_id": "CKV_AWS_1",
                        "check_name": "public bucket",
                        "severity": "HIGH",
                        "resource": "aws_s3_bucket.b",
                        "file_path": "infra/main.tf",
                    }
                ]
            }
        }
    )
    assert checkov[0].category == "iac_misconfiguration"


def test_checkov_report_reader_accepts_nested_results_file(tmp_path: Path) -> None:
    """Real Checkov writes results under the output path directory."""
    from sentriqon_api.scanning.adapters.checkov_scan import _read_checkov_report

    report_path = tmp_path / "checkov.json"
    nested_dir = tmp_path / "checkov.json"
    nested_dir.mkdir(exist_ok=True)
    (nested_dir / "results_json.json").write_text('{"results": {"failed_checks": []}}')
    text = _read_checkov_report(tmp_path, report_path)
    assert json.loads(text) == {"results": {"failed_checks": []}}

    (nested_dir / "results_json.json").unlink()
    nested_dir.rmdir()
    report_path.write_text('{"results": {"failed_checks": []}}')
    text = _read_checkov_report(tmp_path, report_path)
    assert json.loads(text) == {"results": {"failed_checks": []}}

    semgrep = parse_semgrep_report(
        {
            "results": [
                {
                    "check_id": "python.lang.security.audit.subprocess",
                    "path": "src/app.py",
                    "start": {"line": 4},
                    "extra": {"severity": "ERROR", "message": "unsafe shell"},
                }
            ]
        }
    )
    assert semgrep[0].category == "source_code_pattern"
    assert semgrep[0].severity == "high"
