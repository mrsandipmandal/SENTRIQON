"""Lab proof: one binary adapter, end to end, with a fake pinned binary.

No real tool is installed. A small script on ``PATH`` stands in for
``trivy`` version 0.58.0: it answers the fixed version call and writes a
fixed Trivy JSON report when the worker runs the fixed scan argv. The flow
goes through the normal gate and worker revalidation, on a lab artifact
only. No live target is touched.
"""

from __future__ import annotations

import io
import json
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sentriqon_api.config import load_settings
from sentriqon_api.db.models import Finding, FindingEvidence, Tenant, ToolRun
from sentriqon_api.scanning import sandbox
from sentriqon_api.scanning.adapters.trivy_scan import TrivyAdapter, _overlay_dirs
from sentriqon_api.scanning.sandbox import (
    MemoryCapUnavailable,
    WorkspaceLimitExceeded,
    build_sandbox_argv,
    run_sandboxed,
    sandbox_available,
)
from sentriqon_api.scanning.worker import run_scan
from sentriqon_api.services import approvals, scopes, targets
from sentriqon_api.services import artifacts as artifacts_service
from sentriqon_api.services.scans import start_scan
from sentriqon_api.services.scopes import attach_authorization


def _future(days: int = 7) -> datetime:
    return datetime.now(UTC) + timedelta(days=days)


def _fake_trivy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Fake ``trivy`` 0.58.0: version call plus one fixed JSON report."""
    report = {
        "Results": [
            {
                "Target": "app/requirements.txt",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2026-12345",
                        "PkgName": "lab-lib",
                        "InstalledVersion": "1.0.0",
                        "FixedVersion": "1.0.1",
                        "Severity": "HIGH",
                    }
                ],
            }
        ]
    }
    script = tmp_path / "trivy"
    script.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "--version" ]; then\n'
        '  echo "Version: 0.58.0"\n'
        "  exit 0\n"
        "fi\n"
        "out=''\n"
        "prev=''\n"
        'for a in "$@"; do\n'
        '  if [ "$prev" = "--output" ]; then out="$a"; fi\n'
        '  if [ "$prev" = "--cache-dir" ]; then cache="$a"; fi\n'
        '  prev="$a"\n'
        "done\n"
        'cat "$cache/db/trivy.db" >/dev/null && echo DB_SEEN\n'
        f"cat > \"$out\" <<'JSON'\n{json.dumps(report)}\nJSON\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    db_cache = tmp_path / "trivy-db-cache"
    (db_cache / "db").mkdir(parents=True)
    (db_cache / "db" / "trivy.db").write_bytes(b"db")
    monkeypatch.setattr("sentriqon_api.scanning.adapters.trivy_scan.TRIVY_DB_CACHE_DIR", db_cache)
    return script


def _source_zip() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("app/requirements.txt", "lab-lib==1.0.0\n")
    return buffer.getvalue()


def test_fake_pinned_trivy_runs_end_to_end_in_lab(
    session_factory: sessionmaker[Session],
    admin: tuple[Tenant, str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("SENTRIQON_ARTIFACT_DIR", str(tmp_path / "artifacts"))
    if hasattr(load_settings, "cache_clear"):
        load_settings.cache_clear()  # type: ignore[attr-defined]
    binary = _fake_trivy(tmp_path, monkeypatch)

    # 1. Health reports the fake pinned binary as available.
    health = TrivyAdapter().health()
    assert health.available is True
    assert health.version == "0.58.0"
    assert health.detail == str(binary)

    tenant, _ = admin
    with session_factory() as session:
        stored = artifacts_service.ingest_artifact(
            session,
            tenant_id=tenant.id,
            filename="lab-source.zip",
            data=_source_zip(),
            declared_kind="source",
        )
        session.commit()
        artifact = stored.artifact
        assert artifact.kind == "source"

        target = targets.register_target(
            session, tenant_id=tenant.id, kind="source", value="lab-source"
        )
        targets.verify_target(
            session,
            tenant_id=tenant.id,
            target_id=target.id,
            observed_token=target.verification_token,
        )
        scope = scopes.create_scope(
            session,
            tenant_id=tenant.id,
            target_id=target.id,
            hosts=["lab.test"],
            url_prefixes=[],
            ports=[],
            environment="lab",
            exclusions=[],
            allowed_test_categories=["supply_chain"],
            max_requests_per_second=1,
            max_concurrency=1,
            max_duration_seconds=300,
            approver_id="lead",
            expires_at=_future(),
        )
        attach_authorization(
            session,
            tenant_id=tenant.id,
            target_id=target.id,
            evidence_ref="lab://engagement",
            expires_at=_future(30),
        )
        plan = approvals.create_plan(
            session,
            tenant_id=tenant.id,
            target_id=target.id,
            scope_id=scope.id,
            profile="artifact_static",
            environment="lab",
            adapter_ids=["trivy"],
            artifact_ids=[artifact.id],
        )
        approval = approvals.approve_plan(
            session,
            tenant_id=tenant.id,
            plan_id=plan.id,
            approver_id="lead",
            expires_at=_future(),
        )
        scan, _ = start_scan(
            session,
            tenant_id=tenant.id,
            plan_id=plan.id,
            approval_id=approval.id,
            idempotency_key="fake-trivy-lab-1",
            actor="analyst",
        )
        session.commit()

        # 2. The worker runs the fake binary through the normal gate.
        result = run_scan(session, tenant_id=tenant.id, scan_id=scan.id)
        session.commit()

        assert result.status == "completed"
        run = session.scalar(select(ToolRun).where(ToolRun.scan_id == scan.id))
        assert run is not None
        assert run.plugin_id == "trivy"
        assert run.status == "completed"
        assert run.finding_count == 1

        # 3. The finding is stored with evidence.
        findings = list(session.scalars(select(Finding).where(Finding.scan_id == scan.id)))
        assert len(findings) == 1
        finding = findings[0]
        assert finding.category == "dependency_vulnerability"
        assert finding.severity == "high"
        assert "CVE-2026-12345" in finding.title
        evidence = list(
            session.scalars(select(FindingEvidence).where(FindingEvidence.finding_id == finding.id))
        )
        assert len(evidence) == 1
        assert "CVE-2026-12345" in evidence[0].excerpt


def test_sandbox_blocks_host_secret_sibling_and_network(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Only the one input file binds; siblings, host secrets, network denied."""
    if not sandbox_available():
        pytest.skip("bwrap not available on this host")
    tool_dir = tmp_path / "tools"
    tool_dir.mkdir()
    work_dir = tmp_path / "work"
    work_dir.mkdir()
    secret = tmp_path / "secret.txt"
    secret.write_text("do-not-share\n", encoding="utf-8")
    # Input file and a sibling file share one directory. Only the input
    # file binds, so the sibling secret in the same folder stays hidden.
    input_dir = tmp_path / "tenant"
    input_dir.mkdir()
    input_file = input_dir / "input.txt"
    input_file.write_text("lab input\n", encoding="utf-8")
    sibling = input_dir / "sibling-secret.txt"
    sibling.write_text("sibling-secret\n", encoding="utf-8")
    script = tool_dir / "probe"
    script.write_text(
        "#!/bin/sh\n"
        "cat /input/input.txt\n"
        "cat /work/report.txt\n"
        f"cat {secret} 2>&1 || echo SECRET_DENIED\n"
        "cat /input/sibling-secret.txt 2>&1 || echo SIBLING_DENIED\n"
        f"cat {sibling} 2>&1 || echo SIBLING_PATH_DENIED\n"
        'python3 -c "import socket; socket.setdefaulttimeout(3); '
        "print(socket.gethostbyname('example.com'))\" 2>&1 || echo NET_DENIED\n"
        "echo ran\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    (work_dir / "report.txt").write_text("report ok\n", encoding="utf-8")
    result = run_sandboxed(
        [str(script), str(work_dir / "report.txt"), str(input_file)],
        tool_path=script,
        work_dir=work_dir,
        input_path=input_file,
        timeout=20,
    )
    assert result.sandboxed is True
    assert result.returncode == 0
    assert "lab input" in result.stdout
    assert "report ok" in result.stdout
    assert "do-not-share" not in result.stdout
    assert "SECRET_DENIED" in result.stdout
    # The sibling file name appears in the error line, but its body does not.
    assert "sibling-secret\\nsibling-secret" not in result.stdout
    assert result.stdout.count("sibling-secret") == result.stdout.count("sibling-secret.txt")
    assert "SIBLING_DENIED" in result.stdout
    assert "SIBLING_PATH_DENIED" in result.stdout
    assert "NET_DENIED" in result.stdout


def test_sandbox_memory_limit_kills_hog(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """A tool that grabs far more than the 1 GiB cap is killed, not free."""
    if not sandbox_available():
        pytest.skip("bwrap not available on this host")
    tool_dir = tmp_path / "tools"
    tool_dir.mkdir()
    work_dir = tmp_path / "work"
    work_dir.mkdir()
    script = tool_dir / "hog"
    script.write_text(
        '#!/bin/sh\npython3 -c "x=bytearray(3*1024*1024*1024); print(len(x))"\n',
        encoding="utf-8",
    )
    script.chmod(0o755)
    result = run_sandboxed(
        [str(script)],
        tool_path=script,
        work_dir=work_dir,
        timeout=60,
    )
    # The systemd scope kills the hog (137). A run with no cap would
    # print the full size and exit 0; that path must never happen.
    assert result.returncode != 0


def test_sandbox_refuses_without_systemd_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """No systemd-run means no memory cap, so the run must refuse."""
    if not sandbox_available():
        pytest.skip("bwrap not available on this host")
    tool_dir = tmp_path / "tools"
    tool_dir.mkdir()
    work_dir = tmp_path / "work"
    work_dir.mkdir()
    script = tool_dir / "probe"
    marker = tmp_path / "ran.txt"
    script.write_text(
        f"#!/bin/sh\ntouch {marker}\necho ran\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    monkeypatch.setattr(
        sandbox.shutil, "which", lambda name: None if name == "systemd-run" else "/usr/bin/" + name
    )
    with pytest.raises(MemoryCapUnavailable, match="systemd-run"):
        run_sandboxed(
            [str(script)],
            tool_path=script,
            work_dir=work_dir,
            timeout=20,
        )
    # The tool must not have started at all.
    assert not marker.exists()


def test_sandbox_kills_tool_that_fills_work_during_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A tool that fills /work past the cap is killed while it runs."""
    if not sandbox_available():
        pytest.skip("bwrap not available on this host")
    tool_dir = tmp_path / "tools"
    tool_dir.mkdir()
    work_dir = tmp_path / "work"
    work_dir.mkdir()
    # Keep the test fast and small: shrink both caps for this run only.
    monkeypatch.setattr(sandbox, "WORKSPACE_LIMIT_BYTES", 4 * 1024 * 1024)
    script = tool_dir / "filler"
    script.write_text(
        "#!/bin/sh\n"
        # Fill slowly so the host poll must catch the crossing mid-run,
        # not after a fast write already finished.
        'python3 -c "import time,sys; '
        "f=open('/work/big.bin','wb'); "
        "[(f.write(b'x'*1048576), f.flush(), time.sleep(0.05)) for _ in range(64)]\"\n"
        "echo survived > /work/survived.txt\n"
        "sleep 30\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    with pytest.raises(WorkspaceLimitExceeded, match="500 MiB|exceeds"):
        run_sandboxed(
            [str(script)],
            tool_path=script,
            work_dir=work_dir,
            timeout=60,
        )
    # The kill must land during the run: the tool never gets to write
    # its survival marker, and no sleep process lingers from the run.
    assert not (work_dir / "survived.txt").exists()


def test_sandbox_chatty_tool_does_not_hang_on_output(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Output over one pipe buffer must not hang the run to its timeout."""
    if not sandbox_available():
        pytest.skip("bwrap not available on this host")
    tool_dir = tmp_path / "tools"
    tool_dir.mkdir()
    work_dir = tmp_path / "work"
    work_dir.mkdir()
    script = tool_dir / "chatty"
    script.write_text(
        "#!/bin/sh\n"
        "python3 -c \"import sys; sys.stdout.write('x' * 2000000);"
        ' sys.stdout.flush()"\n'
        "echo chatty-done\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    result = run_sandboxed(
        [str(script)],
        tool_path=script,
        work_dir=work_dir,
        timeout=20,
    )
    assert result.returncode == 0
    assert "chatty-done" in result.stdout
    assert len(result.stdout) > 100000


def test_sandbox_refuses_parent_dir_and_second_tool_path_tokens(tmp_path: Path) -> None:
    """A host path outside the three binds must refuse, not pass through."""
    from sentriqon_api.scanning.contracts import AdapterUnavailable

    if not sandbox_available():
        pytest.skip("bwrap not available on this host")
    tool = tmp_path / "tool"
    tool.write_text("#!/bin/sh\n", encoding="utf-8")
    work_dir = tmp_path / "work"
    work_dir.mkdir()
    input_dir = tmp_path / "tenant"
    input_dir.mkdir()
    input_file = input_dir / "input.txt"
    input_file.write_text("x\n", encoding="utf-8")

    with pytest.raises(AdapterUnavailable, match="parent directory"):
        build_sandbox_argv(
            [str(tool), str(input_dir)],
            tool_path=tool,
            work_dir=work_dir,
            input_path=input_file,
        )
    with pytest.raises(AdapterUnavailable, match="argv\\[0\\]"):
        build_sandbox_argv(
            [str(tool), str(tool)],
            tool_path=tool,
            work_dir=work_dir,
            input_path=input_file,
        )
    # The work directory itself maps to /work, not /work/.
    argv = build_sandbox_argv(
        [str(tool), "--report-dir", str(work_dir)],
        tool_path=tool,
        work_dir=work_dir,
        input_path=input_file,
    )
    assert argv[-1] == "/work"


def test_sandbox_binds_ro_dir_read_only_and_rewrites_token(tmp_path: Path) -> None:
    """The generic ro_dir bind: read-only at /ro/<name>, token rewritten."""
    if not sandbox_available():
        pytest.skip("bwrap not available on this host")
    tool_dir = tmp_path / "tools"
    tool_dir.mkdir()
    work_dir = tmp_path / "work"
    work_dir.mkdir()
    db_cache = tmp_path / "trivy-db-cache"
    (db_cache / "db").mkdir(parents=True)
    (db_cache / "db" / "trivy.db").write_bytes(b"db-bytes")
    script = tool_dir / "probe"
    script.write_text(
        "#!/bin/sh\n"
        "cache=''\n"
        "prev=''\n"
        'for a in "$@"; do\n'
        '  if [ "$prev" = "--cache-dir" ]; then cache="$a"; fi\n'
        '  prev="$a"\n'
        "done\n"
        'echo "CACHE=$cache"\n'
        'cat "$cache/db/trivy.db"\n'
        'echo x > "$cache/db/new" 2>&1 || echo RO_DENIED\n',
        encoding="utf-8",
    )
    script.chmod(0o755)
    result = run_sandboxed(
        [str(script), "--cache-dir", str(db_cache)],
        tool_path=script,
        work_dir=work_dir,
        ro_dir=db_cache,
        timeout=20,
    )
    assert result.sandboxed is True
    assert result.returncode == 0
    assert "CACHE=/ro/trivy-db-cache" in result.stdout
    assert "db-bytes" in result.stdout
    assert "RO_DENIED" in result.stdout
    assert not (db_cache / "db" / "new").exists()


def test_sandbox_overlay_bind_keeps_host_cache_and_rewrites_token(tmp_path: Path) -> None:
    """Overlay bind: token rewrite, writes land in upper, host file unchanged."""
    if not sandbox_available():
        pytest.skip("bwrap not available on this host")
    tool_dir = tmp_path / "tools"
    tool_dir.mkdir()
    work_dir = tmp_path / "work"
    work_dir.mkdir()
    db_cache = tmp_path / "trivy-db-cache"
    (db_cache / "db").mkdir(parents=True)
    db_file = db_cache / "db" / "trivy.db"
    db_file.write_bytes(b"db-bytes")
    before = (db_file.stat().st_size, db_file.stat().st_mtime_ns)
    overlay_parent = tmp_path / "trivy-overlay"
    upper, owork = _overlay_dirs(overlay_parent)
    script = tool_dir / "probe"
    script.write_text(
        "#!/bin/sh\n"
        "cache=''\n"
        "prev=''\n"
        'for a in "$@"; do\n'
        '  if [ "$prev" = "--cache-dir" ]; then cache="$a"; fi\n'
        '  prev="$a"\n'
        "done\n"
        'echo "CACHE=$cache"\n'
        'cat "$cache/db/trivy.db"\n'
        'echo wrote > "$cache/db/new"\n'
        'echo upper > "$cache/db/trivy.db"\n',
        encoding="utf-8",
    )
    script.chmod(0o755)
    result = run_sandboxed(
        [str(script), "--cache-dir", str(db_cache)],
        tool_path=script,
        work_dir=work_dir,
        overlay_dir=db_cache,
        overlay_upper=upper,
        overlay_workdir=owork,
        timeout=20,
    )
    assert result.sandboxed is True
    assert result.returncode == 0
    assert "CACHE=/ro/trivy-db-cache" in result.stdout
    assert "db-bytes" in result.stdout
    assert db_file.read_bytes() == b"db-bytes"
    assert (db_file.stat().st_size, db_file.stat().st_mtime_ns) == before
    assert not (db_cache / "db" / "new").exists()
    assert (upper / "db" / "new").exists()
    assert (upper / "db" / "trivy.db").read_bytes() == b"upper\n"


def test_sandbox_overlay_refuses_upper_inside_work_dir(tmp_path: Path) -> None:
    """Upper under /work would bypass the workspace size watch; refuse it."""
    if not sandbox_available():
        pytest.skip("bwrap not available on this host")
    from sentriqon_api.scanning.contracts import AdapterUnavailable

    tool = tmp_path / "tool"
    tool.write_text("#!/bin/sh\n", encoding="utf-8")
    work_dir = tmp_path / "work"
    work_dir.mkdir()
    upper = work_dir / "upper"
    upper.mkdir()
    owork = tmp_path / "owork"
    owork.mkdir()
    db_cache = tmp_path / "cache"
    db_cache.mkdir()
    with pytest.raises(AdapterUnavailable, match="outside the work dir"):
        build_sandbox_argv(
            [str(tool), "--cache-dir", str(db_cache)],
            tool_path=tool,
            work_dir=work_dir,
            overlay_dir=db_cache,
            overlay_upper=upper,
            overlay_workdir=owork,
        )


def test_sandbox_overlay_refuses_ro_dir_together(tmp_path: Path) -> None:
    """Overlay and ro_dir together must refuse, not pick one silently."""
    if not sandbox_available():
        pytest.skip("bwrap not available on this host")
    from sentriqon_api.scanning.contracts import AdapterUnavailable

    tool = tmp_path / "tool"
    tool.write_text("#!/bin/sh\n", encoding="utf-8")
    work_dir = tmp_path / "work"
    work_dir.mkdir()
    upper = tmp_path / "upper"
    upper.mkdir()
    owork = tmp_path / "owork"
    owork.mkdir()
    db_cache = tmp_path / "cache"
    db_cache.mkdir()
    with pytest.raises(AdapterUnavailable, match="mutually exclusive"):
        build_sandbox_argv(
            [str(tool), "--cache-dir", str(db_cache)],
            tool_path=tool,
            work_dir=work_dir,
            ro_dir=db_cache,
            overlay_dir=db_cache,
            overlay_upper=upper,
            overlay_workdir=owork,
        )


def test_fake_checkov_unpacks_and_reads_nested_report(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Fake checkov: unpack zip, scan dir, read nested results file."""
    if not sandbox_available():
        pytest.skip("bwrap not available on this host")
    from sentriqon_api.scanning.adapters.checkov_scan import CheckovAdapter
    from sentriqon_api.scanning.contracts import ArtifactRef, JobSpec
    from sentriqon_api.scanning.egress import EgressGuard

    tool_dir = tmp_path / "tools"
    tool_dir.mkdir()
    script = tool_dir / "checkov"
    script.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "--version" ]; then echo "3.2.0"; exit 0; fi\n'
        "prev=''\n"
        "outdir=''\n"
        "scan=''\n"
        'for a in "$@"; do\n'
        '  if [ "$prev" = "-d" ]; then scan="$a"; fi\n'
        '  if [ "$prev" = "--output-file-path" ]; then outdir="$a"; fi\n'
        '  prev="$a"\n'
        "done\n"
        'mkdir -p "$outdir"\n'
        "cat > \"$outdir/results_json.json\" <<'JSON'\n"
        '{"results": {"failed_checks": [{"check_id": "CKV_AWS_18", '
        '"check_name": "S3 access logging", '
        '"resource": "aws_s3_bucket.lab", "file_path": "/main.tf"}]}}\n'
        "JSON\n"
        'test -f "$scan/main.tf"\n',
        encoding="utf-8",
    )
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tool_dir}:/usr/bin:/bin")

    source_zip = tmp_path / "lab-source.zip"
    with zipfile.ZipFile(source_zip, "w") as archive:
        archive.writestr(
            "main.tf",
            'resource "aws_s3_bucket" "lab" {\n  bucket = "sentriqon-lab-bucket"\n}\n',
        )

    job = JobSpec(
        scan_id="fake-checkov-1",
        tenant_id="lab",
        target_id="t1",
        profile="artifact_static",
        environment="lab",
        hosts=(),
        url_prefixes=(),
        ports=(),
        allowed_test_categories=("supply_chain",),
        max_requests_per_second=1,
        max_concurrency=1,
        max_duration_seconds=300,
        artifacts=(
            ArtifactRef(
                id="a1",
                kind="source",
                filename="lab-source.zip",
                sha256="x",
                size_bytes=source_zip.stat().st_size,
                media_type="application/zip",
                path=str(source_zip),
            ),
        ),
    )
    guard = EgressGuard(allowed_hosts=frozenset(), url_prefixes=(), allowed_ports=frozenset())
    findings = CheckovAdapter().execute(job, guard)
    assert len(findings) == 1
    assert findings[0].category == "iac_misconfiguration"
    assert findings[0].raw.get("check_id") == "CKV_AWS_18"
