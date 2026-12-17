"""Secret resolver and retention (ADR-0018)."""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from sentriqon_api.db.models import Artifact, Tenant
from sentriqon_api.errors import PolicyViolation
from sentriqon_api.security.secrets import (
    SecretResolutionError,
    resolve_secret,
)
from sentriqon_api.services import artifacts, inventory, retention


def test_ingest_sets_retention_expiry_from_tenant_setting(
    session: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SENTRIQON_ARTIFACT_DIR", str(tmp_path))
    tenant = Tenant(name="RI", slug="ret-ingest", evidence_retention_days=14)
    session.add(tenant)
    session.flush()
    stored = artifacts.ingest_artifact(
        session, tenant_id=tenant.id, filename="demo.apk", data=_apk_bytes()
    )
    assert stored.artifact.retention_expires_at is not None
    assert stored.artifact.created_at is not None
    delta = stored.artifact.retention_expires_at - stored.artifact.created_at
    assert delta.days == 14


def _apk_bytes() -> bytes:
    import io
    import zipfile

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("AndroidManifest.xml", "<manifest/>")
    return buffer.getvalue()


def test_env_secret_resolves(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SQ_TEST_TOKEN", "s3cr3t-value")
    resolved = resolve_secret("env://SQ_TEST_TOKEN", header_name="X-Api-Key")
    assert resolved.name == "SQ_TEST_TOKEN"
    assert resolved.value == "s3cr3t-value"
    assert resolved.header_name == "X-Api-Key"


def test_missing_env_secret_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SQ_MISSING_XYZ", raising=False)
    with pytest.raises(SecretResolutionError):
        resolve_secret("env://SQ_MISSING_XYZ")


def test_literal_ref_is_refused() -> None:
    with pytest.raises(SecretResolutionError):
        resolve_secret("Bearer literal-token")


def test_unsupported_scheme_is_refused_at_resolve_and_create(session: Session) -> None:
    with pytest.raises(SecretResolutionError):
        resolve_secret("aws-sm://secret/path")
    from sentriqon_api.services.targets import register_target

    target = register_target(
        session, tenant_id=_tenant_id(session), kind="web", value="https://x.test"
    )
    with pytest.raises(PolicyViolation) as exc:
        inventory.create_auth_profile(
            session,
            tenant_id=target.tenant_id,
            target_id=target.id,
            name="svc",
            secret_ref="aws-sm://x",  # noqa: S106 - a reference, not a literal secret
        )
    assert exc.value.code == "secret_ref_unsupported_scheme"


def _tenant_id(session: Session) -> str:
    tenant = Tenant(name="T", slug="sec-ret-test")
    session.add(tenant)
    session.flush()
    return tenant.id


def test_retention_expiry_and_purge(
    session: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SENTRIQON_ARTIFACT_DIR", str(tmp_path))
    tenant = Tenant(name="R", slug="ret-test", evidence_retention_days=30)
    session.add(tenant)
    session.flush()
    created = datetime(2026, 1, 1, tzinfo=UTC)
    expiry = retention.retention_expiry_for(session, tenant_id=tenant.id, created_at=created)
    assert expiry == created + timedelta(days=30)

    # Write a fake artifact file and row, already expired.
    rel = Path(tenant.id) / "deadbeef.bin"
    full = tmp_path / rel
    full.parent.mkdir(parents=True, exist_ok=True)
    full.write_bytes(b"old-bytes")
    row = Artifact(
        tenant_id=tenant.id,
        filename="old.bin",
        kind="source",
        media_type="application/zip",
        sha256="deadbeef",
        size_bytes=9,
        storage_path=str(rel),
        status="stored",
        retention_expires_at=created + timedelta(days=30),
    )
    session.add(row)
    session.flush()

    now = created + timedelta(days=31)
    purged = retention.purge_expired_artifacts(session, tenant_id=tenant.id, actor="admin", now=now)
    assert purged == 1
    assert row.status == "purged"
    assert not full.exists()
    # Idempotent: a second run purges nothing.
    assert (
        retention.purge_expired_artifacts(session, tenant_id=tenant.id, actor="admin", now=now) == 0
    )


def test_default_retention_is_365_days_and_clear_is_refused(session: Session) -> None:
    tenant = Tenant(name="K", slug="keep-test")
    session.add(tenant)
    session.flush()
    created = datetime(2026, 1, 1, tzinfo=UTC)
    expiry = retention.retention_expiry_for(session, tenant_id=tenant.id, created_at=created)
    assert expiry == created + timedelta(days=365)
    with pytest.raises(PolicyViolation) as exc:
        retention.set_retention_days(session, tenant_id=tenant.id, actor="a", days=0)
    assert exc.value.code == "invalid_retention"
    with pytest.raises(PolicyViolation) as cleared:
        retention.set_retention_days(
            session,
            tenant_id=tenant.id,
            actor="a",
            days=None,  # type: ignore[arg-type]
        )
    assert cleared.value.code == "invalid_retention"
    with pytest.raises(PolicyViolation):
        retention.set_retention_days(session, tenant_id=tenant.id, actor="a", days=3651)


def test_os_environ_untouched_by_other_tests() -> None:
    # Guard: resolver reads os.environ but must not write to it.
    before = dict(os.environ)
    try:
        resolve_secret("env://PATH")
    except SecretResolutionError:
        pass
    assert dict(os.environ) == before
