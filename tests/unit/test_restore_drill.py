"""Repeatable PostgreSQL restore drill helpers (scripts/restore_drill.py)."""

from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.orm import Session

from sentriqon_api.db.migrate import upgrade_head
from sentriqon_api.db.models import Artifact, Tenant
from sentriqon_api.db.session import make_engine, make_session_factory

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "restore_drill.py"


def _load_script() -> Any:
    spec = importlib.util.spec_from_file_location("sentriqon_restore_drill", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_libpq_url_strips_sqlalchemy_driver() -> None:
    module = _load_script()
    assert (
        module.libpq_url("postgresql+psycopg://user@127.0.0.1:55432/db")
        == "postgresql://user@127.0.0.1:55432/db"
    )
    with pytest.raises(ValueError):
        module.libpq_url("sqlite:///local.db")


def test_digest_and_artifact_check_on_sqlite(tmp_path: Path) -> None:
    module = _load_script()
    database = tmp_path / "drill.db"
    url = f"sqlite:///{database}"
    upgrade_head(url)
    engine = make_engine(url)
    factory = make_session_factory(engine)
    content = b"artifact-bytes"
    sha = hashlib.sha256(content).hexdigest()
    with factory() as session:
        assert isinstance(session, Session)
        tenant = Tenant(name="Acme", slug="acme-drill")
        session.add(tenant)
        session.flush()
        relative = f"{tenant.id}/a.bin"
        session.add(
            Artifact(
                tenant_id=tenant.id,
                filename="a.bin",
                kind="generic",
                media_type="application/octet-stream",
                sha256=sha,
                size_bytes=len(content),
                storage_path=relative,
            )
        )
        session.commit()
        tenant_id = tenant.id
    engine.dispose()

    kinds, counts = module.database_digest(url)
    assert counts["tenants"] == 1 and counts["artifacts"] == 1
    again, _ = module.database_digest(url)
    assert kinds == again

    artifact_dir = tmp_path / "artifacts"
    (artifact_dir / tenant_id).mkdir(parents=True)
    (artifact_dir / tenant_id / "a.bin").write_bytes(content)
    rows = module.artifact_rows(url)
    ok, checked, mismatches = module.check_artifacts(artifact_dir, rows)
    assert ok and checked == 1 and mismatches == []

    (artifact_dir / tenant_id / "a.bin").write_bytes(b"tampered")
    ok, _, mismatches = module.check_artifacts(artifact_dir, rows)
    assert not ok and mismatches and "sha256 mismatch" in mismatches[0]
