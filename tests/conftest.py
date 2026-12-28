"""Shared test fixtures: isolated in-memory database and HTTP client."""

from __future__ import annotations

import glob
import os
import secrets
import shutil
import socket
import subprocess
import tempfile
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from sentriqon_api.db.base import Base
from sentriqon_api.db.models import Tenant
from sentriqon_api.db.session import make_engine, make_session_factory
from sentriqon_api.main import create_app
from sentriqon_api.services.identity import (
    add_membership,
    bootstrap_admin,
    create_user,
    issue_credential,
)

# --- disposable PostgreSQL for the RLS tests ---------------------------------

_PG_STATE: dict[str, Any] = {}


def _pg_bin_dir() -> Path | None:
    """Find PostgreSQL server binaries (PATH first, then Debian layout)."""
    initdb = shutil.which("initdb")
    if initdb and shutil.which("pg_ctl") and shutil.which("createdb"):
        return Path(initdb).parent
    candidates = sorted(glob.glob("/usr/lib/postgresql/*/bin"), reverse=True)
    for candidate in candidates:
        path = Path(candidate)
        if all((path / tool).is_file() for tool in ("initdb", "pg_ctl", "createdb")):
            return path
    return None


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _stop_test_postgres() -> None:
    state = dict(_PG_STATE)
    _PG_STATE.clear()
    if not state:
        return
    pg_ctl = str(state["pg_ctl"])
    data = str(state["data"])
    try:
        subprocess.run(  # noqa: S603 - fixed local PostgreSQL helper path
            [pg_ctl, "-D", data, "-m", "immediate", "stop"],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=30,
        )
    finally:
        shutil.rmtree(str(state["tmp"]), ignore_errors=True)
        if state.get("set_env"):
            os.environ.pop("SENTRIQON_TEST_POSTGRES_URL", None)


def pytest_configure(config: pytest.Config) -> None:
    """Start a disposable PostgreSQL cluster so RLS tests do not skip."""
    del config
    if os.getenv("SENTRIQON_TEST_POSTGRES_URL"):
        return
    bin_dir = _pg_bin_dir()
    if bin_dir is None:
        return
    tmp = Path(tempfile.mkdtemp(prefix="sentriqon-pg-"))
    data = tmp / "data"
    socket_dir = tmp / "socket"
    socket_dir.mkdir()
    port = _free_port()
    env = dict(os.environ)
    env.setdefault("LC_ALL", "C")
    try:
        subprocess.run(  # noqa: S603 - fixed local PostgreSQL helper path
            [
                str(bin_dir / "initdb"),
                "-D",
                str(data),
                "-A",
                "trust",
                "-U",
                "postgres",
                "--no-locale",
                "--encoding=UTF8",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
            timeout=60,
        )
        subprocess.run(  # noqa: S603 - fixed local PostgreSQL helper path
            [
                str(bin_dir / "pg_ctl"),
                "-D",
                str(data),
                "-l",
                str(tmp / "pg.log"),
                "-o",
                f"-p {port} -h 127.0.0.1 -k {socket_dir}",
                "-w",
                "start",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
            timeout=60,
        )
        subprocess.run(  # noqa: S603 - fixed local PostgreSQL helper path
            [
                str(bin_dir / "createdb"),
                "-h",
                "127.0.0.1",
                "-p",
                str(port),
                "-U",
                "postgres",
                "sentriqon_test",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        shutil.rmtree(tmp, ignore_errors=True)
        return
    _PG_STATE.update(
        {
            "tmp": tmp,
            "data": data,
            "pg_ctl": bin_dir / "pg_ctl",
            "set_env": True,
        }
    )
    os.environ["SENTRIQON_TEST_POSTGRES_URL"] = (
        f"postgresql+psycopg://postgres@127.0.0.1:{port}/sentriqon_test"
    )


def pytest_unconfigure(config: pytest.Config) -> None:
    del config
    _stop_test_postgres()


@pytest.fixture(autouse=True)
def host_tools_dir(monkeypatch: pytest.MonkeyPatch) -> str | None:
    """Clear any host SENTRIQON_TOOLS_DIR; return the host value for opt-in tests."""
    original = os.environ.get("SENTRIQON_TOOLS_DIR")
    monkeypatch.delenv("SENTRIQON_TOOLS_DIR", raising=False)
    return original


@pytest.fixture()
def session_factory() -> Iterator[sessionmaker[Session]]:
    engine = make_engine("sqlite://")
    Base.metadata.create_all(engine)
    factory = make_session_factory(engine)
    try:
        yield factory
    finally:
        engine.dispose()


@pytest.fixture()
def session(session_factory: sessionmaker[Session]) -> Iterator[Session]:
    """A service-layer session sharing the test database with the HTTP client."""
    with session_factory() as db:
        yield db


@pytest.fixture()
def admin(session_factory: sessionmaker[Session]) -> tuple[Tenant, str]:
    with session_factory() as session:
        tenant, key = bootstrap_admin(
            session,
            tenant_name="Acme",
            slug="acme",
            email="admin@acme.test",
            display_name="Acme Admin",
            role="security_lead",
        )
        session.commit()
        return tenant, key


@pytest.fixture()
def client(
    session_factory: sessionmaker[Session], admin: tuple[Tenant, str]
) -> Iterator[TestClient]:
    _, key = admin
    app = create_app(session_factory=session_factory)
    with TestClient(app) as test_client:
        test_client.headers["X-API-Key"] = key
        yield test_client


@pytest.fixture()
def make_key(
    session_factory: sessionmaker[Session],
) -> Callable[[str, str], tuple[str, str]]:
    """Create a user with ``role`` in ``tenant_id`` and return (user_id, api_key)."""

    def _make(tenant_id: str, role: str) -> tuple[str, str]:
        with session_factory() as session:
            suffix = secrets.token_hex(4)
            user = create_user(
                session,
                email=f"{role}-{suffix}@acme.test",
                display_name=f"{role} {suffix}",
            )
            add_membership(session, tenant_id=tenant_id, user_id=user.id, role=role)
            _, api_key = issue_credential(session, tenant_id=tenant_id, user_id=user.id, role=role)
            session.commit()
            return user.id, api_key

    return _make


def auth_headers(api_key: str) -> dict[str, str]:
    return {"X-API-Key": api_key}


def json_body(**kwargs: Any) -> dict[str, Any]:
    return dict(kwargs)
