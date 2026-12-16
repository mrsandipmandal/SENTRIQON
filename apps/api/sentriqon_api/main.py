"""Application factory."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session, sessionmaker

from sentriqon_api import __version__
from sentriqon_api.api.v1.router import router as v1_router
from sentriqon_api.config import load_settings
from sentriqon_api.db.migrate import upgrade_head
from sentriqon_api.db.session import make_engine, make_session_factory
from sentriqon_api.errors import NotFound, PolicyViolation


def _problem(status: int, code: str, detail: str) -> JSONResponse:
    return JSONResponse(
        status_code=status,
        media_type="application/problem+json",
        content={
            "type": "about:blank",
            "title": code,
            "status": status,
            "code": code,
            "detail": detail,
        },
    )


def create_app(
    *,
    database_url: str | None = None,
    session_factory: sessionmaker[Session] | None = None,
    run_migrations: bool = True,
) -> FastAPI:
    """Build the API. Tests inject an in-memory session factory.

    With no injected factory the app migrates its own database to head
    (``run_migrations``) and builds an engine. ``run_migrations=False``
    is for import-time construction only (see the module-level ``app``
    below): it never falls back to ``create_all``.
    """
    settings = load_settings()
    engine = None
    if session_factory is None:
        # Schema comes only from Alembic migrations (ADR-0021). A fresh
        # database reaches the current schema through ``upgrade head``
        # here; there is no create_all fallback.
        database_url = database_url or settings.database_url
        if run_migrations:
            upgrade_head(database_url)
        engine = make_engine(database_url)
        session_factory = make_session_factory(engine)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield

    app = FastAPI(title="Sentriqon API", version=__version__, lifespan=lifespan)
    app.state.engine = engine
    app.state.session_factory = session_factory

    app.include_router(v1_router)

    @app.exception_handler(PolicyViolation)
    async def _policy_handler(_: Request, exc: PolicyViolation) -> JSONResponse:
        return _problem(exc.status_code, exc.code, exc.detail)

    @app.exception_handler(NotFound)
    async def _not_found_handler(_: Request, exc: NotFound) -> JSONResponse:
        return _problem(exc.status_code, "not_found", exc.detail)

    @app.get("/healthz", tags=["ops"])
    def healthz() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    return app


app = create_app(run_migrations=False)
