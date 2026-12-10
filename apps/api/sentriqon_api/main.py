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
from sentriqon_api.db.base import Base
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
) -> FastAPI:
    """Build the API. Tests inject an in-memory session factory."""
    settings = load_settings()
    engine = None
    if session_factory is None:
        engine = make_engine(database_url or settings.database_url)
        Base.metadata.create_all(engine)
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


app = create_app()
