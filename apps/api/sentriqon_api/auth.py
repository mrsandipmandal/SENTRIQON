"""Request identity: API-key authentication and role checks.

Phase 1 authenticates machine/MCP clients with tenant-scoped API keys. OIDC
user login is a later increment (docs/adr/0003-phase1-auth-and-storage.md).
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from sentriqon_api.db.models import ApiCredential
from sentriqon_api.db.session import set_api_key_lookup
from sentriqon_api.errors import PolicyViolation
from sentriqon_api.security.keys import parse_api_key, verify_api_key

# Roles from spec §3.1.
PLATFORM_OWNER = "platform_owner"
TENANT_ADMIN = "tenant_admin"
SECURITY_LEAD = "security_lead"
SECURITY_ANALYST = "security_analyst"
DEVELOPER = "developer"
CLIENT_VIEWER = "client_viewer"
AUDITOR = "auditor"

ALL_ROLES = frozenset(
    {
        PLATFORM_OWNER,
        TENANT_ADMIN,
        SECURITY_LEAD,
        SECURITY_ANALYST,
        DEVELOPER,
        CLIENT_VIEWER,
        AUDITOR,
    }
)


@dataclass(frozen=True)
class Principal:
    """Authenticated caller, always bound to exactly one tenant."""

    tenant_id: str
    user_id: str | None
    role: str
    credential_id: str

    @property
    def actor(self) -> str:
        return self.user_id or self.credential_id


def get_session(request: Request) -> Iterator[Session]:
    """Yield a request-scoped database session from the app's factory."""
    factory = request.app.state.session_factory
    session: Session = factory()
    try:
        yield session
    finally:
        session.close()


def get_principal(request: Request, session: Session = Depends(get_session)) -> Principal:
    """Resolve the API key in ``X-API-Key`` to a tenant-scoped principal."""
    presented = request.headers.get("X-API-Key")
    if not presented:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="missing API key",
            headers={"WWW-Authenticate": "ApiKey"},
        )
    parsed = parse_api_key(presented)
    if parsed is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid API key")
    lookup, _ = parsed
    # PostgreSQL RLS (migration c4f1a2b3d4e5): bind the lookup id before
    # reading api_credentials. The policy exposes only that lookup row.
    set_api_key_lookup(session, lookup)
    credential = session.scalar(select(ApiCredential).where(ApiCredential.lookup_id == lookup))
    if credential is None or credential.revoked_at is not None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid API key")
    if not verify_api_key(presented, credential.salt_hex, credential.key_hash_hex):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid API key")
    return Principal(
        tenant_id=credential.tenant_id,
        user_id=credential.user_id,
        role=credential.role,
        credential_id=credential.id,
    )


def authenticated_session(
    request: Request, principal: Principal = Depends(get_principal)
) -> Iterator[Session]:
    """Yield a session already bound to the caller's tenant (ADR-0021).

    ``get_principal`` needs its own lookup session (the tenant is not
    known until the credential row is read). This dependency opens the
    request session and sets ``app.current_tenant`` on it at once, so
    service queries on PostgreSQL run under RLS for that tenant from
    the first statement. Order matters: FastAPI resolves ``principal``
    before this body runs.
    """
    factory = request.app.state.session_factory
    session: Session = factory()
    try:
        from sentriqon_api.db.session import set_tenant  # noqa: PLC0415 - avoid import cycle at module load

        set_tenant(session, principal.tenant_id)
        yield session
    finally:
        session.close()


def require_roles(*roles: str) -> Callable[..., Principal]:
    """Dependency factory enforcing that the caller has one of ``roles``."""

    def dependency(principal: Principal = Depends(get_principal)) -> Principal:
        if principal.role not in roles:
            raise PolicyViolation(
                "insufficient_role",
                f"requires one of: {', '.join(sorted(roles))}",
                status_code=403,
            )
        return principal

    return dependency
