"""Identity bootstrap and credential issuance."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentriqon_api.db.models import ApiCredential, Membership, Tenant, User
from sentriqon_api.security.keys import generate_api_key


def create_tenant(session: Session, *, name: str, slug: str) -> Tenant:
    existing = session.scalar(select(Tenant).where(Tenant.slug == slug))
    if existing is not None:
        return existing
    tenant = Tenant(name=name, slug=slug)
    session.add(tenant)
    session.flush()
    return tenant


def create_user(session: Session, *, email: str, display_name: str) -> User:
    existing = session.scalar(select(User).where(User.email == email))
    if existing is not None:
        return existing
    user = User(email=email, display_name=display_name)
    session.add(user)
    session.flush()
    return user


def add_membership(session: Session, *, tenant_id: str, user_id: str, role: str) -> Membership:
    membership = Membership(tenant_id=tenant_id, user_id=user_id, role=role)
    session.add(membership)
    session.flush()
    return membership


def issue_credential(
    session: Session, *, tenant_id: str, user_id: str | None, role: str
) -> tuple[ApiCredential, str]:
    """Create an API credential. Returns ``(record, plaintext_key)`` once."""
    plaintext, lookup, salt_hex, hash_hex = generate_api_key()
    credential = ApiCredential(
        tenant_id=tenant_id,
        user_id=user_id,
        role=role,
        lookup_id=lookup,
        salt_hex=salt_hex,
        key_hash_hex=hash_hex,
    )
    session.add(credential)
    session.flush()
    return credential, plaintext


def bootstrap_admin(
    session: Session,
    *,
    tenant_name: str,
    slug: str,
    email: str,
    display_name: str,
    role: str = "tenant_admin",
) -> tuple[Tenant, str]:
    """Create a tenant with one user and credential in ``role``."""
    tenant = create_tenant(session, name=tenant_name, slug=slug)
    user = create_user(session, email=email, display_name=display_name)
    add_membership(session, tenant_id=tenant.id, user_id=user.id, role=role)
    _, plaintext = issue_credential(session, tenant_id=tenant.id, user_id=user.id, role=role)
    return tenant, plaintext
