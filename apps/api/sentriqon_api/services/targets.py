"""Target registry and ownership verification (spec §8.1)."""

from __future__ import annotations

import hmac
import secrets
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentriqon_api.db.base import as_utc, utcnow
from sentriqon_api.db.models import Target
from sentriqon_api.errors import NotFound, PolicyViolation


def register_target(session: Session, *, tenant_id: str, kind: str, value: str) -> Target:
    target = Target(
        tenant_id=tenant_id,
        kind=kind,
        value=value,
        verification_status="pending",
        verification_token=secrets.token_urlsafe(24),
    )
    session.add(target)
    session.flush()
    return target


def get_target(session: Session, *, tenant_id: str, target_id: str) -> Target:
    target = session.scalar(
        select(Target).where(Target.id == target_id, Target.tenant_id == tenant_id)
    )
    if target is None:
        raise NotFound("target not found")
    return target


def list_targets(session: Session, *, tenant_id: str) -> list[Target]:
    return list(
        session.scalars(
            select(Target).where(Target.tenant_id == tenant_id).order_by(Target.created_at)
        )
    )


def verify_target(
    session: Session, *, tenant_id: str, target_id: str, observed_token: str
) -> Target:
    """Complete an ownership challenge.

    Phase 1 compares a challenge token supplied out-of-band (the DNS TXT / HTTP
    meta-token check is the transport for that token). Ownership is necessary
    but not sufficient: a scan also needs scope and an authorization record.
    """
    target = get_target(session, tenant_id=tenant_id, target_id=target_id)
    if not hmac.compare_digest(observed_token, target.verification_token):
        raise PolicyViolation(
            "ownership_verification_failed",
            "the supplied challenge token does not match",
            status_code=400,
        )
    target.verification_status = "verified"
    target.verified_at = utcnow()
    session.flush()
    return target


def _target_host(value: str) -> str:
    if "://" in value:
        try:
            host = urlsplit(value).hostname
        except ValueError:
            host = None
        if host:
            return host.lower().rstrip(".")
    return value.split("/", 1)[0].lower().rstrip(".")


def verification_instructions(target: Target) -> dict[str, str | None]:
    """Out-of-band proof the owner can publish for this target."""
    host = _target_host(target.value)
    token = target.verification_token
    return {
        "target_id": target.id,
        "token": token,
        "dns_txt_name": f"_sentriqon-verify.{host}",
        "dns_txt_value": f"sentriqon-verification={token}",
        "http_file_path": "/.well-known/sentriqon-verification.txt",
        "http_file_content": token,
        "http_meta_tag": f'<meta name="sentriqon-verification" content="{token}">',
        "verified_at": as_utc(target.verified_at).isoformat() if target.verified_at else None,
    }


def restart_verification(session: Session, *, tenant_id: str, target_id: str) -> Target:
    """Re-open ownership verification and issue a fresh token."""
    target = get_target(session, tenant_id=tenant_id, target_id=target_id)
    target.verification_status = "pending"
    target.verified_at = None
    target.verification_token = secrets.token_urlsafe(24)
    session.flush()
    return target
