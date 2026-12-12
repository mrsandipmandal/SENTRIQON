"""API/WebSocket inventory ingest and auth-profile references (spec §5.2, §5.3)."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentriqon_api.db.models import AuthProfile, TargetAsset
from sentriqon_api.errors import NotFound, PolicyViolation
from sentriqon_api.scanning.api_inventory import (
    INVENTORY_KINDS,
    InventoryDocumentError,
    InventoryOperation,
    detect_kind,
    parse_document,
)
from sentriqon_api.scanning.ws_contract import WebSocketContractError, parse_contract
from sentriqon_api.security.secrets import SUPPORTED_SCHEMES
from sentriqon_api.services.targets import get_target

WS_CONTRACT_KIND = "websocket_contract"


def ingest_document(
    session: Session,
    *,
    tenant_id: str,
    target_id: str,
    text: str,
    kind: str | None = None,
    source_name: str = "",
) -> list[TargetAsset]:
    """Parse a customer-supplied contract and persist its operations.

    Parsing is synchronous control-plane work, size-limited, and never touches
    the network: the document is the customer's own description of their API.
    """
    get_target(session, tenant_id=tenant_id, target_id=target_id)
    try:
        resolved_kind = kind or detect_kind(text)
        result = parse_document(resolved_kind, text, source_name=source_name)
    except InventoryDocumentError as exc:
        raise PolicyViolation("invalid_inventory", str(exc), status_code=422) from exc
    if resolved_kind not in INVENTORY_KINDS:
        raise PolicyViolation(
            "invalid_inventory", f"unsupported kind: {resolved_kind}", status_code=422
        )

    existing = {
        asset.name: asset
        for asset in session.scalars(
            select(TargetAsset).where(
                TargetAsset.tenant_id == tenant_id,
                TargetAsset.target_id == target_id,
                TargetAsset.kind == resolved_kind,
            )
        )
    }
    assets: list[TargetAsset] = []
    for operation in result.operations:
        asset = existing.get(operation.name)
        if asset is None:
            asset = TargetAsset(
                tenant_id=tenant_id,
                target_id=target_id,
                kind=resolved_kind,
                name=operation.name,
                auth_required=operation.auth_required,
                detail=dict(operation.detail),
                source=result.source_name,
            )
            session.add(asset)
        else:
            asset.auth_required = operation.auth_required
            asset.detail = dict(operation.detail)
            asset.source = result.source_name
        session.flush()
        assets.append(asset)
    return assets


def store_ws_contract(
    session: Session,
    *,
    tenant_id: str,
    target_id: str,
    contract: dict[str, Any],
    source_name: str = "",
) -> TargetAsset:
    """Persist a documented WebSocket message contract (validated first)."""
    get_target(session, tenant_id=tenant_id, target_id=target_id)
    try:
        parsed = parse_contract(contract)
    except WebSocketContractError as exc:
        raise PolicyViolation("invalid_ws_contract", str(exc), status_code=422) from exc

    name = parsed.url
    asset = session.scalar(
        select(TargetAsset).where(
            TargetAsset.tenant_id == tenant_id,
            TargetAsset.target_id == target_id,
            TargetAsset.kind == WS_CONTRACT_KIND,
            TargetAsset.name == name,
        )
    )
    if asset is None:
        asset = TargetAsset(
            tenant_id=tenant_id,
            target_id=target_id,
            kind=WS_CONTRACT_KIND,
            name=name,
            auth_required=parsed.require_auth,
            source=source_name,
        )
        session.add(asset)
    asset.auth_required = parsed.require_auth
    asset.detail = dict(contract)
    asset.source = source_name
    session.flush()
    return asset


def list_assets(
    session: Session, *, tenant_id: str, target_id: str, kind: str | None = None
) -> list[TargetAsset]:
    get_target(session, tenant_id=tenant_id, target_id=target_id)
    stmt = select(TargetAsset).where(
        TargetAsset.tenant_id == tenant_id, TargetAsset.target_id == target_id
    )
    if kind:
        stmt = stmt.where(TargetAsset.kind == kind)
    return list(session.scalars(stmt.order_by(TargetAsset.kind, TargetAsset.name)))


def operations_for_target(
    session: Session, *, tenant_id: str, target_id: str
) -> list[InventoryOperation]:
    """Inventory operations in the shape adapters consume."""
    return [
        InventoryOperation(
            kind=asset.kind,
            name=asset.name,
            auth_required=asset.auth_required,
            detail=dict(asset.detail),
        )
        for asset in list_assets(session, tenant_id=tenant_id, target_id=target_id)
        if asset.kind in INVENTORY_KINDS
    ]


def ws_contract_for_target(
    session: Session, *, tenant_id: str, target_id: str
) -> dict[str, Any] | None:
    asset = session.scalar(
        select(TargetAsset).where(
            TargetAsset.tenant_id == tenant_id,
            TargetAsset.target_id == target_id,
            TargetAsset.kind == WS_CONTRACT_KIND,
        )
    )
    return dict(asset.detail) if asset is not None else None


def create_auth_profile(
    session: Session,
    *,
    tenant_id: str,
    target_id: str,
    name: str,
    secret_ref: str,
    header_name: str = "Authorization",
) -> AuthProfile:
    """Register a credential *reference*; plaintext secrets are refused.
    A literal credential (no ``://``) is refused with 422. Two reference
    schemes are accepted by the resolver in ``security/secrets.py``:
    ``env://VAR_NAME`` and ``vault://path#field``. Other schemes are
    refused here too, so creating a profile that no worker can resolve
    fails early instead of at scan time.
    """
    get_target(session, tenant_id=tenant_id, target_id=target_id)
    if "://" not in secret_ref:
        raise PolicyViolation(
            "secret_ref_required",
            "auth profiles must reference a secret manager (e.g. vault://path#field), "
            "never a literal credential",
            status_code=422,
        )
    scheme = secret_ref.split("://", 1)[0].lower()
    if scheme not in SUPPORTED_SCHEMES:
        raise PolicyViolation(
            "secret_ref_unsupported_scheme",
            f"unsupported secret reference scheme {scheme!r}; "
            f"supported: {', '.join(SUPPORTED_SCHEMES)}",
            status_code=422,
        )
    profile = AuthProfile(
        tenant_id=tenant_id,
        target_id=target_id,
        name=name,
        header_name=header_name,
        secret_ref=secret_ref,
    )
    session.add(profile)
    session.flush()
    return profile


def get_auth_profile(session: Session, *, tenant_id: str, profile_id: str) -> AuthProfile:
    profile = session.scalar(
        select(AuthProfile).where(AuthProfile.id == profile_id, AuthProfile.tenant_id == tenant_id)
    )
    if profile is None:
        raise NotFound("auth profile not found")
    return profile
