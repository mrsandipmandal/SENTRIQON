"""Opt-in outbound assignment notification (ADR-0028, spec §25).

Disabled unless the operator sets ``SENTRIQON_NOTIFICATION_WEBHOOK_URL``.
The payload carries only identifiers and the due date: event name, tenant
id, finding id, assignee id, due date and the acting user id. It never
carries finding titles, evidence, secrets or URLs.

A failed delivery never fails the assignment; the caller records an audit
event with the event name and the outcome only (never the webhook URL).
"""

from __future__ import annotations

import json
import urllib.request
from datetime import datetime

from sentriqon_api.config import load_settings

EVENT_FINDING_ASSIGNED = "finding.assigned"
_TIMEOUT_SECONDS = 5.0


def _post_json(url: str, payload: dict[str, object]) -> bool:
    request = urllib.request.Request(  # noqa: S310 - operator-configured URL
        url,
        data=json.dumps(payload, sort_keys=True).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "User-Agent": "sentriqon-notifications",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(  # noqa: S310 - operator-configured URL
            request, timeout=_TIMEOUT_SECONDS
        ) as response:
            return 200 <= int(response.status) < 300
    except Exception:  # noqa: BLE001 - delivery must never break the caller
        return False


def notify_finding_assigned(
    *,
    tenant_id: str,
    finding_id: str,
    assignee_id: str,
    due_at: datetime | None,
    actor: str,
) -> str:
    """Send one finding-assignment event. Returns disabled, sent, or failed."""
    url = load_settings().notification_webhook_url.strip()
    if not url:
        return "disabled"
    payload: dict[str, object] = {
        "event": EVENT_FINDING_ASSIGNED,
        "tenant_id": tenant_id,
        "finding_id": finding_id,
        "assignee_id": assignee_id,
        "due_at": due_at.isoformat() if due_at else None,
        "actor": actor,
    }
    return "sent" if _post_json(url, payload) else "failed"
