"""Secret resolver for auth profiles (spec section 12.1, 12.2).

An AuthProfile stores only a reference like ``vault://path#field`` or
``env://VAR_NAME``. The worker resolves that reference at run time. This
module supports two reference schemes:

- ``env://NAME`` -- value of the environment variable NAME on the worker
  host. Simple, auditable, and usable for lab runs. The variable is chosen
  by the operator, never by the client.
- ``vault://path#field`` -- Vault KV v2 lookup via the HashiCorp HTTP API,
  when ``VAULT_ADDR`` and ``VAULT_TOKEN`` are set on the worker.

Refusals are deliberate:

- A reference with no ``://`` is refused (a literal credential).
- An unlisted scheme is refused. Adding another store is a separate
  reviewed change, not a silent extension.
- A missing environment variable, a Vault error, or an empty value is
  refused with ``SecretResolutionError``. The scan then records a failed
  run; it never continues unauthenticated.

The resolved secret is returned as a plain ``str`` for the single run that
asked. Callers must not log it, store it, or put it in an audit detail.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass

SUPPORTED_SCHEMES = ("env", "vault")


class SecretResolutionError(RuntimeError):
    """The secret reference cannot be resolved on this worker."""


@dataclass(frozen=True)
class ResolvedSecret:
    """One resolved credential. ``value`` is sensitive; handle with care."""

    header_name: str
    name: str
    value: str


def _env_value(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        raise SecretResolutionError(f"environment variable {name} is not set or is empty")
    return value


def _vault_value(path: str, field: str | None) -> str:
    addr = os.environ.get("VAULT_ADDR", "").rstrip("/")
    token = os.environ.get("VAULT_TOKEN", "")
    if not addr or not token:
        raise SecretResolutionError("VAULT_ADDR and VAULT_TOKEN must be set on the worker")
    url = addr + "/v1/" + path.lstrip("/")
    request = urllib.request.Request(url, headers={"X-Vault-Token": token})  # noqa: S310 - operator-set Vault address
    try:
        with urllib.request.urlopen(request, timeout=10) as response:  # noqa: S310 - operator-set Vault address
            payload = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, UnicodeDecodeError) as exc:
        raise SecretResolutionError("vault lookup failed for " + path + ": " + str(exc)) from exc
    data = payload.get("data") or {}
    # KV v2 nests the secret under data.data[field]; KV v1 puts it in data.
    nested = data.get("data") if isinstance(data.get("data"), dict) else data
    if not isinstance(nested, dict):
        raise SecretResolutionError("vault response has no secret data for " + path)
    if field:
        value = nested.get(field)
        if value is None:
            raise SecretResolutionError("vault secret " + path + " has no field " + field)
    elif len(nested) == 1:
        value = next(iter(nested.values()))
    else:
        raise SecretResolutionError(
            "vault secret " + path + " has several fields; name one with #field"
        )
    text = str(value)
    if not text:
        raise SecretResolutionError("vault secret " + path + " resolved to an empty value")
    return text


def resolve_secret(secret_ref: str, *, header_name: str = "Authorization") -> ResolvedSecret:
    """Resolve one secret reference to its value.

    Raises ``SecretResolutionError`` for a literal credential, an
    unsupported scheme, a missing variable, or a failed Vault lookup.
    """
    if "://" not in secret_ref:
        raise SecretResolutionError(
            "auth profiles must reference a secret manager, never a literal credential"
        )
    scheme, _, rest = secret_ref.partition("://")
    scheme = scheme.lower()
    if scheme not in SUPPORTED_SCHEMES:
        raise SecretResolutionError(
            "unsupported secret reference scheme "
            + repr(scheme)
            + "; supported: "
            + ", ".join(SUPPORTED_SCHEMES)
        )
    if scheme == "env":
        name = rest.strip()
        if not name:
            raise SecretResolutionError("env:// reference has no variable name")
        return ResolvedSecret(header_name, name, _env_value(name))
    path, _, field = rest.partition("#")
    if not path.strip():
        raise SecretResolutionError("vault:// reference has no path")
    return ResolvedSecret(header_name, path.strip(), _vault_value(path.strip(), field or None))
