"""Runtime configuration.

PostgreSQL is the production system of record. SQLite is supported for local
development and tests so the enforcement layer can be exercised without
infrastructure. See docs/adr/0003-phase1-auth-and-storage.md.

Artifact bytes never live in the database: they are stored under
``artifacts_dir`` in a tenant-scoped directory. See ADR-0006.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    database_url: str
    environment: str
    artifacts_dir: str
    max_artifact_bytes: int
    sandbox_binary_tools: bool
    #: Host folder with pinned tool installs (ADR-0016 layout). Empty
    #: means "resolve tools from PATH only" (image/production shape).
    tools_dir: str
    #: Optional webhook URL for assignment notifications (ADR-0028).
    #: Empty means notifications are disabled.
    notification_webhook_url: str = ""
    #: Optional path to the operator-owned plugin signing public key (PEM).
    plugin_public_key_file: str = ""
    #: Comma-separated list of allowed CORS origins for production. Empty
    #: means localhost origins only (development default).
    cors_allowed_origins: str = ""
    #: Tenant id for the MCP server (from setup config). Empty means unset.
    tenant_id: str = ""
    #: Opt-in live HTTP transport for the bounded availability runner.
    availability_http_transport: bool = False


CONFIG_FILE = Path.home() / ".config" / "sentriqon" / ".env"


def _read_config_file() -> dict[str, str]:
    """Read key=value pairs from the setup-generated config file."""
    values: dict[str, str] = {}
    if not CONFIG_FILE.is_file():
        return values
    try:
        for line in CONFIG_FILE.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            values[key.strip()] = value.strip()
    except OSError:
        return values
    return values


def _env(name: str, default: str = "") -> str:
    """Prefer real env vars, then the setup config file, then default."""
    value = os.getenv(name)
    if value is not None and value != "":
        return value
    file_values = _read_config_file()
    return file_values.get(name, default)


def load_settings() -> Settings:
    return Settings(
        database_url=_env("SENTRIQON_DATABASE_URL", "sqlite:///./sentriqon.db"),
        environment=_env("SENTRIQON_ENVIRONMENT", "development"),
        artifacts_dir=_env("SENTRIQON_ARTIFACT_DIR", "./artifacts"),
        max_artifact_bytes=int(_env("SENTRIQON_MAX_ARTIFACT_BYTES", str(200 * 1024 * 1024))),
        sandbox_binary_tools=_env("SENTRIQON_SANDBOX_BINARY_TOOLS", "1")
        not in {"0", "false", "False"},
        tools_dir=_env("SENTRIQON_TOOLS_DIR", ""),
        notification_webhook_url=_env("SENTRIQON_NOTIFICATION_WEBHOOK_URL", ""),
        plugin_public_key_file=_env("SENTRIQON_PLUGIN_PUBLIC_KEY", ""),
        cors_allowed_origins=_env("SENTRIQON_CORS_ALLOWED_ORIGINS", ""),
        tenant_id=_env("SENTRIQON_TENANT_ID", ""),
        availability_http_transport=_env("SENTRIQON_AVAILABILITY_HTTP_TRANSPORT", "0")
        in {"1", "true", "True"},
    )
