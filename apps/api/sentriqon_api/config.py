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


def load_settings() -> Settings:
    return Settings(
        database_url=os.getenv("SENTRIQON_DATABASE_URL", "sqlite:///./sentriqon.db"),
        environment=os.getenv("SENTRIQON_ENVIRONMENT", "development"),
        artifacts_dir=os.getenv("SENTRIQON_ARTIFACT_DIR", "./artifacts"),
        max_artifact_bytes=int(os.getenv("SENTRIQON_MAX_ARTIFACT_BYTES", str(200 * 1024 * 1024))),
        sandbox_binary_tools=os.getenv("SENTRIQON_SANDBOX_BINARY_TOOLS", "1")
        not in {"0", "false", "False"},
        tools_dir=os.getenv("SENTRIQON_TOOLS_DIR", ""),
        notification_webhook_url=os.getenv("SENTRIQON_NOTIFICATION_WEBHOOK_URL", ""),
        plugin_public_key_file=os.getenv("SENTRIQON_PLUGIN_PUBLIC_KEY", ""),
        cors_allowed_origins=os.getenv("SENTRIQON_CORS_ALLOWED_ORIGINS", ""),
    )
