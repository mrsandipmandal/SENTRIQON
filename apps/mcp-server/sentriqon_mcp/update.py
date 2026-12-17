"""Update a Sentriqon install: run pending migrations on the configured DB."""

from __future__ import annotations

import sys
from pathlib import Path

try:
    import sentriqon_api  # noqa: F401
except ModuleNotFoundError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "api"))

try:
    from . import __version__ as _VERSION
except Exception:  # noqa: BLE001
    _VERSION = "0.1.0"

from sentriqon_api.config import load_settings  # noqa: E402
from sentriqon_api.db.migrate import upgrade_head  # noqa: E402


def main() -> int:
    settings = load_settings()
    upgrade_head(settings.database_url)
    print(f"sentriqon {_VERSION}: database updated ({settings.database_url})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
