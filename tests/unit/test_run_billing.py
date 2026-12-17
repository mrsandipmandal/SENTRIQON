"""Monthly invoice script tests (Phase 4 step 3, ledger only)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

from sentriqon_api.db.migrate import upgrade_head
from sentriqon_api.db.models import Tenant
from sentriqon_api.db.session import make_engine, make_session_factory

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "run_billing.py"


def _load_script() -> Any:
    spec = importlib.util.spec_from_file_location("sentriqon_run_billing", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_run_billing_creates_invoice_once_per_period(
    tmp_path: Path, monkeypatch: Any, capsys: Any
) -> None:
    module = _load_script()
    database = tmp_path / "billing.db"
    url = f"sqlite:///{database}"
    monkeypatch.setenv("SENTRIQON_DATABASE_URL", url)
    monkeypatch.delenv("SENTRIQON_ENVIRONMENT", raising=False)

    upgrade_head(url)
    engine = make_engine(url)
    factory = make_session_factory(engine)
    with factory() as session:
        session.add(Tenant(name="Acme", slug="acme-billing-cli"))
        session.commit()
    engine.dispose()

    monkeypatch.setattr(sys, "argv", ["run_billing.py", "--period", "2026-12"])
    assert module.main() == 0
    first = capsys.readouterr().out
    assert "period=2026-12" in first and "created=true" in first

    assert module.main() == 0
    second = capsys.readouterr().out
    assert "period=2026-12" in second and "created=false" in second
