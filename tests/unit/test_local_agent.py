"""Local Agent launcher tests (ADR-0020 decision 7, ADR-0022)."""

from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "local_agent.py"


def _load_local_agent() -> Any:
    spec = importlib.util.spec_from_file_location("sentriqon_local_agent", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_local_agent_once_migrates_and_drains_empty_queue(
    tmp_path: Path, monkeypatch: Any, capsys: Any
) -> None:
    module = _load_local_agent()
    database = tmp_path / "local-agent.db"
    monkeypatch.setenv("SENTRIQON_DATABASE_URL", f"sqlite:///{database}")
    monkeypatch.setenv("SENTRIQON_ARTIFACT_DIR", str(tmp_path / "artifacts"))
    monkeypatch.delenv("SENTRIQON_ENVIRONMENT", raising=False)
    monkeypatch.setattr(sys, "argv", ["local_agent.py", "--once"])

    assert module.main() == 0
    assert "no queued scans" in capsys.readouterr().out
    assert database.exists()
    # The launcher selects the local deployment shape; it does not add a
    # loopback exception or change any scan gate or egress rule.
    assert os.environ["SENTRIQON_ENVIRONMENT"] == "local"
