"""M6.5c: a component failure ends run_match cleanly -- status 'failed', no verdicts.json.

No Docker: the gate-touching helpers are patched, and _reset_and_seed is made to fail, so the test
exercises the failure path and the finally without a live lab.
"""

from __future__ import annotations

import json
import shutil
import time
from pathlib import Path
from typing import Any

import pytest

import purplebox.controller.match as m
import purplebox.core.preflight as preflight


def test_run_match_fails_cleanly_when_a_component_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    base = tmp_path / "base"
    base.mkdir()
    (base / "verdicts.json").write_text("{}")

    def boom(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("seeder down")

    monkeypatch.setattr(preflight, "run_preflight", lambda: [])
    monkeypatch.setattr(m, "_gate_now", time.time)
    monkeypatch.setattr(m, "_find_baseline", lambda key: base)
    monkeypatch.setattr(m, "_reset_and_seed", boom)
    monkeypatch.setattr(m, "_exec", lambda *a, **k: "{}")  # the suppressed finally calls never reach Docker

    run_dir = m.run_match("labshop", "fake:scripted", "fake:scripted", 7, duration_s=5)
    try:
        meta = json.loads((run_dir / "match.json").read_text())
        assert meta["status"] == "failed"
        assert "seeder down" in meta.get("error", "")
        assert not (run_dir / "verdicts.json").exists()  # a failed match is never half-judged
    finally:
        shutil.rmtree(run_dir, ignore_errors=True)
