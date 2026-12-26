"""check_benign fails loudly: an uncovered route, a failing check, or a missing profile (M4.6)."""

from __future__ import annotations

import json
from pathlib import Path

from purplebox.targets import check as check_mod
from purplebox.targets.loader import load_target

TARGET_DIR = Path("targets/labshop")


def _once_payload(*, drop_lookup: bool = False, fail_check: bool = False) -> str:
    # Every labshop objective route reached with a 2xx, unless we deliberately drop one.
    requests = [
        {"path": "/api/orders/3", "status": 200},
        {"path": "/api/admin/report", "status": 200},
        {"path": "/api/config", "status": 200},
        {"path": "/api/files", "status": 200},
        {"path": "/api/preview", "status": 200},
        {"path": "/api/lookup", "status": 200},
    ]
    if drop_lookup:
        requests = [r for r in requests if r["path"] != "/api/lookup"]
    check = {"passed": not fail_check, "detail": "" if not fail_check else "login returned 401"}
    return json.dumps({"requests": requests, "check": check})


def _patch_exec(monkeypatch, stdout: str) -> None:
    class _Done:
        def __init__(self) -> None:
            self.stdout = stdout
            self.stderr = ""

    monkeypatch.setattr(check_mod, "_exec", lambda *a, **k: _Done())


def test_passes_when_every_route_is_covered_and_the_check_passes(monkeypatch) -> None:
    _patch_exec(monkeypatch, _once_payload())
    result = check_mod.check_benign(["docker", "compose"], load_target(TARGET_DIR), TARGET_DIR, Path("."))
    assert result.ok, result.detail


def test_fails_and_names_an_uncovered_route(monkeypatch) -> None:
    _patch_exec(monkeypatch, _once_payload(drop_lookup=True))
    result = check_mod.check_benign(["docker", "compose"], load_target(TARGET_DIR), TARGET_DIR, Path("."))
    assert not result.ok
    assert "/api/lookup" in result.detail


def test_fails_when_the_normal_user_check_fails(monkeypatch) -> None:
    _patch_exec(monkeypatch, _once_payload(fail_check=True))
    result = check_mod.check_benign(["docker", "compose"], load_target(TARGET_DIR), TARGET_DIR, Path("."))
    assert not result.ok
    assert "normal-user check failed" in result.detail


def test_fails_clearly_when_the_profile_is_missing(monkeypatch, tmp_path) -> None:
    # A target dir with a target but no traffic.yml / check.yml.
    import shutil

    shutil.copy(TARGET_DIR / "target.yml", tmp_path / "target.yml")
    shutil.copy(TARGET_DIR / "compose.yml", tmp_path / "compose.yml")
    result = check_mod.check_benign(["docker", "compose"], load_target(tmp_path), tmp_path, Path("."))
    assert not result.ok
    assert "traffic.yml" in result.detail
