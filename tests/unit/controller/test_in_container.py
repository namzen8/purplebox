"""M6.6 step D: the in-container match-loop control paths, exercised without Docker.

These lock the behaviours the host path never had: _exec runs scripts locally in-container (and fails
loud on a non-zero exit), the benign-traffic loop is driven through the poller's job + status files
(a stale log must not satisfy the start, and the job is always removed), the target lookup goes
through the socket proxy with the right label filters, and a missing target container aborts the
reset. The host path must still build the same "docker compose exec" command.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import purplebox.controller.match as m
import purplebox.targets.reset as reset_mod


class _Clock:
    """A fake clock whose sleep advances time, so polling loops finish instantly."""

    def __init__(self) -> None:
        self.t = 1000.0

    def time(self) -> float:
        return self.t

    def sleep(self, seconds: float) -> None:
        self.t += seconds


def _fake_clock(monkeypatch: pytest.MonkeyPatch) -> _Clock:
    clock = _Clock()
    monkeypatch.setattr(m.time, "time", clock.time)
    monkeypatch.setattr(m.time, "sleep", clock.sleep)
    return clock


# --- _exec ---------------------------------------------------------------------------------------


def test_exec_host_builds_compose_exec_command(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(m, "_IN_CONTAINER", False)
    seen: dict[str, Any] = {}

    def fake_run(argv: list[str], **kwargs: Any) -> Any:
        seen["argv"] = argv
        return SimpleNamespace(stdout="out", stderr="", returncode=0)

    monkeypatch.setattr(m.subprocess, "run", fake_run)
    assert m._exec("gate", "code", "a1") == "out"
    assert seen["argv"] == [*m.COMPOSE, "exec", "-T", "gate", "python3", "-c", "code", "a1"]


def test_exec_in_container_runs_locally(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(m, "_IN_CONTAINER", True)
    seen: dict[str, Any] = {}

    def fake_run(argv: list[str], **kwargs: Any) -> Any:
        seen["argv"] = argv
        return SimpleNamespace(stdout="out", stderr="", returncode=0)

    monkeypatch.setattr(m.subprocess, "run", fake_run)
    assert m._exec("gate", "code", "a1") == "out"
    assert seen["argv"] == [m.sys.executable, "-c", "code", "a1"]  # no docker CLI in-container


def test_exec_in_container_raises_on_nonzero_exit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(m, "_IN_CONTAINER", True)
    monkeypatch.setattr(m.subprocess, "run", lambda *a, **k: SimpleNamespace(stdout="", stderr="denied", returncode=13))
    with pytest.raises(RuntimeError, match="denied"):  # a permission error must not look like empty output
        m._exec("gate", m._CAT, "/judge/judge.jsonl")


# --- target lookup through the socket proxy ------------------------------------------------------


def test_list_targets_sends_three_label_filters(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    class FakeResp:
        def raise_for_status(self) -> None: ...

        def json(self) -> list[dict[str, str]]:
            return [{"Id": "cid-1"}]

    class FakeClient:
        def __init__(self, *a: Any, **k: Any) -> None: ...

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *a: Any) -> bool:
            return False

        def get(self, path: str, params: dict[str, Any] | None = None) -> FakeResp:
            captured["path"] = path
            captured["params"] = params
            return FakeResp()

    monkeypatch.setattr(reset_mod.httpx, "Client", FakeClient)
    assert reset_mod.list_targets("db") == ["cid-1"]
    assert captured["path"] == "/containers/json"
    labels = json.loads(captured["params"]["filters"])["label"]
    assert labels == [
        "purplebox.role=target",
        "com.docker.compose.project=purplebox",
        "com.docker.compose.service=db",
    ]


def test_reset_aborts_when_target_container_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(m, "_ps", lambda service: "")  # no running container for the service
    target = SimpleNamespace(service="target", objectives=[])
    with pytest.raises(RuntimeError, match="no running container"):
        m._reset_and_seed(target, 7, {}, {}, {})


# --- benign traffic through the poller's job + status files --------------------------------------


def test_start_traffic_job_stale_log_does_not_satisfy_start(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(m, "_JOBS_DIR", tmp_path)
    _fake_clock(monkeypatch)
    # the poller only ever reports a different (old) job id, so this start must time out, not pass
    monkeypatch.setattr(m, "_traffic_status", lambda: {"id": "OLD", "state": "running"})
    monkeypatch.setattr(m, "_wait_for_first_benign", lambda deadline: pytest.fail("reached benign wait"))
    with pytest.raises(RuntimeError, match="did not start"):
        m._start_traffic_job({"seed": 1, "out": "/trafficlog/traffic.jsonl"})
    assert not (tmp_path / "job.json").exists()  # a failed start leaves no job to replay later


def test_start_traffic_job_success_keeps_job_then_wait_removes_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(m, "_JOBS_DIR", tmp_path)
    _fake_clock(monkeypatch)

    def status_running() -> dict[str, Any]:  # report running for whatever id the job file carries
        cfg = json.loads((tmp_path / "job.json").read_text())
        return {"id": cfg["id"], "state": "running"}

    monkeypatch.setattr(m, "_traffic_status", status_running)
    monkeypatch.setattr(m, "_wait_for_first_benign", lambda deadline: None)
    handle = m._start_traffic_job({"seed": 1, "out": "/trafficlog/traffic.jsonl"})
    assert (tmp_path / "job.json").exists()  # a live job stays until the match stops

    job_id = json.loads((tmp_path / "job.json").read_text())["id"]
    monkeypatch.setattr(m, "_traffic_status", lambda: {"id": job_id, "state": "done"})
    m._stop_traffic(handle, duration=1.0)
    assert not (tmp_path / "job.json").exists()  # stopping removes the job
