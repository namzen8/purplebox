"""M6.6 step F: the match API, its token guard and the event stream, exercised without Docker."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from starlette.testclient import TestClient

import purplebox.controller.api as api_mod
import purplebox.controller.match as match_mod
from purplebox.controller.api import add_match_api
from purplebox.controller.events import event_stream

TOKEN = "tok"
AUTH = {"Authorization": f"Bearer {TOKEN}"}


def _client(tmp_path: Path) -> TestClient:
    app = FastAPI()

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    add_match_api(app, TOKEN, tmp_path)
    return TestClient(app)


def test_health_open_every_api_route_guarded(tmp_path: Path) -> None:
    client = _client(tmp_path)
    assert client.get("/health").status_code == 200  # open
    # every /api route, an unknown one, and malformed JSON all refuse without the token (auth first)
    assert client.post("/api/matches").status_code == 401
    assert client.get("/api/matches").status_code == 401
    assert client.get("/api/matches/abc").status_code == 401
    assert client.get("/api/matches/abc/events").status_code == 401
    assert client.get("/api/nope").status_code == 401
    assert client.post("/api/matches", content="{not json").status_code == 401
    assert client.post("/api/matches", headers={"Authorization": "Bearer wrong"}, json={"red": "x"}).status_code == 401


def test_with_token_unknown_is_404_malformed_is_422(tmp_path: Path) -> None:
    client = _client(tmp_path)
    assert client.get("/api/nope", headers=AUTH).status_code == 404
    assert client.post("/api/matches", headers=AUTH, content="{bad").status_code == 422


def test_start_creates_running_folder_then_second_is_409(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeProc:
        def __init__(self, *a: Any, **k: Any) -> None: ...

        def poll(self) -> None:
            return None  # still running, so a second start is refused

    monkeypatch.setattr(api_mod.subprocess, "Popen", FakeProc)
    client = _client(tmp_path)
    first = client.post("/api/matches", headers=AUTH, json={"red": "fake:scripted", "blue": "fake:scripted", "seed": 7})
    assert first.status_code == 202
    match_id = first.json()["match_id"]
    meta = json.loads((tmp_path / match_id / "match.json").read_text())
    assert meta["status"] == "running" and meta["mode"] == "full"
    assert meta["objective_count"] >= 1  # a count only, for the dashboard's numbered slots (rule 10)
    second = client.post("/api/matches", headers=AUTH, json={"red": "fake:scripted", "seed": 8})
    assert second.status_code == 409
    get = client.get(f"/api/matches/{match_id}", headers=AUTH)  # a just-started match must not be finalised as failed
    assert get.status_code == 200 and get.json()["status"] == "running"


def test_bad_match_id_rejected(tmp_path: Path) -> None:
    client = _client(tmp_path)
    assert client.get("/api/matches/bad$id", headers=AUTH).status_code == 404
    assert client.post("/api/matches/bad$id/stop", headers=AUTH).status_code == 404


def test_event_stream_connects_and_ends_without_steps(tmp_path: Path) -> None:
    run_dir = tmp_path / "labshop-s1-x"
    run_dir.mkdir()
    (run_dir / "match.json").write_text(json.dumps({"match_id": run_dir.name, "status": "complete"}))
    (run_dir / "verdicts.json").write_text(json.dumps({"blue_score": 0.5}))

    async def collect() -> list[str]:
        return [frame async for frame in event_stream(run_dir, poll_s=0.01)]

    frames = asyncio.run(collect())
    text = "".join(frames)
    assert text.count("\n") >= 5  # the two connect events alone give several lines at once
    assert "event: match" in text and "event: verdicts" in text and "event: end" in text


def test_in_container_preflight_refuses_without_stamp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(match_mod, "_PREFLIGHT_STAMP", tmp_path / "missing")
    with pytest.raises(RuntimeError, match="no host preflight stamp"):
        match_mod._in_container_preflight()


def test_in_container_preflight_refuses_when_stamp_is_stale(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    stamp = tmp_path / "stamp"
    stamp.write_text(json.dumps({"containers": ["old-id"]}))  # a different set than the live containers
    monkeypatch.setattr(match_mod, "_PREFLIGHT_STAMP", stamp)
    monkeypatch.setattr(match_mod, "_project_container_ids", lambda: ["new-id"])
    with pytest.raises(RuntimeError, match="stale"):
        match_mod._in_container_preflight()


def test_in_container_preflight_refuses_when_not_sealed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    stamp = tmp_path / "stamp"
    ids = ["id-a", "id-b"]
    stamp.write_text(json.dumps({"containers": ids}))
    monkeypatch.setattr(match_mod, "_PREFLIGHT_STAMP", stamp)
    monkeypatch.setattr(match_mod, "_project_container_ids", lambda: ids)  # stamp matches the live ids

    class FakeResp:
        def raise_for_status(self) -> None: ...

        def json(self) -> dict[str, Any]:
            return {"results": {"runner cannot reach a public IP": "reached"}, "sealed": False}

    class FakeClient:
        def __init__(self, *a: Any, **k: Any) -> None: ...

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *a: Any) -> bool:
            return False

        def post(self, url: str, headers: dict[str, str] | None = None) -> FakeResp:
            return FakeResp()

    monkeypatch.setattr(httpx, "Client", FakeClient)
    with pytest.raises(RuntimeError, match="did not confirm"):
        match_mod._in_container_preflight()


def test_matchlock_acquire_holder_and_second_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import purplebox.controller.matchlock as ml

    monkeypatch.setattr(ml, "LOCK_PATH", tmp_path / "lock")
    fd = ml.acquire("m1")
    try:
        held = ml.holder()
        assert held is not None and held["match_id"] == "m1" and held["pid"] == os.getpid()
        with pytest.raises(RuntimeError, match="already running"):  # the lock is held, so a second start fails
            ml.acquire("m2", tries=1, delay=0.0)
    finally:
        os.close(fd)
    (tmp_path / "lock").write_text(json.dumps({"match_id": "m1", "pid": 2**31 - 1}))  # a dead pid
    assert ml.holder() is None


def test_event_stream_emits_gate_events_and_redacts_flags(tmp_path: Path) -> None:
    run_dir = tmp_path / "labshop-s1-gate"
    run_dir.mkdir()
    (run_dir / "match.json").write_text(json.dumps({"match_id": run_dir.name, "status": "complete"}))
    (run_dir / "verdicts.json").write_text(json.dumps({"blue_score": 0.1}))
    # A public gate access-log row; its path carries a flag-shaped token that must be redacted.
    (run_dir / "gate.jsonl").write_text(
        json.dumps(
            {
                "ts": 1.0,
                "request_id": "r1",
                "src_ip": "10.0.0.5",
                "method": "GET",
                "path": "/api/config?x=PB{AAAAAAAAAAAAAAAAAAAAAAAA}",
                "status": 200,
                "blocked_by": "",
            }
        )
        + "\n"
    )
    # The judge-only ledger must never be streamed (safety rule 10).
    (run_dir / "ledger.jsonl").write_text(json.dumps({"request_id": "r1", "sender": "red-secret-ledger"}) + "\n")

    async def collect() -> list[str]:
        return [frame async for frame in event_stream(run_dir, poll_s=0.01)]

    text = "".join(asyncio.run(collect()))
    assert "event: gate" in text  # the arena's traffic source is streamed
    assert "10.0.0.5" in text and "[redacted]" in text  # row present, flag-shaped token redacted
    assert "PB{AAAA" not in text  # the raw flag-shaped token never reaches the client
    assert "red-secret-ledger" not in text  # the judge-only ledger is never read here
