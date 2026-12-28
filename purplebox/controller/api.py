"""The controller's match API (M6.6): start, stop, list and get matches, behind the dashboard token.

Every route lives under /api and is guarded by a token middleware (safety rule 9, NFR-SEC-1); only
/health and the static dashboard answer without it. A started match runs as a child process inside
the controller (purplebox.controller.run), so the loop never blocks the event loop; the API owns the
match id and the run folder under /srv/runs, which the dashboard reads directly. Only one match runs
at a time (run.py also holds a lock); a second start returns 409.
"""

from __future__ import annotations

import contextlib
import hmac
import json
import os
import re
import secrets
import signal
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import APIRouter, FastAPI
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel

from purplebox.controller import matchlock
from purplebox.controller.events import event_stream, finalize_orphan
from purplebox.targets.check import resolve_target_dir
from purplebox.targets.loader import load_target

_RUN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def _valid(match_id: str) -> bool:
    return bool(_RUN_ID.fullmatch(match_id)) and ".." not in match_id


class StartBody(BaseModel):
    red: str
    blue: str = ""
    seed: int = 0
    target: str = "labshop"
    minutes: int = 0


class TokenGuard:
    """Pure-ASGI guard: every /api request needs the dashboard token; /health and static stay open.

    Checked before routing, so an /api request without the token is refused whatever the path or body
    (the event stream included). A constant-time compare avoids leaking the token by timing."""

    def __init__(self, app: Any, token: str) -> None:
        self._app = app
        self._expected = f"Bearer {token}".encode()

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") == "http" and scope.get("path", "").startswith("/api"):
            provided = dict(scope.get("headers") or []).get(b"authorization", b"")
            if not hmac.compare_digest(provided, self._expected):
                body = b'{"error":"the dashboard token is required"}'
                await send(
                    {
                        "type": "http.response.start",
                        "status": 401,
                        "headers": [
                            (b"content-type", b"application/json"),
                            (b"content-length", str(len(body)).encode()),
                        ],
                    }
                )
                await send({"type": "http.response.body", "body": body})
                return
        await self._app(scope, receive, send)


def add_match_api(app: FastAPI, token: str, runs_dir: Path) -> None:
    """Mount the match API on the controller app behind the token guard."""
    ctl: dict[str, Any] = {"proc": None, "id": None}
    router = APIRouter(prefix="/api")

    @router.post("/matches")
    async def start(body: StartBody) -> JSONResponse:
        if not _valid(body.target):  # the id (and run folder path) is built from the target name
            return JSONResponse({"error": "bad target name"}, status_code=422)
        try:
            target = load_target(resolve_target_dir(body.target))
        except Exception:  # noqa: BLE001 - an unknown or unreadable target is a client error, not a crash
            return JSONResponse({"error": "no such target"}, status_code=422)
        proc = ctl["proc"]  # the in-memory child closes the API-vs-API race before the child takes the lock
        if proc is not None and proc.poll() is None:
            return JSONResponse({"error": "a match is already running", "match_id": ctl["id"]}, status_code=409)
        held = matchlock.holder()  # the lock holder catches a CLI-started match or another process
        if held is not None:
            return JSONResponse(
                {"error": "a match is already running", "match_id": held.get("match_id")}, status_code=409
            )
        started = datetime.now(UTC)
        match_id = f"{body.target}-s{body.seed}-{started:%Y%m%d-%H%M%S}-{secrets.token_hex(2)}"
        mode = "full" if body.blue else "baseline"
        run_dir = runs_dir / match_id
        run_dir.mkdir(parents=True, exist_ok=True)
        (run_dir / "match.json").write_text(
            json.dumps(
                {
                    "match_id": match_id,
                    "target": body.target,
                    "mode": mode,
                    "seed": body.seed,
                    "status": "running",
                    "objective_count": len(target.objectives),  # a count only: no names/labels (rule 10)
                    "started": started.isoformat(),
                },
                indent=2,
            )
        )
        cmd = [
            sys.executable,
            "-m",
            "purplebox.controller.run",
            f"--mode={mode}",
            f"--match-id={match_id}",
            f"--target={body.target}",
            f"--red={body.red}",
            f"--seed={body.seed}",
        ]
        if body.minutes:
            cmd.append(f"--minutes={body.minutes}")
        if mode == "full":
            cmd.append(f"--blue={body.blue}")
        log = (run_dir / "run.log").open("wb")  # drain the child's output so its pipe never blocks
        ctl["proc"] = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)  # inherits PURPLEBOX_IN_CONTAINER=1
        ctl["id"] = match_id
        return JSONResponse({"match_id": match_id}, status_code=202)

    @router.get("/matches")
    async def list_matches() -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        if runs_dir.exists():
            for folder in sorted(runs_dir.iterdir()):
                meta = finalize_orphan(folder)  # a match whose process died is reported as failed, not running
                if meta is not None:
                    out.append(meta)
        return out

    @router.get("/matches/{match_id}")
    async def get_match(match_id: str) -> Any:
        if not _valid(match_id):
            return JSONResponse({"error": "bad match id"}, status_code=404)
        meta = finalize_orphan(runs_dir / match_id)
        if meta is None:
            return JSONResponse({"error": "no such match"}, status_code=404)
        return meta

    @router.post("/matches/{match_id}/stop")
    async def stop_match(match_id: str) -> Any:
        if not _valid(match_id):
            return JSONResponse({"error": "bad match id"}, status_code=404)
        held = matchlock.holder()
        if held is not None and held.get("match_id") == match_id:
            with contextlib.suppress(ProcessLookupError, PermissionError, TypeError, ValueError):
                os.kill(int(held["pid"]), signal.SIGTERM)  # run.py writes a terminal status and cleans up
            return {"stopped": match_id}
        return JSONResponse({"error": "that match is not running"}, status_code=409)

    @router.get("/matches/{match_id}/events")
    async def events(match_id: str) -> Any:
        if not _valid(match_id):
            return JSONResponse({"error": "bad match id"}, status_code=404)
        run_dir = runs_dir / match_id
        if not (run_dir / "match.json").exists():
            return JSONResponse({"error": "no such match"}, status_code=404)
        return StreamingResponse(event_stream(run_dir), media_type="text/event-stream")

    @router.get("/leaderboard")
    async def leaderboard() -> Any:
        from purplebox.arena.leaderboard import build_data  # local: it imports the judge, targets and knowledge

        return build_data(runs_dir, runs_dir)  # over the controller's own runs; the dashboard links by match id

    app.add_middleware(TokenGuard, token=token)
    app.include_router(router)
