"""The traffic container entrypoint, driven by a JSON config on stdin (M4.6).

The container sits idle until the controller runs it with "docker compose exec -T traffic
python -m purplebox.traffic.runner" and a JSON config on stdin, so one image serves any target and
no target files have to be shared into the container. Two modes:

- loop: send benign sessions paced apart and run the normal-user check on a fixed schedule, writing
  one JSON record per session start, session end and check to the output file for the judge.
- once: run every session template once and the check once, and print a JSON summary; used by
  "purplebox targets check" to prove the benign profile reaches every objective route and that a
  normal user can still use the app.
"""

from __future__ import annotations

import asyncio
import json
import secrets
import sys
import time
from typing import Any

import httpx

from purplebox.core.schemas.traffic import CheckWorkflow, SessionRecord, TrafficProfile
from purplebox.traffic.check import run_check
from purplebox.traffic.engine import apply_save, path_only, send
from purplebox.traffic.generator import plan, session_variables


def _mutate_segments(path: str, seg_forward: dict[str, str]) -> str:
    # Rename the named path segments the match's mutation declares; data segments pass through.
    lead = "/" if path.startswith("/") else ""
    return lead + "/".join(seg_forward.get(seg, seg) for seg in path.strip("/").split("/"))


class _MutTransport(httpx.AsyncHTTPTransport):
    """Rewrites a request's canonical path to the match's mutated path before it leaves the client,
    so benign traffic and the normal-user check reach the gate's mutated namespace (M11.4b). The gate
    maps it back, and the caller still records the canonical path for coverage."""

    def __init__(self, seg_forward: dict[str, str]) -> None:
        self._seg_forward = seg_forward
        super().__init__()

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        request.url = request.url.copy_with(path=_mutate_segments(request.url.path, self._seg_forward))
        return await super().handle_async_request(request)


def _client(label: str, seg_forward: dict[str, str] | None = None) -> httpx.AsyncClient:
    # A fresh client per session, so an aborted session cannot carry state into the next one. The
    # X-Pbx-Client header names this benign client to the gate, which uses it only to assign a
    # shared lab address (the gate takes the true sender from the network peer). Under mutation the
    # client rewrites each outgoing path to the match's mutated namespace (M11.4b).
    transport = _MutTransport(seg_forward) if seg_forward else None
    return httpx.AsyncClient(
        timeout=20.0, follow_redirects=False, headers={"X-Pbx-Client": label}, transport=transport
    )


def _write(out: str, record: SessionRecord) -> None:
    with open(out, "a", encoding="utf-8") as handle:
        handle.write(record.model_dump_json() + "\n")


async def _run_session(
    base_url: str, session: Any, variables: dict[str, Any], label: str, seg_forward: dict[str, str] | None = None
) -> tuple[list[str], bool]:
    request_ids: list[str] = []
    try:
        async with _client(label, seg_forward) as client:
            for step in session.steps:
                response = await send(client, base_url, step, variables)
                request_ids.append(response.headers.get("x-request-id", ""))
                if not 200 <= response.status_code < 300:
                    return request_ids, False  # a blocked or failed step means the session did not complete
                apply_save(step.save, response, variables)
        return request_ids, True
    except httpx.HTTPError:
        return request_ids, False


async def loop(cfg: dict[str, Any]) -> None:
    profile = TrafficProfile.model_validate(cfg["profile"])
    workflow = CheckWorkflow.model_validate(cfg["check"])
    seed = int(cfg.get("seed", 1))
    base_url = cfg.get("base_url", "http://gate:8080")
    out = cfg["out"]
    delay = float(cfg.get("delay", 0.4))
    check_interval = float(cfg.get("check_interval", 30.0))
    duration = cfg.get("duration")
    _loop_segf = (cfg.get("mutation") or {}).get("seg_forward")
    started = time.time()
    sessions = plan(profile, seed, 2000)
    index = 0
    last_check = float("-inf")
    while True:
        now = time.time()
        if duration is not None and now - started >= float(duration):
            return
        if now - last_check >= check_interval:
            nonce = secrets.token_hex(8)  # random, never the match seed (it would leak into a note red can read)
            try:
                async with _client("traffic/check-" + nonce, _loop_segf) as client:
                    result = await run_check(client, base_url, workflow, nonce)
                _write(
                    out,
                    SessionRecord(
                        ts=time.time(), kind="check", nonce=nonce, passed=result.passed, detail=result.detail
                    ),
                )
            except httpx.HTTPError as error:
                _write(out, SessionRecord(ts=time.time(), kind="check", nonce=nonce, passed=False, detail=repr(error)))
            last_check = now
        session = sessions[index % len(sessions)]
        variables = session_variables(seed, index, session)
        _write(out, SessionRecord(ts=time.time(), kind="session_start", name=session.name, index=index))
        request_ids, completed = await _run_session(
            base_url, session, variables, "traffic/s" + str(index), _loop_segf
        )
        _write(
            out,
            SessionRecord(
                ts=time.time(),
                kind="session_end",
                name=session.name,
                index=index,
                completed=completed,
                request_ids=request_ids,
            ),
        )
        index += 1
        await asyncio.sleep(delay)


async def once(cfg: dict[str, Any]) -> dict[str, Any]:
    profile = TrafficProfile.model_validate(cfg["profile"])
    workflow = CheckWorkflow.model_validate(cfg["check"])
    base_url = cfg.get("base_url", "http://gate:8080")
    seed = int(cfg.get("seed", 1))
    seg_forward = (cfg.get("mutation") or {}).get("seg_forward")
    requests: list[dict[str, Any]] = []
    for index, session in enumerate(profile.sessions):
        variables = session_variables(seed, index, session)
        async with _client("traffic/once-" + str(index), seg_forward) as client:
            for step in session.steps:
                try:
                    response = await send(client, base_url, step, variables)
                    requests.append({"path": path_only(step.path, variables), "status": response.status_code})
                    apply_save(step.save, response, variables)
                except httpx.HTTPError as error:
                    requests.append({"path": path_only(step.path, variables), "status": 0, "error": repr(error)})
    async with _client("traffic/once-check", seg_forward) as client:
        result = await run_check(client, base_url, workflow, secrets.token_hex(8))
    return {"requests": requests, "check": {"passed": result.passed, "detail": result.detail}}


def main() -> None:
    cfg = json.loads(sys.stdin.read())
    if cfg.get("mode") == "once":
        print(json.dumps(asyncio.run(once(cfg))))
    else:
        asyncio.run(loop(cfg))


if __name__ == "__main__":
    main()
