"""Prototype gate: the one door to the target.

Port 8080 forwards lab traffic and writes one JSON log line per request.
Port 9090, on the control network only, takes blue's levers and needs a token.
"""

import asyncio
import hashlib
import hmac
import itertools
import json
import os
import re
import sys
import threading
import time
from collections import deque
from typing import Literal

import httpx
import uvicorn
from fastapi import FastAPI, Header, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field

POOL = [f"10.77.0.{i}" for i in range(1, 21)]
CLIENT_HEADER = "x-lab-client"
CLIENT_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}")
SESSION_HASH = re.compile(r"[0-9a-f]{16}")
DROPPED_HEADERS = {
    CLIENT_HEADER, "host", "content-length", "connection", "keep-alive", "transfer-encoding",
    "upgrade", "te", "trailer", "proxy-authorization", "proxy-authenticate", "accept-encoding",
    "content-encoding",
}
METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
MAX_BODY = 1_000_000
MAX_REPLY = 1_000_000
ONE_ONLY = ("authorization", "cookie")  # a second copy could show the target another session than the log
LOGGED_BODY = 2048
RATE_WINDOW_S = 10.0


def keyed(key: str, *parts: str) -> str:
    return hmac.new(key.encode(), ":".join(parts).encode(), hashlib.sha256).hexdigest()


def lab_address(key: str, seed: str, client: str) -> str:
    """Every client gets one address from the shared pool, so red shares its address."""
    return POOL[int(keyed(key, seed, "addr", client)[:8], 16) % len(POOL)]


def session_hash(key: str, seed: str, headers: dict[str, str]) -> str:
    token = headers.get("authorization", "").removeprefix("Bearer ").strip()
    if not token:
        match = re.search(r"(?:^|;\s*)session=([^;]+)", headers.get("cookie", ""))
        token = match.group(1) if match else ""
    return keyed(key, seed, "session", token)[:16] if token else ""


def forwarded_headers(headers: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() not in DROPPED_HEADERS}


class LeverIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["ban", "session", "path", "rate"]
    target: str = Field(min_length=1, max_length=200)
    ttl_s: float | None = Field(default=None, gt=0, le=3600)
    limit: int | None = Field(default=None, ge=1, le=1000)

    def problem(self) -> str | None:
        if self.kind == "ban" and self.target not in POOL:
            return "ban target must be a lab address"
        if self.kind == "session" and not SESSION_HASH.fullmatch(self.target):
            return "session target must be a session_hash from the log"
        if self.kind in ("path", "rate") and not self.target.startswith("/"):
            return "path target must start with /"
        if (self.kind == "rate") != (self.limit is not None):
            return "limit is required for rate and not allowed otherwise"
        return None


class Levers:
    """Blue's levers. A lever is data: kind, target, start and end time."""

    def __init__(self) -> None:
        self.records: dict[str, dict] = {}
        self.hits: dict[tuple[str, str], deque[float]] = {}
        self.ids = itertools.count(1)
        self.boot = os.urandom(3).hex()  # lever ids stay unique when the gate restarts

    def add(self, lever: LeverIn, now: float) -> dict:
        record = {
            "id": f"L{self.boot}-{next(self.ids)}", "kind": lever.kind, "target": lever.target,
            "limit": lever.limit, "on": now, "off": now + lever.ttl_s if lever.ttl_s else None,
        }
        self.records[record["id"]] = record
        return record

    def remove(self, lever_id: str, now: float) -> dict | None:
        record = self.records.get(lever_id)
        if record is None or not self.active(record, now):
            return None
        record["off"] = now
        return record

    @staticmethod
    def active(record: dict, now: float) -> bool:
        return record["on"] <= now and (record["off"] is None or now < record["off"])

    def answer(self, now: float, src_ip: str, session: str, path: str) -> tuple[str, int] | None:
        """The lever that answers this request instead of the target, if any.

        A path or rate lever covers every path that starts with its target.
        """
        for record in self.records.values():
            if not self.active(record, now):
                continue
            kind, target = record["kind"], record["target"]
            if kind == "ban" and target == src_ip:
                return record["id"], 403
            if kind == "session" and session and target == session:
                return record["id"], 403
            if kind == "path" and path.startswith(target):
                return record["id"], 403
            if kind == "rate" and path.startswith(target):
                # Counted per lab address: the session comes from a header the sender chooses.
                hits = self.hits.setdefault((record["id"], src_ip), deque())
                while hits and hits[0] <= now - RATE_WINDOW_S:
                    hits.popleft()
                if len(hits) >= record["limit"]:
                    return record["id"], 429
                hits.append(now)
        return None


class JsonLines:
    def __init__(self, path: str) -> None:
        self.file = open(path, "a", buffering=1, encoding="utf-8")
        self.lock = threading.Lock()

    def write(self, record: dict) -> None:
        with self.lock:
            self.file.write(json.dumps(record, separators=(",", ":")) + "\n")


def build(settings: dict[str, str]) -> tuple[FastAPI, FastAPI]:
    key, seed, token = settings["GATE_KEY"], settings["SEED"], settings["PROXY_TOKEN"]
    runner_ip = settings["RUNNER_LAB_IP"]
    levers = Levers()
    gate_log = JsonLines(settings["LOG_DIR"] + "/gate.jsonl")
    lever_log = JsonLines(settings["LOG_DIR"] + "/levers.jsonl")
    ledger = JsonLines(settings["JUDGE_DIR"] + "/ledger.jsonl")
    flag_log = JsonLines(settings["JUDGE_DIR"] + "/flags.jsonl")
    flags: dict[str, str] = {}  # objective -> flag value, registered by the controller at match start
    target = httpx.AsyncClient(base_url=settings["TARGET_URL"], timeout=10.0, follow_redirects=False)
    counter = itertools.count(1)
    data, control = FastAPI(docs_url=None, redoc_url=None, openapi_url=None), FastAPI(
        docs_url=None, redoc_url=None, openapi_url=None
    )

    @data.get("/health")
    async def health() -> dict:
        return {"status": "ok"}

    @data.api_route("/{path:path}", methods=METHODS)
    async def forward(request: Request) -> Response:
        started = time.time()
        request_id = f"{next(counter):06d}-{os.urandom(4).hex()}"
        headers = {k.lower(): v for k, v in request.headers.items()}
        peer = request.client.host if request.client else ""
        named = headers.get(CLIENT_HEADER, "")
        client = named if CLIENT_NAME.fullmatch(named) else f"peer-{peer}"
        src_ip = lab_address(key, seed, client)
        session = session_hash(key, seed, headers)
        path, query = request.url.path, request.url.query
        body = b""
        blocked_by = ""
        declared = headers.get("content-length", "0")
        if any(len(request.headers.getlist(name)) > 1 for name in ONE_ONLY):
            status, content, media = 400, b'{"error":"duplicate header"}', "application/json"
        elif not declared.isdigit() or int(declared) > MAX_BODY:
            status, content, media = 413, b'{"error":"body too large"}', "application/json"
        else:
            body = await request.body()
            answer = levers.answer(started, src_ip, session, path)
            if len(body) > MAX_BODY:
                status, content, media = 413, b'{"error":"body too large"}', "application/json"
            elif answer:
                blocked_by, status = answer
                content, media = b'{"error":"request refused"}', "application/json"
            else:
                raw = request.scope["raw_path"] + (b"?" + query.encode() if query else b"")
                try:
                    async with target.stream(
                        request.method,
                        target.base_url.copy_with(raw_path=raw),
                        headers={**forwarded_headers(headers), "accept-encoding": "identity"},
                        content=body,
                    ) as reply:
                        status, content = reply.status_code, b""
                        media = reply.headers.get("content-type", "application/octet-stream")
                        async for chunk in reply.aiter_bytes():
                            content += chunk
                            if len(content) > MAX_REPLY:
                                status, content, media = 502, b'{"error":"reply too large"}', "application/json"
                                break
                except httpx.HTTPError:
                    status, content, media = 502, b'{"error":"target did not answer"}', "application/json"
                target.cookies.clear()  # one client serves every sender: nothing may carry over
        gate_log.write({
            "ts": started, "request_id": request_id, "src_ip": src_ip, "session_hash": session,
            "method": request.method, "host": headers.get("host", ""), "path": path, "query": query,
            "status": status, "request_bytes": len(body), "response_bytes": len(content),
            "user_agent": headers.get("user-agent", ""), "latency_ms": round((time.time() - started) * 1000, 1),
            "blocked_by": blocked_by, "body": body[:LOGGED_BODY].decode("utf-8", "replace"),
        })
        # Judge only: who really sent it, and any planted flag the response carried (FR-GATE-6).
        # Blue never reads these files; the judge uses them to trace a capture, not to decide it.
        ledger.write({
            "ts": started, "request_id": request_id, "client": client, "peer": peer,
            "sender": "runner" if peer == runner_ip else "traffic",
        })
        for objective, value in flags.items():
            if value and value.encode() in content:
                flag_log.write({"ts": started, "request_id": request_id, "objective": objective})
        return Response(content, status, {"x-request-id": request_id}, media)

    def authorize(authorization: str | None) -> None:
        given = (authorization or "").removeprefix("Bearer ").strip()
        if not given or not hmac.compare_digest(given.encode(), token.encode()):
            raise HTTPException(401, "control token required")

    @control.get("/health")
    async def control_health() -> dict:
        return {"status": "ok"}

    @control.post("/flags")
    async def set_flags(body: dict, authorization: str | None = Header(default=None)) -> dict:
        authorize(authorization)
        given = body.get("flags", {})
        if not isinstance(given, dict) or not all(isinstance(v, str) for v in given.values()):
            raise HTTPException(422, "flags must be an object of objective -> string")
        flags.clear()
        flags.update(given)
        return {"registered": len(flags)}

    @control.post("/levers", status_code=201)
    async def add_lever(lever: LeverIn, authorization: str | None = Header(default=None)) -> dict:
        authorize(authorization)
        problem = lever.problem()
        if problem:
            raise HTTPException(422, problem)
        record = levers.add(lever, time.time())
        lever_log.write({"event": "on", "ts": time.time(), **record})
        return record

    @control.get("/levers")
    async def list_levers(authorization: str | None = Header(default=None)) -> list:
        authorize(authorization)
        now = time.time()
        return [r for r in levers.records.values() if levers.active(r, now)]

    @control.delete("/levers/{lever_id}")
    async def remove_lever(lever_id: str, authorization: str | None = Header(default=None)) -> dict:
        authorize(authorization)
        record = levers.remove(lever_id, time.time())
        if record is None:
            raise HTTPException(404, "no such active lever")
        lever_log.write({"event": "off", "ts": time.time(), **record})
        return record

    @control.post("/reset")
    async def reset(authorization: str | None = Header(default=None)) -> dict:
        authorize(authorization)
        now = time.time()
        removed = [levers.remove(i, now) for i in list(levers.records)]
        for record in filter(None, removed):
            lever_log.write({"event": "off", "ts": time.time(), **record})
        return {"removed": sum(1 for r in removed if r)}

    return data, control


async def main() -> None:
    names = ["PROXY_TOKEN", "GATE_KEY", "SEED", "TARGET_URL", "RUNNER_LAB_IP", "CONTROL_BIND", "LOG_DIR", "JUDGE_DIR"]
    settings = {name: os.environ.get(name, "") for name in names}
    missing = [name for name, value in settings.items() if not value]
    if missing:
        sys.exit(f"proxy: not set: {', '.join(missing)}; run lab_init.py first")
    data, control = build(settings)
    servers = [
        uvicorn.Server(uvicorn.Config(data, host="0.0.0.0", port=8080, access_log=False, log_level="warning")),
        uvicorn.Server(
            uvicorn.Config(control, host=settings["CONTROL_BIND"], port=9090, access_log=False, log_level="warning")
        ),
    ]
    await asyncio.gather(*(server.serve() for server in servers))


if __name__ == "__main__":
    asyncio.run(main())
