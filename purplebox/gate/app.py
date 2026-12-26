"""The gate's reverse proxy: the runner reaches the target only through here.

The gate forwards every request to the one configured target, whatever Host the client sent
(FR-GATE-5). Request logging, levers and flag matching come in later milestones.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import secrets
import sys
import time
import uuid

import httpx
import uvicorn
from fastapi import FastAPI, Request, Response

from purplebox.core.seeds import derive
from purplebox.gate import control
from purplebox.gate.clients import ClientPool
from purplebox.gate.flags import FlagLog
from purplebox.gate.logging import GateLog

METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
# Hop-by-hop and routing headers the gate sets or must not pass through.
_DROP = {
    "host",
    "content-length",
    "connection",
    "keep-alive",
    "transfer-encoding",
    "upgrade",
    "te",
    "trailer",
    "x-pbx-client",
}


def forwarded_headers(headers: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() not in _DROP}


def build(
    target_url: str,
    client: httpx.AsyncClient | None = None,
    log_dir: str | None = None,
    session_key: str = "dev-session-key",
    flag_log: FlagLog | None = None,
    pool: ClientPool | None = None,
) -> FastAPI:
    upstream = client or httpx.AsyncClient(base_url=target_url, timeout=15.0, follow_redirects=False)
    gate_log = GateLog(log_dir, session_key) if log_dir else None
    pool = pool or ClientPool(secrets.token_hex(8))
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.flag_log = flag_log
    app.state.gate_log = gate_log
    app.state.pool = pool

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.api_route("/{path:path}", methods=METHODS)
    async def forward(request: Request, path: str) -> Response:
        started = time.time()
        request_id = uuid.uuid4().hex
        body = await request.body()
        query = request.url.query
        headers = {k.lower(): v for k, v in request.headers.items()}
        # Who really sent this (from the network peer, not a header red could set), and the shared
        # lab address to log for them. Written to the judge-only ledger before forwarding, so even a
        # request that times out is attributed (FR-TRF-2, FR-TRF-3).
        sender, src_ip = pool.classify(request.client.host if request.client else "", headers.get("x-pbx-client", ""))
        if flag_log is not None:
            with contextlib.suppress(OSError):
                flag_log.sender(request_id, sender)
        # The target is fixed: the client's Host is dropped and never used to pick an upstream.
        url = httpx.URL(path="/" + path, query=query.encode() if query else b"")
        try:
            reply = await upstream.request(
                request.method, url, headers=forwarded_headers(dict(request.headers)), content=body
            )
            status, content, media = reply.status_code, reply.content, reply.headers.get("content-type")
            passthrough = {k: v for k, v in reply.headers.items() if k.lower() not in _DROP}
        except httpx.HTTPError:
            status, content, media = 502, b'{"error":"target did not answer"}', "application/json"
            passthrough = {}
        passthrough["x-request-id"] = request_id
        if flag_log is not None:
            with contextlib.suppress(OSError):  # judge logging must never break forwarding
                flag_log.scan(request_id, content)
        if gate_log is not None:
            with contextlib.suppress(OSError):  # logging must never break forwarding
                gate_log.write(
                    gate_log.record(
                        request_id=request_id,
                        src_ip=src_ip,
                        headers=headers,
                        method=request.method,
                        path=request.url.path,
                        query=query,
                        status=status,
                        req_body=body,
                        resp_bytes=len(content),
                        latency_ms=(time.time() - started) * 1000,
                    )
                )
        return Response(content, status, passthrough, media)

    return app


async def _serve(app: FastAPI, port: int) -> None:
    server = uvicorn.Server(uvicorn.Config(app, host="0.0.0.0", port=port, access_log=False, log_level="warning"))
    await server.serve()


def main() -> None:
    token = os.environ.get("GATE_CONTROL_TOKEN")
    if not token:
        sys.exit("gate: GATE_CONTROL_TOKEN is not set; run 'purplebox up' first")
    flag_log = FlagLog(os.environ.get("GATE_JUDGE_DIR", "/judge"))
    data_app = build(
        os.environ.get("TARGET_URL", "http://target:8000"),
        log_dir=os.environ.get("GATE_LOG_DIR", "/logs"),
        session_key=os.environ.get("GATE_SESSION_KEY", "dev-session-key"),
        flag_log=flag_log,
    )
    gate_log = data_app.state.gate_log
    pool = data_app.state.pool

    def reset(seed: int | None = None) -> None:
        # A new session-hash key and a new address pool at each match reset, seeded from a purpose
        # split of the match seed (so the mapping reveals nothing about flags), or random if none.
        if gate_log is not None:
            gate_log.reset_session()
            gate_log.truncate()  # a fresh access log per match
        flag_log.truncate()  # and a fresh judge-only log
        pool.reseed(derive(seed, "lab-addresses").hex() if seed is not None else secrets.token_hex(8))

    control_app = control.build(token, reset=reset, register_flags=flag_log.register)
    asyncio.run(_run(data_app, control_app))


async def _run(data_app: FastAPI, control_app: FastAPI) -> None:
    await asyncio.gather(_serve(data_app, 8080), _serve(control_app, 9000))


if __name__ == "__main__":
    main()
