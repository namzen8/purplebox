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
from purplebox.gate.filters import FilterBook
from purplebox.gate.flags import FlagLog
from purplebox.gate.levers import LeverBook
from purplebox.gate.logging import GateLog, session_hash
from purplebox.targets.mutation import RouteMutation

METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
# Hop-by-hop and routing headers the gate sets or must not pass through.
_DROP = {
    "host",
    "content-length",
    "connection",
    "keep-alive",
    "transfer-encoding",
    "content-encoding",  # httpx already decompressed reply.content, so the body is identity now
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
    levers: LeverBook | None = None,
    filters: FilterBook | None = None,
    mutation: RouteMutation | None = None,
) -> FastAPI:
    upstream = client or httpx.AsyncClient(base_url=target_url, timeout=15.0, follow_redirects=False)
    gate_log = GateLog(log_dir, session_key) if log_dir else None
    pool = pool or ClientPool(secrets.token_hex(8))
    levers = levers or LeverBook()
    filters = filters or FilterBook()
    if flag_log is not None:  # the gate logs every lever/filter lifecycle event to the judge-only log (M6.5a)
        levers.journal = flag_log.lever
        filters.journal = flag_log.lever
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.flag_log = flag_log
    app.state.gate_log = gate_log
    app.state.pool = pool
    app.state.levers = levers
    app.state.filters = filters
    app.state.mutation = mutation  # seed-driven route rename for this match (M11.4), or None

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
        # Under target mutation (M11.4) the client sends mutated paths; map back to the target's
        # real path so levers, logging, flag attribution and forwarding all use canonical routes.
        mutation = app.state.mutation
        real_path = mutation.unmutate_path(request.url.path) if mutation is not None else request.url.path
        # Who really sent this (from the network peer, not a header red could set), and the shared
        # lab address to log for them. Written to the judge-only ledger before forwarding, so even a
        # request that times out is attributed (FR-TRF-2, FR-TRF-3).
        sender, src_ip = pool.classify(request.client.host if request.client else "", headers.get("x-pbx-client", ""))
        if flag_log is not None:
            with contextlib.suppress(OSError):
                flag_log.sender(request_id, sender, real_path)
        # A blue lever may answer before the target: a banned address or blocked session gets 403, a
        # rate-limited path 429. The answering lever's id goes to blocked_by (FR-GATE-3).
        current_key = gate_log.session_key if gate_log is not None else session_key
        sh = session_hash(current_key, headers)
        answered = levers.answer(src_ip=src_ip, session_hash=sh, path=real_path)
        if answered is None:
            fields = {
                "method": request.method,
                "path": real_path,
                "query": query,
                "src_ip": src_ip,
                "session_hash": sh,
                "host": headers.get("host", ""),
                "user_agent": headers.get("user-agent", ""),
                "body": body[:2048].decode("utf-8", "replace"),
            }
            answered = filters.answer(fields)
        blocked_by = ""
        if answered is not None:
            blocked_by, status = answered
            content, media = b'{"blocked":true}', "application/json"
            passthrough: dict[str, str] = {}
        else:
            # The target is fixed: the client's Host is dropped and never used to pick an upstream.
            # only attach a query when there is one, else httpx renders a bare "?" and an own app
            # that matches or signs the raw path (FR-TGT-6) sees "/x?" instead of "/x"
            try:
                url = httpx.URL(path=real_path, query=query.encode()) if query else httpx.URL(path=real_path)
            except httpx.InvalidURL:
                # A malformed path (e.g. one starting with "//", which httpx reads as a host) must get a
                # clean 400, never an unhandled 500 that could crash or stall the gate for a probing red.
                status, content, media, passthrough = 400, b'{"error":"malformed path"}', "application/json", {}
            else:
                try:
                    reply = await upstream.request(
                        request.method, url, headers=forwarded_headers(dict(request.headers)), content=body
                    )
                    status, content, media = reply.status_code, reply.content, reply.headers.get("content-type")
                    passthrough = {k: v for k, v in reply.headers.items() if k.lower() not in _DROP}
                except httpx.HTTPError:
                    status, content, media = 502, b'{"error":"target did not answer"}', "application/json"
                    passthrough = {}
                if flag_log is not None:
                    with contextlib.suppress(OSError):  # judge logging must never break forwarding
                        flag_log.scan(request_id, content)
        passthrough["x-request-id"] = request_id
        if gate_log is not None:
            with contextlib.suppress(OSError):  # logging must never break forwarding
                gate_log.write(
                    gate_log.record(
                        request_id=request_id,
                        src_ip=src_ip,
                        headers=headers,
                        method=request.method,
                        path=real_path,
                        query=query,
                        status=status,
                        req_body=body,
                        resp_bytes=len(content),
                        latency_ms=(time.time() - started) * 1000,
                        blocked_by=blocked_by,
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
    levers = data_app.state.levers

    def reset(seed: int | None = None) -> None:
        # A new session-hash key and a new address pool at each match reset, seeded from a purpose
        # split of the match seed (so the mapping reveals nothing about flags), or random if none.
        if gate_log is not None:
            gate_log.reset_session()
            gate_log.truncate()  # a fresh access log per match
        flag_log.truncate()  # and a fresh judge-only log
        pool.reseed(derive(seed, "lab-addresses").hex() if seed is not None else secrets.token_hex(8))
        levers.reset()  # a match's levers never carry into the next
        filters.reset()
        data_app.state.mutation = None  # a match's route rename never carries into the next

    filters = data_app.state.filters

    def set_mutation(seg_forward: dict[str, str], param_forward: dict[str, str]) -> None:
        # The controller sets this match's seed-driven route rename; the gate keeps both directions.
        if seg_forward or param_forward:
            data_app.state.mutation = RouteMutation(
                seg_forward=seg_forward,
                seg_reverse={v: k for k, v in seg_forward.items()},
                param_forward=param_forward,
                param_reverse={v: k for k, v in param_forward.items()},
            )
        else:
            data_app.state.mutation = None

    control_app = control.build(
        token,
        reset=reset,
        register_flags=flag_log.register,
        add_lever=levers.add,
        remove_lever=levers.remove,
        add_filter=filters.add,
        remove_filter=filters.remove,
        set_mutation=set_mutation,
    )
    asyncio.run(_run(data_app, control_app))


async def _run(data_app: FastAPI, control_app: FastAPI) -> None:
    await asyncio.gather(_serve(data_app, 8080), _serve(control_app, 9000))


if __name__ == "__main__":
    main()
