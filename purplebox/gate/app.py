"""The gate's reverse proxy: the runner reaches the target only through here.

The gate forwards every request to the one configured target, whatever Host the client sent
(FR-GATE-5). Request logging, levers and flag matching come in later milestones.
"""

from __future__ import annotations

import contextlib
import os
import time
import uuid

import httpx
import uvicorn
from fastapi import FastAPI, Request, Response

from purplebox.gate.logging import GateLog

METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
# Hop-by-hop and routing headers the gate sets or must not pass through.
_DROP = {"host", "content-length", "connection", "keep-alive", "transfer-encoding", "upgrade", "te", "trailer"}


def forwarded_headers(headers: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() not in _DROP}


def build(
    target_url: str,
    client: httpx.AsyncClient | None = None,
    log_dir: str | None = None,
    session_key: str = "dev-session-key",
) -> FastAPI:
    upstream = client or httpx.AsyncClient(base_url=target_url, timeout=15.0, follow_redirects=False)
    gate_log = GateLog(log_dir, session_key) if log_dir else None
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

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
        if gate_log is not None:
            with contextlib.suppress(OSError):  # logging must never break forwarding
                gate_log.write(
                    gate_log.record(
                        request_id=request_id,
                        src_ip=(request.client.host if request.client else ""),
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


def main() -> None:
    target_url = os.environ.get("TARGET_URL", "http://target:8000")
    app = build(
        target_url,
        log_dir=os.environ.get("GATE_LOG_DIR", "/logs"),
        session_key=os.environ.get("GATE_SESSION_KEY", "dev-session-key"),
    )
    uvicorn.run(app, host="0.0.0.0", port=8080, access_log=False, log_level="warning")


if __name__ == "__main__":
    main()
