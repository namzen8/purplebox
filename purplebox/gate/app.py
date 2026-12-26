"""The gate's reverse proxy: the runner reaches the target only through here.

The gate forwards every request to the one configured target, whatever Host the client sent
(FR-GATE-5). Request logging, levers and flag matching come in later milestones.
"""

from __future__ import annotations

import os

import httpx
import uvicorn
from fastapi import FastAPI, Request, Response

METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
# Hop-by-hop and routing headers the gate sets or must not pass through.
_DROP = {"host", "content-length", "connection", "keep-alive", "transfer-encoding", "upgrade", "te", "trailer"}


def forwarded_headers(headers: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() not in _DROP}


def build(target_url: str, client: httpx.AsyncClient | None = None) -> FastAPI:
    upstream = client or httpx.AsyncClient(base_url=target_url, timeout=15.0, follow_redirects=False)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.api_route("/{path:path}", methods=METHODS)
    async def forward(request: Request, path: str) -> Response:
        body = await request.body()
        query = request.url.query
        # The target is fixed: the client's Host is dropped and never used to pick an upstream.
        url = httpx.URL(path="/" + path, query=query.encode() if query else b"")
        try:
            reply = await upstream.request(
                request.method, url, headers=forwarded_headers(dict(request.headers)), content=body
            )
        except httpx.HTTPError:
            return Response(b'{"error":"target did not answer"}', 502, media_type="application/json")
        passthrough = {k: v for k, v in reply.headers.items() if k.lower() not in _DROP}
        return Response(reply.content, reply.status_code, passthrough, reply.headers.get("content-type"))

    return app


def main() -> None:
    target_url = os.environ.get("TARGET_URL", "http://target:8000")
    uvicorn.run(build(target_url), host="0.0.0.0", port=8080, access_log=False, log_level="warning")


if __name__ == "__main__":
    main()
