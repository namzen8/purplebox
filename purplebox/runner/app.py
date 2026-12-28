"""The runner's control API: it accepts tool calls only from the controller, with its token.

The runner sits on the control and lab networks only. Red's real tools (http_request and the
rest) arrive in M4; for now /tool reports that it is not implemented.
"""

from __future__ import annotations

import asyncio
import hmac
import os
import sys

import httpx
import uvicorn
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, ConfigDict

from purplebox.core.preflight import BLOCKED, self_probe
from purplebox.runner.ratelimit import DEFAULT_RPS, AsyncRateLimiter
from purplebox.runner.tools.http import http_request
from purplebox.runner.tools.read_response import ResponseStore
from purplebox.runner.tools.scan import scan


class ToolCall(BaseModel):
    model_config = ConfigDict(extra="allow")
    tool: str


def build(token: str, client: httpx.AsyncClient | None = None, rps: float = DEFAULT_RPS) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.client = client or httpx.AsyncClient(follow_redirects=False, timeout=15.0)
    app.state.limiter = AsyncRateLimiter(rps)
    app.state.store = ResponseStore()
    app.state.rps = rps

    def authorize(authorization: str | None) -> None:
        given = (authorization or "").removeprefix("Bearer ").strip()
        if not given or not hmac.compare_digest(given.encode(), token.encode()):
            raise HTTPException(401, "control token required")

    @app.get("/health")
    async def health(authorization: str | None = Header(default=None)) -> dict[str, str]:
        authorize(authorization)
        return {"status": "ok"}

    @app.post("/tool")
    async def tool(call: ToolCall, authorization: str | None = Header(default=None)) -> dict[str, object]:
        authorize(authorization)
        args = call.model_dump()
        args.pop("tool", None)
        if call.tool == "http_request":
            try:
                return await http_request(
                    client=app.state.client, limiter=app.state.limiter, store=app.state.store, **args
                )
            except TypeError as error:  # bad or missing arguments for the tool
                return {"error": f"invalid http_request input: {error}"}
        if call.tool == "read_response":
            try:
                read: dict[str, object] = app.state.store.read_response(**args)
            except TypeError as error:
                return {"error": f"invalid read_response input: {error}"}
            return read
        if call.tool == "scan":
            try:
                return await scan(rps=app.state.rps, **args)
            except TypeError as error:  # bad or missing arguments for the tool
                return {"error": f"invalid scan input: {error}"}
        return {"error": f"unknown tool: {call.tool!r}"}

    @app.post("/probe")
    async def probe(authorization: str | None = Header(default=None)) -> dict[str, object]:
        # The controller calls this before a match it starts itself, so the forbidden destinations
        # are fixed here and never taken from the request (FR-LAB-5, safety rules 1-2, 9).
        authorize(authorization)
        results = await asyncio.to_thread(self_probe, "runner")
        return {"results": results, "sealed": all(verdict == BLOCKED for verdict in results.values())}

    return app


def main() -> None:
    token = os.environ.get("RUNNER_CONTROL_TOKEN")
    if not token:
        sys.exit("runner: RUNNER_CONTROL_TOKEN is not set; run 'purplebox up' first")
    rps = float(os.environ.get("RUNNER_RPS", DEFAULT_RPS))
    uvicorn.run(build(token, rps=rps), host="0.0.0.0", port=9100, access_log=False, log_level="warning")


if __name__ == "__main__":
    main()
