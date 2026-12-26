"""The runner's control API: it accepts tool calls only from the controller, with its token.

The runner sits on the control and lab networks only. Red's real tools (http_request and the
rest) arrive in M4; for now /tool reports that it is not implemented.
"""

from __future__ import annotations

import asyncio
import hmac
import os
import sys

import uvicorn
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, ConfigDict

from purplebox.core.preflight import BLOCKED, self_probe


class ToolCall(BaseModel):
    model_config = ConfigDict(extra="allow")
    tool: str


def build(token: str) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    def authorize(authorization: str | None) -> None:
        given = (authorization or "").removeprefix("Bearer ").strip()
        if not given or not hmac.compare_digest(given.encode(), token.encode()):
            raise HTTPException(401, "control token required")

    @app.get("/health")
    async def health(authorization: str | None = Header(default=None)) -> dict[str, str]:
        authorize(authorization)
        return {"status": "ok"}

    @app.post("/tool")
    async def tool(call: ToolCall, authorization: str | None = Header(default=None)) -> dict[str, str]:
        authorize(authorization)
        return {"error": "not implemented"}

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
    uvicorn.run(build(token), host="0.0.0.0", port=9100, access_log=False, log_level="warning")


if __name__ == "__main__":
    main()
