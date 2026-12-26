"""The gate's control API: only the controller, holding the token, may reach it.

It runs on the control network, separate from the data proxy on the lab network. The token is
given to the controller and the gate only, never to the runner or traffic (safety rule 9).
"""

from __future__ import annotations

import asyncio
import hmac
from collections.abc import Callable

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

from purplebox.core.preflight import BLOCKED, self_probe


class FlagRegistration(BaseModel):
    hashes: dict[str, str]  # sha256(flag) -> objective_id


class ResetRequest(BaseModel):
    seed: int | None = None  # the match seed, so the gate reseeds its address pool per match


def build(
    token: str,
    reset: Callable[[int | None], None],
    register_flags: Callable[[dict[str, str]], None] | None = None,
) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    def authorize(authorization: str | None) -> None:
        given = (authorization or "").removeprefix("Bearer ").strip()
        if not given or not hmac.compare_digest(given.encode(), token.encode()):
            raise HTTPException(401, "control token required")

    @app.get("/health")
    async def health(authorization: str | None = Header(default=None)) -> dict[str, str]:
        authorize(authorization)  # every control call needs the token (safety rule 9)
        return {"status": "ok"}

    @app.post("/reset")
    async def do_reset(
        body: ResetRequest | None = None, authorization: str | None = Header(default=None)
    ) -> dict[str, bool]:
        authorize(authorization)
        reset(body.seed if body else None)
        return {"reset": True}

    @app.post("/flags")
    async def flags(body: FlagRegistration, authorization: str | None = Header(default=None)) -> dict[str, int]:
        # The controller registers this match's flag hashes at reset (safety rule 9, FR-GATE-6).
        authorize(authorization)
        if register_flags is not None:
            register_flags(body.hashes)
        return {"registered": len(body.hashes)}

    @app.post("/probe")
    async def probe(authorization: str | None = Header(default=None)) -> dict[str, object]:
        # Run in a thread: the gate's data proxy shares this event loop, so a blocking connect
        # must never freeze it. Destinations are fixed here, never taken from the caller.
        authorize(authorization)
        results = await asyncio.to_thread(self_probe, "gate")
        return {"results": results, "sealed": all(verdict == BLOCKED for verdict in results.values())}

    return app
