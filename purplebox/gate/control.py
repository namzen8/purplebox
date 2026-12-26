"""The gate's control API: only the controller, holding the token, may reach it.

It runs on the control network, separate from the data proxy on the lab network. The token is
given to the controller and the gate only, never to the runner or traffic (safety rule 9).
"""

from __future__ import annotations

import hmac
from collections.abc import Callable

from fastapi import FastAPI, Header, HTTPException


def build(token: str, reset: Callable[[], None]) -> FastAPI:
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
    async def do_reset(authorization: str | None = Header(default=None)) -> dict[str, bool]:
        authorize(authorization)
        reset()
        return {"reset": True}

    return app
