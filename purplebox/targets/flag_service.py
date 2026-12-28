"""A tiny always-running helper for the `service` seed hook (M2.4, FR-TGT-2).

A target that cannot be seeded by sql, file or its own API can include this helper on the backend
network. It holds one flag in memory: the seeder sets it with PUT /flag and the app serves it on
GET /flag, so red can reach it only through the gate like any other target path. Nothing is started
at match time; the helper is always running as part of the target (FR-LAB-4).
"""

from __future__ import annotations

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse


def build() -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    state = {"flag": ""}

    @app.put("/flag")
    async def set_flag(request: Request) -> dict[str, bool]:
        state["flag"] = (await request.body()).decode()
        return {"ok": True}

    @app.get("/flag", response_class=PlainTextResponse)
    async def get_flag() -> str:
        return state["flag"]

    return app


def main() -> None:
    uvicorn.run(build(), host="0.0.0.0", port=8000, access_log=False, log_level="warning")


if __name__ == "__main__":
    main()
