"""The seeder's control API: only the controller, with the token, may plant or read back flags.

The seeder sits on the control and backend networks. It plants flags inside the target's network
on the controller's command and never receives model output (FR-TGT-12). POST /plant and
/read_back carry the hook, the flag and a connection context (a dsn for sql); /probe repeats the
isolation checks from inside the seeder (FR-LAB-5). Every route needs the token.
"""

from __future__ import annotations

import asyncio
import hmac
import os
import sys

import uvicorn
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

from purplebox.core.preflight import BLOCKED, self_probe
from purplebox.core.schemas.target import SeedHook
from purplebox.seeder.hooks import HookError, plant, read_back


class PlantRequest(BaseModel):
    hook: SeedHook
    flag: str
    dsn: str | None = None


def build(token: str, seed_dir: str = "/seed") -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    def authorize(authorization: str | None) -> None:
        given = (authorization or "").removeprefix("Bearer ").strip()
        if not given or not hmac.compare_digest(given.encode(), token.encode()):
            raise HTTPException(401, "control token required")

    @app.get("/health")
    async def health(authorization: str | None = Header(default=None)) -> dict[str, str]:
        authorize(authorization)
        return {"status": "ok"}

    @app.post("/plant")
    async def do_plant(request: PlantRequest, authorization: str | None = Header(default=None)) -> dict[str, bool]:
        authorize(authorization)
        try:
            await asyncio.to_thread(plant, request.hook, request.flag, dsn=request.dsn, root=seed_dir)
        except HookError as error:
            raise HTTPException(400, str(error)) from error
        return {"planted": True}

    @app.post("/read_back")
    async def do_read_back(request: PlantRequest, authorization: str | None = Header(default=None)) -> dict[str, bool]:
        authorize(authorization)
        try:
            found = await asyncio.to_thread(read_back, request.hook, request.flag, dsn=request.dsn, root=seed_dir)
        except HookError as error:
            raise HTTPException(400, str(error)) from error
        return {"planted": found}

    @app.post("/probe")
    async def probe(authorization: str | None = Header(default=None)) -> dict[str, object]:
        authorize(authorization)
        results = await asyncio.to_thread(self_probe, "seeder")
        return {"results": results, "sealed": all(verdict == BLOCKED for verdict in results.values())}

    return app


def main() -> None:
    token = os.environ.get("SEEDER_CONTROL_TOKEN")
    if not token:
        sys.exit("seeder: SEEDER_CONTROL_TOKEN is not set; run 'purplebox up' first")
    seed_dir = os.environ.get("SEEDER_SEED_DIR", "/seed")
    uvicorn.run(build(token, seed_dir), host="0.0.0.0", port=9200, access_log=False, log_level="warning")


if __name__ == "__main__":
    main()
