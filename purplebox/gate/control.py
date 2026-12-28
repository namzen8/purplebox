"""The gate's control API: only the controller, holding the token, may reach it.

It runs on the control network, separate from the data proxy on the lab network. The token is
given to the controller and the gate only, never to the runner or traffic (safety rule 9).
"""

from __future__ import annotations

import asyncio
import hmac
from collections.abc import Callable
from typing import Any

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from purplebox.core.preflight import BLOCKED, self_probe


class FlagRegistration(BaseModel):
    hashes: dict[str, str]  # sha256(flag) -> objective_id


class ResetRequest(BaseModel):
    seed: int | None = None  # the match seed, so the gate reseeds its address pool per match


class LeverRequest(BaseModel):
    kind: str
    value: str  # address, session hash or path prefix
    reason: str = ""
    limit: int | None = None  # requests per second, for a rate_limit
    ttl_s: float | None = None


class UnleverRequest(BaseModel):
    kind: str
    value: str


class FilterRequest(BaseModel):
    field: str
    operator: str  # equals, startswith, contains, regex
    value: str
    ttl_s: float | None = None


class UnfilterRequest(BaseModel):
    id: str


class MutationRequest(BaseModel):
    # Seed-driven route/parameter rename for this match (M11.4); empty clears mutation.
    seg_forward: dict[str, str] = Field(default_factory=dict)
    param_forward: dict[str, str] = Field(default_factory=dict)


def build(
    token: str,
    reset: Callable[[int | None], None],
    register_flags: Callable[[dict[str, str]], None] | None = None,
    add_lever: Callable[..., Any] | None = None,
    remove_lever: Callable[[str, str], int] | None = None,
    add_filter: Callable[..., Any] | None = None,
    remove_filter: Callable[[str], int] | None = None,
    set_mutation: Callable[[dict[str, str], dict[str, str]], None] | None = None,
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

    @app.post("/lever")
    async def lever(body: LeverRequest, authorization: str | None = Header(default=None)) -> dict[str, str]:
        authorize(authorization)  # a blue lever; applied by the gate, never by the runner (safety rule 9)
        if add_lever is None:
            raise HTTPException(503, "no lever book")
        try:
            created = add_lever(body.kind, body.value, body.reason, limit=body.limit, ttl_s=body.ttl_s)
        except ValueError as error:
            raise HTTPException(400, str(error)) from error
        return {"id": created.id, "kind": created.kind}

    @app.post("/unlever")
    async def unlever(body: UnleverRequest, authorization: str | None = Header(default=None)) -> dict[str, int]:
        authorize(authorization)
        return {"removed": remove_lever(body.kind, body.value) if remove_lever is not None else 0}

    @app.post("/filter")
    async def filter_rule(body: FilterRequest, authorization: str | None = Header(default=None)) -> dict[str, str]:
        authorize(authorization)  # a blue filter rule: data, never code (FR-GATE-4)
        if add_filter is None:
            raise HTTPException(503, "no filter book")
        try:
            created = add_filter(body.field, body.operator, body.value, ttl_s=body.ttl_s)
        except ValueError as error:
            raise HTTPException(400, str(error)) from error
        return {"id": created.id}

    @app.post("/unfilter")
    async def unfilter(body: UnfilterRequest, authorization: str | None = Header(default=None)) -> dict[str, int]:
        authorize(authorization)
        return {"removed": remove_filter(body.id) if remove_filter is not None else 0}

    @app.post("/mutation")
    async def mutation(body: MutationRequest, authorization: str | None = Header(default=None)) -> dict[str, int]:
        authorize(authorization)  # the controller sets this match's route rename (safety rule 9)
        if set_mutation is not None:
            set_mutation(body.seg_forward, body.param_forward)
        return {"segments": len(body.seg_forward)}

    return app
