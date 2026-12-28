"""Turning steps into requests: substitution, typing, auth and save (M4.6)."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import yaml

from purplebox.core.schemas.traffic import CheckWorkflow, TrafficStep
from purplebox.traffic.check import run_check
from purplebox.traffic.engine import apply_save, filled_url, send


def test_path_var_is_substituted_and_quoted() -> None:
    assert filled_url("/api/orders/{order_id}", {"order_id": 42}) == "/api/orders/42"
    assert filled_url("/api/lookup?name={q}", {"q": "Desk lamp"}) == "/api/lookup?name=Desk%20lamp"


@pytest.mark.asyncio
async def test_send_keeps_body_types_and_sets_auth() -> None:
    seen: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["auth"] = request.headers.get("authorization")
        seen["body"] = json.loads(request.content) if request.content else None
        return httpx.Response(200, json={"ok": True})

    step = TrafficStep(
        method="POST",
        path="/api/orders",
        auth=True,
        body={"product_id": "{product_id}", "qty": "{qty}", "note": "gift-{nonce}"},
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        await send(client, "http://gate:8080", step, {"product_id": 3, "qty": 2, "nonce": "9", "token": "T"})
    assert seen["auth"] == "Bearer T"
    assert seen["body"] == {"product_id": 3, "qty": 2, "note": "gift-9"}  # ints stay ints


def test_apply_save_pulls_fields_into_variables() -> None:
    response = httpx.Response(200, json={"token": "abc", "id": 7})
    variables: dict[str, object] = {}
    apply_save({"token": "token", "order_id": "id"}, response, variables)
    assert variables == {"token": "abc", "order_id": 7}


_ORDER_NOTE: dict[str, str] = {}


def _labshop_handler(request: httpx.Request) -> httpx.Response:
    path = request.url.path
    if path == "/api/register":
        return httpx.Response(201, json={"username": "x"})
    if path == "/api/login":
        return httpx.Response(200, json={"token": "TOK"})
    if path == "/api/orders" and request.method == "POST":
        _ORDER_NOTE["note"] = json.loads(request.content)["note"]  # echo it back on read-back
        return httpx.Response(201, json={"id": 11, "note": _ORDER_NOTE["note"]})
    if path == "/api/orders/11":
        assert request.headers.get("authorization") == "Bearer TOK"
        return httpx.Response(200, json={"id": 11, "note": _ORDER_NOTE.get("note", "")})
    return httpx.Response(404)


CHECK = CheckWorkflow.model_validate(yaml.safe_load(Path("targets/labshop/check.yml").read_text(encoding="utf-8")))


@pytest.mark.asyncio
async def test_run_check_passes_a_full_workflow() -> None:
    async with httpx.AsyncClient(transport=httpx.MockTransport(_labshop_handler)) as client:
        result = await run_check(client, "http://gate:8080", CHECK, "nonce42")
    assert result.passed, result.detail


@pytest.mark.asyncio
async def test_run_check_fails_on_a_bad_status() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/login":
            return httpx.Response(401)
        return httpx.Response(201, json={})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await run_check(client, "http://gate:8080", CHECK, "n1")
    assert not result.passed
    assert "status 401" in result.detail


def test_apply_save_digs_into_nested_json():
    import httpx

    from purplebox.traffic.engine import apply_save

    # Juice Shop nests its login token under authentication.token; a dotted field reaches it.
    response = httpx.Response(200, json={"authentication": {"token": "jwt-abc", "bid": 1}})
    variables: dict[str, object] = {}
    apply_save({"token": "authentication.token"}, response, variables)
    assert variables["token"] == "jwt-abc"

    # a plain (dotless) field still reads a top-level value; a missing path saves nothing
    flat: dict[str, object] = {}
    apply_save({"id": "id", "missing": "a.b.c"}, httpx.Response(200, json={"id": 7}), flat)
    assert flat == {"id": 7}
