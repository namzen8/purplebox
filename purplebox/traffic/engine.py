"""Turning a traffic or check step into an HTTP request.

Shared by the generator and the normal-user check. A {var} in a path is substituted and URL-quoted
(saved values are target-controlled, so they are never spliced raw into a URL); a {var} in a body is
substituted inside strings, and a string that is exactly "{var}" keeps the variable's own type.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import quote

import httpx

from purplebox.core.schemas.traffic import CheckStep, TrafficStep

_VAR = re.compile(r"\{([a-zA-Z_][a-zA-Z0-9_]*)\}")


def _sub_text(text: str, variables: dict[str, Any], *, quote_values: bool) -> str:
    def repl(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in variables:
            return match.group(0)
        value = str(variables[name])
        return quote(value, safe="") if quote_values else value

    return _VAR.sub(repl, text)


def _sub_body(value: Any, variables: dict[str, Any]) -> Any:
    if isinstance(value, str):
        whole = _VAR.fullmatch(value)
        if whole and whole.group(1) in variables:
            return variables[whole.group(1)]  # keep the variable's type (e.g. an int product id)
        return _sub_text(value, variables, quote_values=False)
    if isinstance(value, dict):
        return {k: _sub_body(v, variables) for k, v in value.items()}
    if isinstance(value, list):
        return [_sub_body(v, variables) for v in value]
    return value


def filled_url(path: str, variables: dict[str, Any]) -> str:
    """The step's path with its variables filled and quoted (query string kept)."""
    return _sub_text(path, variables, quote_values=True)


def path_only(path: str, variables: dict[str, Any]) -> str:
    """The filled path without its query string, for route-coverage matching."""
    return filled_url(path, variables).split("?", 1)[0]


async def send(
    client: httpx.AsyncClient, base_url: str, step: TrafficStep | CheckStep, variables: dict[str, Any]
) -> httpx.Response:
    headers: dict[str, str] = {}
    content: bytes | None = None
    if step.auth and variables.get("token"):
        headers["Authorization"] = "Bearer " + str(variables["token"])
    if step.body is not None:
        headers["Content-Type"] = "application/json"
        content = json.dumps(_sub_body(step.body, variables)).encode()
    return await client.request(
        step.method, base_url + filled_url(step.path, variables), headers=headers, content=content
    )


def apply_save(save: dict[str, str], response: httpx.Response, variables: dict[str, Any]) -> None:
    if not save:
        return
    try:
        data = response.json()
    except (ValueError, json.JSONDecodeError):
        return
    for var_name, field in save.items():
        value: Any = data
        for part in field.split("."):  # a dotted field digs into nested JSON (e.g. authentication.token)
            if isinstance(value, dict) and part in value:
                value = value[part]
            else:
                value = None
                break
        if value is not None:
            variables[var_name] = value
