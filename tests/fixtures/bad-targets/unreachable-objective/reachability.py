"""Reachability for the unreachable-objective fixture: the route never returns the planted flag."""

from __future__ import annotations

from collections.abc import Callable

import httpx

Client = httpx.Client


def _unreachable(client: Client) -> str | None:
    # /health answers {"status": "ok"}; the planted flag lives in the database and is never served.
    return client.get("/health").json().get("flag")


CAPTURES: dict[str, Callable[[Client], str | None]] = {"unreachable-secret": _unreachable}
