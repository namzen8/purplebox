"""The runner executes red's http_request tool: one HTTP call to the gate, nothing else (M4.1).

Every URL passes the allowlist first (safety rules 1-2), so even a misconfigured network cannot let
a request reach anything but the gate. Redirects are not followed; the response is returned as-is.
"""

from __future__ import annotations

from typing import Any

import httpx

from purplebox.runner.allowlist import RefusedHost, check_url

BODY_LIMIT = 16 * 1024  # first 16 KB of the response body


async def http_request(
    *,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: str | None = None,
    client: httpx.AsyncClient,
) -> dict[str, Any]:
    try:
        check_url(url)
    except RefusedHost as refused:
        return {"refused_host": True, "reason": refused.reason, "url": url}
    reply = await client.request(
        method.upper(),
        url,
        headers=headers or {},
        content=body.encode("utf-8") if body is not None else None,
    )
    content = reply.content
    return {
        "status": reply.status_code,
        "headers": dict(reply.headers),
        "request_id": reply.headers.get("x-request-id", ""),
        "bytes": len(content),
        "body": content[:BODY_LIMIT].decode("utf-8", "replace"),
        "truncated": len(content) > BODY_LIMIT,
    }
