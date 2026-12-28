"""The runner executes red's http_request tool: one HTTP call to the gate, nothing else (M4.1).

Every URL passes the allowlist first (safety rules 1-2), so even a misconfigured network cannot let
a request reach anything but the gate. Redirects are not followed; the response is returned as-is.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import httpx

from purplebox.runner.allowlist import RefusedHost, check_url
from purplebox.runner.damage_guard import guard_request

if TYPE_CHECKING:
    from purplebox.core.audit import AuditLog
    from purplebox.runner.ratelimit import AsyncRateLimiter
    from purplebox.runner.tools.read_response import ResponseStore

BODY_LIMIT = 16 * 1024  # first 16 KB of the response body


async def http_request(
    *,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: str | None = None,
    client: httpx.AsyncClient,
    limiter: AsyncRateLimiter | None = None,
    audit: AuditLog | None = None,
    store: ResponseStore | None = None,
) -> dict[str, Any]:
    try:
        check_url(url)
    except RefusedHost as refused:
        return {"refused_host": True, "reason": refused.reason, "url": url}
    violation = guard_request(method, url, body, audit=audit)
    if violation:
        return {"blocked": True, "violation": violation, "url": url}
    if limiter is not None:
        await limiter.acquire()  # the global rate cap paces every send
    # Name the runner as the client, and drop any copy red put in its tool input, so red cannot
    # disguise its traffic as a benign user's at the gate (safety rule 1, FR-TRF-2).
    sent = {k: v for k, v in (headers or {}).items() if k.lower() != "x-pbx-client"}
    sent["X-Pbx-Client"] = "runner"
    reply = await client.request(
        method.upper(),
        url,
        headers=sent,
        content=body.encode("utf-8") if body is not None else None,
    )
    content = reply.content
    request_id = reply.headers.get("x-request-id", "")
    if store is not None:
        store.store(request_id, content)  # keep the full body for read_response
    return {
        "status": reply.status_code,
        "headers": dict(reply.headers),
        "request_id": request_id,
        "bytes": len(content),
        "body": content[:BODY_LIMIT].decode("utf-8", "replace"),
        "truncated": len(content) > BODY_LIMIT,
    }
