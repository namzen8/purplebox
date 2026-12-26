"""The controller's outbound allowlist (FR-LAB, NFR-PRIV).

The controller is the only container with internet access. This is a guard against mistakes and bad
configuration, not a sandbox: the controller's own code is trusted. Its HTTP clients go through a
transport that permits only the hosts of the model providers the match is configured to use; any
other host is refused before the request is sent and written to the audit log as `egress_blocked`.
A local model (Ollama) is reached over the host gateway, which is permitted only when Ollama is
configured.
"""

from __future__ import annotations

from typing import TYPE_CHECKING
from urllib.parse import urlsplit

import httpx

if TYPE_CHECKING:
    from collections.abc import Iterable

    from purplebox.core.audit import AuditLog

EGRESS_BLOCKED = "egress_blocked"
HOST_GATEWAY = "host.docker.internal"  # how a container reaches a local Ollama on the host

# The public API host of each known provider. "ollama" is local; "openai-compatible" takes its
# host from the configured base URL.
PROVIDER_HOSTS: dict[str, tuple[str, ...]] = {
    "anthropic": ("api.anthropic.com",),
    "openai": ("api.openai.com",),
    "gemini": ("generativelanguage.googleapis.com",),
    "ollama": (),
    "openai-compatible": (),
}


class EgressBlocked(Exception):
    """Raised when a request is addressed to a host outside the configured providers' allowlist."""

    kind = EGRESS_BLOCKED

    def __init__(self, host: str) -> None:
        super().__init__(f"egress to {host!r} is not allowed")
        self.host = host


def build_allowlist(providers: Iterable[str], base_urls: Iterable[str] = ()) -> set[str]:
    """The set of hosts the controller may reach, from the configured providers and base URLs."""
    allowed: set[str] = set()
    for provider in providers:
        allowed.update(PROVIDER_HOSTS.get(provider, ()))
        if provider == "ollama":
            allowed.add(HOST_GATEWAY)
    for base_url in base_urls:
        host = urlsplit(base_url).hostname
        if host:
            allowed.add(host)
    return allowed


class AllowlistTransport(httpx.AsyncBaseTransport):
    """An httpx transport that refuses any host outside the allowlist before connecting."""

    def __init__(
        self,
        allowed: set[str],
        inner: httpx.AsyncBaseTransport | None = None,
        audit: AuditLog | None = None,
    ) -> None:
        self._allowed = allowed
        self._inner = inner or httpx.AsyncHTTPTransport()
        self._audit = audit

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if host not in self._allowed:
            if self._audit is not None:
                self._audit.write("controller", EGRESS_BLOCKED, {"host": host, "url": str(request.url)})
            raise EgressBlocked(host)
        return await self._inner.handle_async_request(request)


def make_async_client(
    allowed: set[str],
    *,
    audit: AuditLog | None = None,
    inner: httpx.AsyncBaseTransport | None = None,
    **kwargs: object,
) -> httpx.AsyncClient:
    """An httpx.AsyncClient whose every request is checked against the allowlist."""
    transport = AllowlistTransport(allowed, inner, audit)
    return httpx.AsyncClient(transport=transport, **kwargs)  # type: ignore[arg-type]
