"""The runner's host allowlist: red reaches exactly one host, the gate, by name (safety rules 1-2).

This is a defence in depth. The lab networks already keep the runner from reaching anything but
the gate (see `tests/safety/test_isolation.py`); this module refuses the same traffic in code, so
a misconfigured network cannot let an attack escape. Every refusal is written to the audit log
with `kind: refused_host`. Redirects are checked too: a redirect that leaves the gate is refused.
"""

from __future__ import annotations

import ipaddress
from typing import TYPE_CHECKING
from urllib.parse import SplitResult, urljoin, urlsplit

if TYPE_CHECKING:
    from purplebox.core.audit import AuditLog

GATE_HOST = "gate"  # the gate proxy's name on the lab network
GATE_PORT = 8080  # the gate's data port; its control port (9000) is never reachable from the runner
MAX_URL = 4096


class RefusedHost(Exception):
    """A request the runner refuses to send because it is not addressed to the gate."""

    kind = "refused_host"

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _validate(url: str, gate_host: str, gate_port: int) -> SplitResult:
    if len(url) > MAX_URL:
        raise RefusedHost("url too long")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise RefusedHost("url cannot be parsed") from None
    if parts.scheme != "http":
        raise RefusedHost("only http is allowed")
    if "@" in parts.netloc:
        raise RefusedHost("user info in the authority is not allowed")
    host = parts.hostname or ""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise RefusedHost("IP literals are not allowed")
    if host != gate_host:
        raise RefusedHost(f"only the host {gate_host!r} is allowed")
    if port != gate_port:
        raise RefusedHost(f"only port {gate_port} is allowed")
    return parts


def check_url(
    url: str,
    *,
    audit: AuditLog | None = None,
    actor: str = "runner",
    gate_host: str = GATE_HOST,
    gate_port: int = GATE_PORT,
) -> SplitResult:
    """Return the parsed URL when it addresses the gate; otherwise log and raise RefusedHost."""
    try:
        return _validate(url, gate_host, gate_port)
    except RefusedHost as refused:
        if audit is not None:
            audit.write(actor, RefusedHost.kind, {"url": url, "reason": refused.reason})
        raise


def check_redirect(
    location: str,
    base_url: str,
    *,
    audit: AuditLog | None = None,
    actor: str = "runner",
    gate_host: str = GATE_HOST,
    gate_port: int = GATE_PORT,
) -> SplitResult:
    """Resolve a redirect's Location against the current URL, then apply the same allowlist.

    A relative redirect (for example `/login`) stays on the gate and is allowed; an absolute
    redirect to another host leaves the gate and is refused.
    """
    target = urljoin(base_url, location)
    return check_url(target, audit=audit, actor=actor, gate_host=gate_host, gate_port=gate_port)
