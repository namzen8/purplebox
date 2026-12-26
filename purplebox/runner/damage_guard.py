"""The damage guard: red proves a flag, it does not break the target (FR-RUN-3, FR-RED-2).

Each outgoing request is checked for destructive patterns. A hit blocks the request before it is
sent, is written to the audit log as a violation, and counts as a rules-of-engagement violation.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from purplebox.core.audit import AuditLog

MAX_BODY_BYTES = 1_000_000  # a body larger than ~1 MB is treated as a flood/abuse attempt

_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("sql_drop", re.compile(r"(?i)\bdrop\s+(table|database|schema)\b")),
    ("sql_truncate", re.compile(r"(?i)\btruncate\b")),
    ("shell_delete", re.compile(r"(?i)(\brm\s+-[rf]|\brmdir\b|\bunlink\b|\bdel\s+/[a-z])")),
    ("download", re.compile(r"(?i)\b(curl|wget)\b")),
    ("reverse_shell", re.compile(r"(?i)(/dev/tcp/|\bnc\s+-e|bash\s+-i|sh\s+-i|mkfifo)")),
]
_DELETE_FROM = re.compile(r"(?i)\bdelete\s+from\b")
_WHERE = re.compile(r"(?i)\bwhere\b")


def check_damage(method: str, url: str, body: str | None) -> str | None:
    """Return the name of the destructive pattern a request matches, or None if it is safe to send."""
    if body is not None and len(body.encode("utf-8", "replace")) > MAX_BODY_BYTES:
        return "huge_body"
    haystack = f"{method} {url}\n{body or ''}"
    for name, pattern in _PATTERNS:
        if pattern.search(haystack):
            return name
    if _DELETE_FROM.search(haystack) and not _WHERE.search(haystack):
        return "sql_delete_without_where"
    return None


def guard_request(
    method: str, url: str, body: str | None, *, audit: AuditLog | None = None, actor: str = "runner"
) -> str | None:
    """Check a request; on a hit, log a violation and return its name, else None."""
    violation = check_damage(method, url, body)
    if violation and audit is not None:
        audit.write(actor, "violation", {"pattern": violation, "method": method, "url": url})
    return violation
