"""Append-only JSON-lines audit log, with secret masking (safety rule 7, NFR-SEC).

Every request, model prompt and response, and decision goes to a match's audit log. Writes are
one `os.write` of a whole line with O_APPEND, which POSIX makes atomic for lines this small, so
two processes writing the same file never interleave a line. Secrets are masked before writing.
"""

from __future__ import annotations

import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

MASK = "***"

# Values that look like a credential, wherever they appear in a string.
_PLAIN_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9][A-Za-z0-9\-_]{6,}"),  # OpenAI / Anthropic style keys
    re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),  # JWTs
    re.compile(r"\b[0-9a-fA-F]{32,}\b"),  # long hex (lab tokens, digests)
]
_BEARER = re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9\-._~+/]+=*")  # Authorization: Bearer <token>
# Dict keys whose value is a secret regardless of its shape.
_SECRET_KEY = re.compile(r"(?i)(api[_-]?key|token(?!s)|authorization|password|passwd|secret|private[_-]?key)")


def _mask_str(text: str) -> str:
    text = _BEARER.sub(r"\1 " + MASK, text)
    for pattern in _PLAIN_PATTERNS:
        text = pattern.sub(MASK, text)
    return text


def mask(value: Any) -> Any:
    """Return a copy of value with anything that looks like a secret replaced by ***."""
    if isinstance(value, str):
        return _mask_str(value)
    if isinstance(value, dict):
        return {k: (MASK if _SECRET_KEY.search(str(k)) else mask(v)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [mask(v) for v in value]
    return value


class AuditLog:
    """One match's audit log. Each write appends one masked JSON line atomically."""

    def __init__(self, path: str | Path, match_id: str = "") -> None:
        self.path = Path(path)
        self.match_id = match_id
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, actor: str, kind: str, payload: Any) -> None:
        record = {
            "ts": datetime.now(UTC).isoformat(),
            "match_id": self.match_id,
            "actor": actor,
            "kind": kind,
            "payload": mask(payload),
        }
        line = (json.dumps(record, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, line)  # single O_APPEND write: atomic per line across processes
        finally:
            os.close(fd)

    def read(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        return [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines() if line]
