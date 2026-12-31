"""The gate's JSON access log: one line per request, with the fields of FR-GATE-2.

Response bodies are never logged; request bodies are cut to the first 2 KB. session_hash is a
keyed hash of the login token or session cookie, with a key set at each reset, empty when the
request carries neither.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from pathlib import Path

BODY_LOG_LIMIT = 2048
_SESSION_COOKIE = re.compile(r"(?:^|;\s*)session=([^;]+)")


def session_hash(key: str, headers: dict[str, str]) -> str:
    token = headers.get("authorization", "").removeprefix("Bearer ").strip()
    if not token:
        match = _SESSION_COOKIE.search(headers.get("cookie", ""))
        token = match.group(1) if match else ""
    if not token:
        return ""
    return hmac.new(key.encode(), token.encode(), hashlib.sha256).hexdigest()[:16]


class GateLog:
    """Appends one JSON line per request. Thread-safe within a process."""

    def __init__(self, log_dir: str | Path, session_key: str) -> None:
        self.path = Path(log_dir) / "gate.jsonl"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.session_key = session_key
        self._lock = threading.Lock()

    def reset_session(self) -> None:
        """A new session-hash key at each match reset, so hashes do not carry across matches."""
        self.session_key = secrets.token_hex(16)

    def truncate(self) -> None:
        """Empty the access log so a new match's run folder holds only that match's lines. The mode is
        forced to 0o644 so the controller (a different uid) can read it when the match loop runs inside
        the controller (M6.6)."""
        with self._lock:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
            try:
                if hasattr(os, "fchmod"):  # Unix-only; on Windows O_CREAT's mode is enough
                    os.fchmod(fd, 0o644)
            finally:
                os.close(fd)

    def record(
        self,
        *,
        request_id: str,
        src_ip: str,
        headers: dict[str, str],
        method: str,
        path: str,
        query: str,
        status: int,
        req_body: bytes,
        resp_bytes: int,
        latency_ms: float,
        blocked_by: str = "",
    ) -> dict[str, object]:
        return {
            "ts": time.time(),
            "request_id": request_id,
            "src_ip": src_ip,
            "session_hash": session_hash(self.session_key, headers),
            "method": method,
            "host": headers.get("host", ""),
            "path": path,
            "query": query,
            "status": status,
            "req_bytes": len(req_body),
            "resp_bytes": resp_bytes,
            "user_agent": headers.get("user-agent", ""),
            "latency_ms": round(latency_ms, 1),
            "blocked_by": blocked_by,
            "body": req_body[:BODY_LOG_LIMIT].decode("utf-8", "replace"),
        }

    def write(self, record: dict[str, object]) -> None:
        line = (json.dumps(record, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
        with self._lock:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
            try:
                os.write(fd, line)
            finally:
                os.close(fd)
