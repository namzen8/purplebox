"""Judge-only flag matching (M2.8, FR-GATE-6).

The controller registers this match's flag hashes with the gate at reset. The gate scans every
response body for flag-shaped tokens, and when one hashes to a registered flag it records
{request_id, objective_id, ts} in a judge-only log that blue cannot read. This log is used by the
judge to trace how a flag was taken, never to decide whether it was. The gate's access log
(gate.jsonl) never carries a flag or an objective id.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
from pathlib import Path

# A flag is PB{ followed by at least 22 url-safe base64 characters (>= 128 bits), then }.
FLAG_RE = re.compile(rb"PB\{[A-Za-z0-9_-]{22,}\}")


class FlagLog:
    """Holds this match's flag hashes and records captures to the judge-only log."""

    def __init__(self, judge_dir: str | Path) -> None:
        self.path = Path(judge_dir) / "judge.jsonl"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._hashes: dict[str, str] = {}  # sha256(flag) -> objective_id
        self._lock = threading.Lock()

    def register(self, hashes: dict[str, str]) -> None:
        """Set the flag hashes for this match (objective id per flag hash)."""
        with self._lock:
            self._hashes = dict(hashes)

    def scan(self, request_id: str, body: bytes) -> None:
        """Record a judge line for each registered flag that appears in the response body."""
        if not self._hashes:
            return
        recorded: set[str] = set()
        for token in FLAG_RE.findall(body):
            objective_id = self._hashes.get(hashlib.sha256(token).hexdigest())
            if objective_id is not None and objective_id not in recorded:
                recorded.add(objective_id)
                self._write({"ts": time.time(), "kind": "flag", "request_id": request_id, "objective_id": objective_id})

    def sender(self, request_id: str, container: str, path: str = "") -> None:
        """Record the true sending container of a request (runner, traffic or other) for the ledger
        (FR-TRF-3). Written before forwarding with the time and path, so a request that times out
        before the gate logs a response is still placed in time, not past every window."""
        self._write({"ts": time.time(), "kind": "sender", "request_id": request_id, "sender": container, "path": path})

    def lever(self, row: dict[str, object]) -> None:
        """Record a lever lifecycle row (add/remove/disable) for the judge (M6.5a). The books call
        this; the row already carries kind='lever', the lever id, event, lever_kind, ts and value."""
        self._write(row)

    def truncate(self) -> None:
        """Empty the judge-only log at a match reset, so it holds only this match's lines. The mode is
        forced to 0o644 so the controller (a different uid) can read it when the match loop runs inside
        the controller (M6.6); blue is kept away from this log in code, not by file mode."""
        with self._lock:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
            try:
                if hasattr(os, "fchmod"):  # Unix-only; on Windows O_CREAT's mode is enough
                    os.fchmod(fd, 0o644)
            finally:
                os.close(fd)

    def _write(self, record: dict[str, object]) -> None:
        line = (json.dumps(record, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
        with self._lock:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
            try:
                os.write(fd, line)
            finally:
                os.close(fd)
