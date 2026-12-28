"""Blue's gate levers: ban an address, block a session, or rate-limit a path (M5.2, FR-GATE-3).

Each lever is one record with a kind, the scope it acts on, a reason, an optional expiry and an id;
a request a lever answers never reaches the target and carries that lever's id in blocked_by. Levers
are decisions kept apart from the proxy that enforces them (the CrowdSec split): the gate asks the
book "does any lever answer this request?" on every request. The book is in memory and a match reset
clears it.
"""

from __future__ import annotations

import contextlib
import itertools
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

BAN = "ban"
BLOCK_SESSION = "block_session"
RATE_LIMIT = "rate_limit"
_KINDS = {BAN, BLOCK_SESSION, RATE_LIMIT}


@dataclass(frozen=True)
class Lever:
    id: str
    kind: str
    value: str  # the address, session hash or path prefix the lever acts on
    reason: str
    limit: int | None = None  # requests per second, for rate_limit
    expiry: float | None = None  # absolute epoch when the lever stops applying (None: no expiry)


class LeverBook:
    """Holds the active levers and answers whether one applies to a request."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._levers: dict[str, Lever] = {}
        self._hits: dict[str, list[float]] = {}  # rate-limit timestamps per (lever, source)
        self._ids = itertools.count(1)
        self.journal: Callable[[dict[str, object]], None] | None = None  # the gate logs lifecycle rows

    def _emit(self, row: dict[str, object]) -> None:
        """Send a lifecycle row to the judge log if a journal is wired. Called while holding the lock
        so the log order matches the state change; a log failure never breaks a lever."""
        journal = self.journal
        if journal is not None:
            with contextlib.suppress(OSError):
                journal(row)

    def add(self, kind: str, value: str, reason: str, *, limit: int | None = None, ttl_s: float | None = None) -> Lever:
        if kind not in _KINDS:
            raise ValueError(f"unknown lever kind {kind!r}")
        if kind == RATE_LIMIT and (limit is None or limit < 1):
            raise ValueError("rate_limit needs a limit of at least 1 request per second")
        now = time.time()
        with self._lock:
            lever = Lever(
                id=f"lever-{next(self._ids)}",
                kind=kind,
                value=value,
                reason=reason,
                limit=limit,
                expiry=(now + ttl_s) if ttl_s else None,
            )
            self._levers[lever.id] = lever
            self._emit(
                {
                    "kind": "lever",
                    "id": lever.id,
                    "event": "add",
                    "lever_kind": kind,
                    "ts": now,
                    "value": value,
                    "until": lever.expiry,
                }
            )
            return lever

    def remove(self, kind: str, value: str) -> int:
        """Remove every lever of this kind on this value (unban, unblock_session). Returns the count."""
        now = time.time()
        with self._lock:
            gone = [lid for lid, lv in self._levers.items() if lv.kind == kind and lv.value == value]
            for lid in gone:
                self._levers.pop(lid, None)
                self._hits.pop(lid, None)
                self._emit(
                    {"kind": "lever", "id": lid, "event": "remove", "lever_kind": kind, "ts": now, "value": value}
                )
            return len(gone)

    def reset(self) -> None:
        with self._lock:
            self._levers.clear()
            self._hits.clear()

    def active(self, now: float | None = None) -> list[Lever]:
        now = now if now is not None else time.time()
        with self._lock:
            return [lv for lv in self._levers.values() if lv.expiry is None or lv.expiry > now]

    def answer(self, *, src_ip: str, session_hash: str, path: str, now: float | None = None) -> tuple[str, int] | None:
        """The (lever id, status) that answers this request, or None to forward it. 403 bans and session
        blocks take precedence over a 429 rate limit."""
        now = now if now is not None else time.time()
        levers = self.active(now)
        for lever in levers:
            if lever.kind == BAN and lever.value == src_ip:
                return lever.id, 403
            if lever.kind == BLOCK_SESSION and session_hash and lever.value == session_hash:
                return lever.id, 403
        for lever in levers:
            if lever.kind == RATE_LIMIT and path.startswith(lever.value):
                key = lever.id + "|" + src_ip
                with self._lock:
                    window = [t for t in self._hits.get(key, []) if t > now - 1.0]
                    window.append(now)
                    self._hits[key] = window
                    over = lever.limit is not None and len(window) > lever.limit
                if over:
                    return lever.id, 429
        return None
