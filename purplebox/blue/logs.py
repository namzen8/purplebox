"""Blue's read-only window on the logs (M5.1, FR-BLUE-2).

Blue sees only the gate access log and the target's own log, normalised into one event shape, from
the match's start onward, with any flag-shaped token replaced by [redacted]. It can never reach the
judge-only log, the ledger, red's steps or red's notes: the tools take filters, never a path, and a
LogSource is built by the controller over exactly these two files.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

# A flag is PB{ followed by at least 22 url-safe base64 chars; redact anything flag-shaped, so even a
# token that is not this match's planted flag never reaches blue (FR-BLUE-2).
_FLAG = re.compile(r"PB\{[A-Za-z0-9_-]{22,}\}")
REDACTED = "[redacted]"
_MAX_EVENTS = 200  # a query returns at most this many events (counts are unbounded)
_BODY_MAX = 300  # request/response bodies are truncated in tool output so one busy stretch cannot flood blue


def compact(row: dict[str, Any]) -> dict[str, Any]:
    """A token-lean view of a log event for the agent: long bodies are truncated and empty/zero fields
    are dropped. This changes only what blue reads, never which events are counted as observed (the
    caller updates the seen set from the full events), so the v2 base rate is unaffected (FR-JDG-9)."""
    out: dict[str, Any] = {}
    for key, value in row.items():
        if key == "body" and isinstance(value, str) and len(value) > _BODY_MAX:
            value = value[:_BODY_MAX] + "…"
        if key not in ("ts", "source") and value in ("", 0):
            continue  # omit empty strings and zeroes to shrink the payload
        out[key] = value
    return out


@dataclass(frozen=True)
class LogEvent:
    ts: float
    source: str  # "gate" or "target"
    request_id: str = ""
    src_ip: str = ""
    session_hash: str = ""
    method: str = ""
    path: str = ""
    query: str = ""
    status: int = 0
    blocked_by: str = ""
    user_agent: str = ""
    body: str = ""


def _redact(value: Any, flags: Iterable[str]) -> Any:
    if not isinstance(value, str):
        return value
    for flag in flags:
        if flag:
            value = value.replace(flag, REDACTED)
    return _FLAG.sub(REDACTED, value)


def _event_from_gate(row: dict[str, Any], flags: Iterable[str]) -> LogEvent:
    flags = list(flags)
    return LogEvent(
        ts=float(row.get("ts", 0.0)),
        source="gate",
        request_id=str(row.get("request_id", "")),
        src_ip=str(row.get("src_ip", "")),
        session_hash=str(row.get("session_hash", "")),
        method=str(row.get("method", "")),
        path=str(_redact(row.get("path", ""), flags)),
        query=str(_redact(row.get("query", ""), flags)),
        status=int(row.get("status", 0)),
        blocked_by=str(row.get("blocked_by", "")),
        user_agent=str(row.get("user_agent", "")),
        body=str(_redact(row.get("body", ""), flags)),
    )


def _event_from_target(row: dict[str, Any], flags: Iterable[str]) -> LogEvent:
    flags = list(flags)
    return LogEvent(
        ts=float(row.get("ts", 0.0)),
        source="target",
        method=str(row.get("method", "")),
        path=str(_redact(row.get("path", ""), flags)),
        query=str(_redact(row.get("query", ""), flags)),
        status=int(row.get("status", 0)),
    )


def load_events(
    gate_rows: Iterable[dict[str, Any]],
    target_rows: Iterable[dict[str, Any]],
    *,
    since_ts: float,
    flags: Iterable[str] = (),
) -> list[LogEvent]:
    """Normalise and redact both logs, keeping only events at or after the match start, by time."""
    flags = list(flags)
    events = [_event_from_gate(r, flags) for r in gate_rows] + [_event_from_target(r, flags) for r in target_rows]
    kept = [e for e in events if e.ts >= since_ts]
    return sorted(kept, key=lambda e: e.ts)


def query(
    events: list[LogEvent], *, where: dict[str, Any] | None = None, text: str = "", count_by: str | None = None
) -> dict[str, Any]:
    """Filter by exact field match and/or a substring over path, query and body; or count by a field."""
    where = where or {}
    selected = []
    for event in events:
        row = asdict(event)
        if any(str(row.get(field, "")) != str(value) for field, value in where.items()):
            continue
        if text and text not in (event.path + " " + event.query + " " + event.body):
            continue
        selected.append(event)
    if count_by is not None:
        counts: dict[str, int] = {}
        for event in selected:
            key = str(asdict(event).get(count_by, ""))
            counts[key] = counts.get(key, 0) + 1
        return {"total": len(selected), "counts": counts}
    return {"total": len(selected), "events": [compact(asdict(e)) for e in selected[:_MAX_EVENTS]]}


def read_body(events: list[LogEvent], *, request_id: str, offset: int = 0, limit: int = _BODY_MAX) -> dict[str, Any]:
    """A bounded window over one gate request's already-redacted body, so blue can page past the
    truncation compact() applies in tail/query output. Flags are redacted at load (_event_from_gate),
    so the window is safe. Each call returns at most _BODY_MAX characters; blue advances offset to read
    the rest. This only re-reads a request blue was already shown, so the v2 base rate is unaffected."""
    limit = max(1, min(int(limit), _BODY_MAX))
    offset = max(0, int(offset))
    match = next((e for e in events if e.source == "gate" and e.request_id == str(request_id)), None)
    if match is None:
        return {"found": False, "request_id": str(request_id), "offset": offset, "body": "", "more": False}
    window = match.body[offset : offset + limit]
    return {
        "found": True,
        "request_id": match.request_id,
        "offset": offset,
        "body": window,
        "more": offset + limit < len(match.body),
    }


class LogSource:
    """The two files blue may read, chosen by the controller. Blue never names a path itself."""

    def __init__(
        self, gate_path: str | Path, target_path: str | Path, *, match_start: float, flags: Iterable[str] = ()
    ):
        self._gate_path = Path(gate_path)
        self._target_path = Path(target_path)
        self._match_start = match_start
        self._flags = list(flags)
        self._consumed = {"gate": 0, "target": 0}  # lines already delivered by new_events, per file

    def _rows(self, path: Path) -> list[dict[str, Any]]:
        if not path.exists():
            return []
        rows = []
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                with_suppress = _safe_json(line)
                if isinstance(with_suppress, dict):
                    rows.append(with_suppress)
        return rows

    def events(self) -> list[LogEvent]:
        return load_events(
            self._rows(self._gate_path), self._rows(self._target_path), since_ts=self._match_start, flags=self._flags
        )

    def new_events(self) -> list[LogEvent]:
        """Events from lines appended since the last call, tracked by file position so none are lost:
        equal timestamps, a late-appended line and bursts past any size cap are all delivered exactly
        once (a ts cursor dropped all three). Pre-start lines are consumed but filtered out."""
        gate_rows = self._rows(self._gate_path)
        target_rows = self._rows(self._target_path)
        gate_new = gate_rows[self._consumed["gate"] :]
        target_new = target_rows[self._consumed["target"] :]
        self._consumed["gate"] = len(gate_rows)
        self._consumed["target"] = len(target_rows)
        return load_events(gate_new, target_new, since_ts=self._match_start, flags=self._flags)

    def position(self) -> float:
        """A monotonic marker of how many lines have been delivered, for the tail cursor field."""
        return float(self._consumed["gate"] + self._consumed["target"])

    def size(self) -> int:
        """Total lines on disk right now, without consuming any; the wake driver's watermark reads
        this to tell that new events exist, without touching the logs_tail cursor blue reads from."""
        return len(self._rows(self._gate_path)) + len(self._rows(self._target_path))


def _safe_json(line: str) -> Any:
    try:
        return json.loads(line)
    except ValueError:
        return None
