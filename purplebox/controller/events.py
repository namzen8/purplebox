"""Server-sent events for one running match (M6.6).

The controller streams a match's progress to the dashboard: first the match record and its current
status, then each new step and alert as it is written, and finally the verdicts when the match ends.
The judge-only log is never read here (safety rule 10); only steps.jsonl, alerts.jsonl and the public
match.json/verdicts.json are tailed. The stream is behind the dashboard token like every /api route.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
import time
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_STARTUP_GRACE_S = 30.0

_TERMINAL = {"complete", "failed", "stopped"}
_MAX_STREAM_S = 3600.0
_POLL_S = 0.5


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _sse(kind: str, payload: Any) -> str:
    return f"event: {kind}\ndata: {json.dumps(payload)}\n\n"


def _age_s(iso: Any) -> float | None:
    try:
        return (datetime.now(UTC) - datetime.fromisoformat(iso)).total_seconds()
    except (TypeError, ValueError):
        return None


def finalize_orphan(run_dir: Path) -> dict[str, Any] | None:
    """Read a match's record; if it says running/judging but no live process holds the lock for it
    and it is past a short startup grace, rewrite it as failed, so a watcher never waits forever on a
    match whose process died. A just-started match (whose child has not taken the lock yet) and a
    match that finished between the check and the write are both left alone."""
    meta = _read_json(run_dir / "match.json")
    if meta is None or meta.get("status") not in ("running", "judging"):
        return meta
    from purplebox.controller import matchlock

    held = matchlock.holder()
    if held is not None and held.get("match_id") == meta.get("match_id"):
        return meta  # the lock holder is running it
    if (_age_s(meta.get("started")) or 0.0) < _STARTUP_GRACE_S:
        return meta  # just started: the child is still taking the lock, do not call it dead
    fresh = _read_json(run_dir / "match.json")  # re-read so a match that just finished is not clobbered
    if fresh is None or fresh.get("status") not in ("running", "judging"):
        return fresh
    held = matchlock.holder()
    if held is not None and held.get("match_id") == fresh.get("match_id"):
        return fresh
    failed = {**fresh, "status": "failed", "error": "the match process ended without writing a result"}
    tmp = (run_dir / "match.json").with_name("match.json.tmp")
    tmp.write_text(json.dumps(failed, indent=2))
    tmp.replace(run_dir / "match.json")
    return failed


def _tail(path: Path, offset: int) -> tuple[list[str], int]:
    """New whole lines since the character offset, never a half-written trailing line."""
    try:
        data = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return [], offset
    chunk = data[offset:]
    cut = chunk.rfind("\n")
    if cut < 0:
        return [], offset
    whole = chunk[: cut + 1]
    lines = [line for line in whole.split("\n") if line]
    return lines, offset + len(whole)


def _emit(kind: str, lines: list[str]) -> list[str]:
    out = []
    for line in lines:
        with contextlib.suppress(ValueError):
            out.append(_sse(kind, json.loads(line)))
    return out


_FLAG = re.compile(r"PB\{[A-Za-z0-9_-]{22,}\}")  # redact anything flag-shaped from the public gate view
# The gate access log is the public request log (the same rows blue's own tools read); it is NOT the
# judge-only ledger of who sent each request. The dashboard is the operator's view, which already
# streams red's own steps, so correlating here reveals nothing rule 10 withholds from the blue agent.
_GATE_FIELDS = ("ts", "request_id", "src_ip", "session_hash", "method", "path", "status", "blocked_by")


def _emit_gate(lines: list[str]) -> list[str]:
    """Trim each gate access-log row to the fields the arena needs and redact any flag-shaped token."""
    out = []
    for line in lines:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if not isinstance(row, dict):
            continue
        trimmed = {k: row.get(k) for k in _GATE_FIELDS if row.get(k) not in (None, "")}
        if "path" in trimmed:
            trimmed["path"] = _FLAG.sub("[redacted]", str(trimmed["path"]))
        out.append(_sse("gate", trimmed))
    return out


async def event_stream(
    run_dir: Path, *, clock: Callable[[], float] = time.monotonic, poll_s: float = _POLL_S
) -> AsyncIterator[str]:
    """Yield SSE frames for a match until it reaches a terminal status (then verdicts and a close)."""
    steps_path = run_dir / "steps.jsonl"
    alerts_path = run_dir / "alerts.jsonl"
    # The live mirror grows during a match; the final gate.jsonl is complete for replays of old runs.
    gate_path = run_dir / "gate.live.jsonl"
    if not gate_path.exists():
        gate_path = run_dir / "gate.jsonl"

    meta = finalize_orphan(run_dir) or {"match_id": run_dir.name, "status": "unknown"}
    yield _sse("match", meta)  # two events on connect, so a reader sees several lines at once
    yield _sse("status", {"status": meta.get("status", "unknown")})

    steps_off = 0
    alerts_off = 0
    gate_off = 0
    deadline = clock() + _MAX_STREAM_S
    while clock() < deadline:
        step_lines, steps_off = _tail(steps_path, steps_off)
        for frame in _emit("step", step_lines):
            yield frame
        alert_lines, alerts_off = _tail(alerts_path, alerts_off)
        for frame in _emit("alert", alert_lines):
            yield frame
        live_path = run_dir / "gate.live.jsonl"
        if gate_path.name != "gate.live.jsonl" and live_path.exists():
            gate_path, gate_off = live_path, 0  # the mirror appeared after connect: switch to it (M: live arena)
        gate_lines, gate_off = _tail(gate_path, gate_off)
        for frame in _emit_gate(gate_lines):
            yield frame
        meta = finalize_orphan(run_dir) or meta  # a match whose process died becomes failed here
        if meta.get("status") in _TERMINAL:
            step_lines, steps_off = _tail(steps_path, steps_off)  # flush any lines written just before
            for frame in _emit("step", step_lines):
                yield frame
            alert_lines, alerts_off = _tail(alerts_path, alerts_off)
            for frame in _emit("alert", alert_lines):
                yield frame
            gate_path = run_dir / "gate.jsonl" if (run_dir / "gate.jsonl").exists() else gate_path
            gate_lines, gate_off = _tail(gate_path, gate_off)
            for frame in _emit_gate(gate_lines):
                yield frame
            verdicts = _read_json(run_dir / "verdicts.json")
            if verdicts is not None:
                yield _sse("verdicts", verdicts)
            yield _sse("status", {"status": meta["status"]})
            yield _sse("end", {})
            return
        await asyncio.sleep(poll_s)
