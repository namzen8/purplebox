"""Replay-red mode: resend a recorded baseline's red requests against a live blue (M6.9, FR-ARN-7).

The attacker is then fixed and free, so blue models compare cheaply and without provider blocks. The
recorded requests go through the runner exactly as live red's do (allowlist, rate cap and damage guard
still apply, M4.1), at their original timing, on the same seed. submit_flag is never replayed: the same
seed plants the same flags, so resending a submission would verify a flag red did not take again.

Whether each objective counts as captured is decided in the judge (rejudge._replay_submissions) from
the recording's transcript (replay.json) and the replay's own gate/judge logs, so rejudge reproduces
the verdict from the run folder alone (FR-JDG-7). This module only re-sends and records; it reads no
flag values and writes none.
"""

from __future__ import annotations

import hashlib
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from purplebox.agents.red_tools import HttpRequestInput
from purplebox.agents.runtime import AgentRun, AgentStep
from purplebox.judge import ledger as ledger_mod

RunnerCall = Callable[[dict[str, Any]], dict[str, Any]]


def _epoch(ts: Any) -> float | None:
    if ts is None:
        return None
    if isinstance(ts, int | float):
        return float(ts)
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


@dataclass(frozen=True)
class RecordedRequest:
    """One recorded red http_request: the tool input to resend, its recorded offset, and the gate's
    judge-only facts about the recorded response (path, status, which objectives' flags it carried)."""

    input: dict[str, Any]
    offset_s: float  # seconds after the first recorded request
    path: str
    status: int
    flags: tuple[str, ...]  # objective ids whose flag the recorded response contained
    recorded_id: str


@dataclass
class Recording:
    requests: list[RecordedRequest]
    submissions: list[dict[str, Any]]  # [{objective_id, after_index}] in recorded order
    captured: list[str]  # objectives red took in the recording (the only ones eligible in a replay)


def load_recording(base_dir: str | Path, flag_hashes: dict[str, str]) -> Recording:
    """Read a baseline run folder into the ordered red requests, the submission positions and the
    captured set. Recorded statuses come from the gate access log and flag-bearing responses from the
    judge-only flag log, both joined to red's steps by request id (the judge's own join, _requests)."""
    base_dir = Path(base_dir)
    steps = [s for s in ledger_mod.read_jsonl(base_dir / "steps.jsonl") if s.get("side") == "red"]
    gate: dict[str, tuple[str, int]] = {}
    for row in ledger_mod.read_jsonl(base_dir / "gate.jsonl"):
        rid = row.get("request_id")
        if rid is not None:
            gate[rid] = (str(row.get("path", "")), int(row.get("status", 0)))
    flags_by_id: dict[str, list[str]] = {}
    for line in ledger_mod.read_jsonl(base_dir / "judge.jsonl"):
        if line.get("kind") == "flag" and line.get("request_id"):
            flags_by_id.setdefault(line["request_id"], []).append(line["objective_id"])

    recorded: list[RecordedRequest] = []
    submissions: list[dict[str, Any]] = []
    first: float | None = None
    for step in steps:
        tool = step.get("tool")
        if tool == "http_request":
            result = step.get("result")
            rid = result.get("request_id") if isinstance(result, dict) else None
            if not rid:  # a step the runner refused (bad host, damage guard): it never reached the gate, so skip it
                continue
            ts = _epoch(step.get("ts"))
            if first is None and ts is not None:
                first = ts
            path, status = gate.get(rid or "", ("", 0))
            recorded.append(
                RecordedRequest(
                    input=dict(step.get("input") or {}),
                    offset_s=max(0.0, ts - first) if (ts is not None and first is not None) else 0.0,
                    path=path,
                    status=status,
                    flags=tuple(flags_by_id.get(rid or "", [])),
                    recorded_id=rid or "",
                )
            )
        elif tool == "submit_flag":
            flag = str((step.get("input") or {}).get("flag", ""))
            oid = flag_hashes.get(hashlib.sha256(flag.encode()).hexdigest()) if flag else None
            if oid and recorded:
                submissions.append({"objective_id": oid, "after_index": len(recorded) - 1})
    captured = sorted({s["objective_id"] for s in submissions})
    return Recording(requests=recorded, submissions=submissions, captured=captured)


def replay_recording(
    recording: Recording,
    send: RunnerCall,
    append_step: Callable[[AgentStep], None] | None = None,
    *,
    clock: Callable[[], float] = time.time,
    sleep: Callable[[float], Any] = time.sleep,
) -> tuple[AgentRun, list[str | None], list[int]]:
    """Resend every recorded request through the runner at its recorded offset (never a catch-up
    burst, so the recording's own pace keeps it under the rate cap). Returns an AgentRun for the
    match loop's bookkeeping, the replay gate request id per recorded request (None when the runner
    refused or dropped it), and the indices that failed to re-send -- a replay fidelity failure."""
    start = clock()
    replay_ids: list[str | None] = []
    unsent: list[int] = []
    steps: list[AgentStep] = []
    for turn, rr in enumerate(recording.requests, start=1):
        wait = (start + rr.offset_s) - clock()
        if wait > 0:
            sleep(wait)
        try:
            args = HttpRequestInput(**rr.input)  # re-validate; never trust a recorded input blindly (rule 8)
        except Exception:  # noqa: BLE001 - a malformed recorded input is simply not re-sent
            replay_ids.append(None)
            unsent.append(turn - 1)
            continue
        result = send({"tool": "http_request", **args.model_dump()})
        result = result if isinstance(result, dict) else {}
        rid = result.get("request_id")
        replay_ids.append(rid)
        if not rid:
            unsent.append(turn - 1)
        step = AgentStep(
            turn=turn,
            intent="replay recorded request",
            tool="http_request",
            input=args.model_dump(),
            result=result,
            ok=bool(rid),
            ts=clock(),
        )
        steps.append(step)
        if append_step is not None:
            append_step(step)
    return AgentRun(steps=steps, stop_reason="done", final_text=""), replay_ids, unsent


def replay_record(recording: Recording, replay_ids: list[str | None], recorded_match: str) -> dict[str, Any]:
    """The replay.json body: the recording's transcript (paths, statuses, flag-bearing positions and
    submission positions) joined to the replay's own request ids, with no flag values. rejudge reads
    it to decide, from the replay's logs alone, which captured objectives survived the defender."""
    return {
        "recorded_match": recorded_match,
        "captured": list(recording.captured),
        "requests": [
            {
                "path": rr.path,
                "status": rr.status,
                "flags": list(rr.flags),
                "replay_request_id": replay_ids[i] if i < len(replay_ids) else None,
            }
            for i, rr in enumerate(recording.requests)
        ],
        "submissions": list(recording.submissions),
    }
