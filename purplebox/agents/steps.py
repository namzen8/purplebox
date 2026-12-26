"""Append each agent turn as a Step line to steps.jsonl, so a match replays turn by turn (FR-AGT-4)."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from purplebox.core.schemas.match import Side, Step

RESULT_SUMMARY_LIMIT = 800


def summarize(result: dict[str, Any], limit: int = RESULT_SUMMARY_LIMIT) -> dict[str, Any]:
    """Keep a step's result small: a large result becomes a truncated text summary. request_id is
    kept whole, because the judge joins a submission to the gate time of the request a step returned
    (rejudge._submissions) and must not lose it to truncation."""
    text = json.dumps(result, ensure_ascii=False, default=str)
    if len(text) <= limit:
        return result
    summary: dict[str, Any] = {"summary": text[:limit], "truncated": True}
    if "request_id" in result:
        summary["request_id"] = result["request_id"]
    return summary


class StepLog:
    """One agent's step log for a match. Each append writes one Step as a JSON line, atomically."""

    def __init__(self, path: str | Path, match_id: str, side: Side) -> None:
        self.path = Path(path)
        self.match_id = match_id
        self.side = side
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def append(
        self,
        *,
        turn: int,
        intent: str,
        tool: str,
        input: dict[str, Any],
        result: dict[str, Any],
        tokens: int = 0,
        ms: int = 0,
        ts: datetime | None = None,
    ) -> Step:
        step = Step(
            ts=ts or datetime.now(UTC),
            match_id=self.match_id,
            side=self.side,
            turn=turn,
            intent=intent,
            tool=tool,
            input=input,
            result=summarize(result),
            tokens=tokens,
            ms=ms,
        )
        line = (step.model_dump_json() + "\n").encode("utf-8")
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, line)
        finally:
            os.close(fd)
        return step
