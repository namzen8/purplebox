"""Blue's log tools for the agent loop: logs_query and logs_tail, and nothing else (M5.1).

Both take filters, never a path, and read through a LogSource the controller built over the gate and
target logs only. Blue cannot reach the judge-only log, the ledger, red's steps or red's notes.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from purplebox.agents.tools import Tool
from purplebox.blue.logs import LogSource, query, tail


class LogsQueryInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    where: dict[str, str] = Field(default_factory=dict)  # exact field matches
    text: str = ""  # substring over path, query and request body
    count_by: str | None = None  # a field to count by instead of listing events


class LogsQueryOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    total: int
    events: list[dict[str, Any]] | None = None
    counts: dict[str, int] | None = None


class LogsTailInput(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LogsTailOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    cursor: float
    events: list[dict[str, Any]]


def logs_query_tool(source: LogSource) -> Tool:
    def run(args: BaseModel) -> dict[str, Any]:
        assert isinstance(args, LogsQueryInput)
        return query(source.events(), where=args.where, text=args.text, count_by=args.count_by)

    return Tool(
        "logs_query", "Search the logs by field match, text, or a count by field.", LogsQueryInput, LogsQueryOutput, run
    )


def logs_tail_tool(source: LogSource) -> Tool:
    cursor = {"ts": 0.0}

    def run(args: BaseModel) -> dict[str, Any]:
        assert isinstance(args, LogsTailInput)
        out = tail(source.events(), after_ts=cursor["ts"])
        cursor["ts"] = out["cursor"]
        return out

    return Tool("logs_tail", "Return log events new since the last call.", LogsTailInput, LogsTailOutput, run)
