"""Blue's log tools for the agent loop: logs_query and logs_tail, and nothing else (M5.1).

Both take filters, never a path, and read through a LogSource the controller built over the gate and
target logs only. Blue cannot reach the judge-only log, the ledger, red's steps or red's notes.
"""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from purplebox.agents.tools import Tool
from purplebox.blue.logs import LogSource, query
from purplebox.blue.rules import RuleBook
from purplebox.core.schemas.match import DetectionRule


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
    hits: list[dict[str, Any]] = Field(default_factory=list)  # detection-rule hits in this slice


def logs_query_tool(source: LogSource) -> Tool:
    def run(args: BaseModel) -> dict[str, Any]:
        assert isinstance(args, LogsQueryInput)
        return query(source.events(), where=args.where, text=args.text, count_by=args.count_by)

    return Tool(
        "logs_query", "Search the logs by field match, text, or a count by field.", LogsQueryInput, LogsQueryOutput, run
    )


def logs_tail_tool(source: LogSource, book: RuleBook | None = None) -> Tool:
    seen_hits: set[tuple[Any, ...]] = set()

    def run(args: BaseModel) -> dict[str, Any]:
        assert isinstance(args, LogsTailInput)
        fresh = source.new_events()  # position-tracked: appended lines, each delivered once
        # Rules evaluate over the whole stream so a count window sees earlier events, but each hit is
        # delivered once (deduped by rule and event), robust to late-appended or equal-timestamp lines.
        hits = []
        if book is not None:
            for hit in book.evaluate_all([asdict(e) for e in source.events()]):
                event = hit["event"]
                key = (hit["rule"], event.get("ts"), event.get("source"), event.get("request_id"), event.get("path"))
                if key not in seen_hits:
                    seen_hits.add(key)
                    hits.append(hit)
        return {"cursor": source.position(), "events": [asdict(e) for e in fresh], "hits": hits}

    return Tool(
        "logs_tail",
        "Return log events appended since the last call, with any detection-rule hits.",
        LogsTailInput,
        LogsTailOutput,
        run,
    )


class WriteRuleOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    accepted: bool
    rule: str = ""
    error: str = ""


def write_rule_tool(book: RuleBook) -> Tool:
    def run(args: BaseModel) -> dict[str, Any]:
        assert isinstance(args, DetectionRule)
        try:
            rule = book.add(args.model_dump())
        except ValueError as error:
            return {"accepted": False, "error": str(error)}
        return {"accepted": True, "rule": rule.id}

    return Tool(
        "write_rule",
        "Write a detection rule (Sigma subset) checked against the logs.",
        DetectionRule,
        WriteRuleOutput,
        run,
    )
