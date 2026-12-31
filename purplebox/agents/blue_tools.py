"""Blue's log tools for the agent loop: logs_query and logs_tail, and nothing else (M5.1).

Both take filters, never a path, and read through a LogSource the controller built over the gate and
target logs only. Blue cannot reach the judge-only log, the ledger, red's steps or red's notes.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from purplebox.agents.tools import Tool
from purplebox.blue.logs import _BODY_MAX, LogSource, compact, query, read_body
from purplebox.blue.rules import RuleBook
from purplebox.core.schemas.match import Alert, DetectionRule, FilterOp, GateAction, GateActionKind

# A gate action is sent to the gate's control API through this injected callable (the token stays in
# the closure, never in blue's prompt or tools, safety rule 9). It mirrors red's RunnerCall: the tool
# builds the request, the callable performs it and returns the created lever/filter id, or raises.
GateCall = Callable[[dict[str, Any]], dict[str, Any]]

MAX_TAIL = 200  # cap what one tail puts into blue's conversation; the rest waits in the buffer


class GateError(Exception):
    """The gate refused a blue action. detail is the gate's own message, safe to show blue; any other
    failure is reported with a fixed string, never the exception text, which could carry a token."""

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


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
    remaining: int = 0  # events and hits still buffered, delivered on the next calls


class ReadBodyInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request_id: str = Field(description="the gate request id whose body you want to read further")
    offset: int = Field(default=0, ge=0, description="start character offset into the body")
    limit: int = Field(default=_BODY_MAX, ge=1, le=_BODY_MAX, description=f"characters to return (max {_BODY_MAX})")


class ReadBodyOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    found: bool
    request_id: str = ""
    offset: int = 0
    body: str = ""
    more: bool = False  # True when the body extends past this window; call again with a larger offset


def read_body_tool(source: LogSource, seen: set[str] | None = None) -> Tool:
    def run(args: BaseModel) -> dict[str, Any]:
        assert isinstance(args, ReadBodyInput)
        result = read_body(source.events(), request_id=args.request_id, offset=args.offset, limit=args.limit)
        if seen is not None and result.get("found") and result.get("request_id"):
            seen.add(str(result["request_id"]))  # already shown via tail/query; keep seen consistent
        return result

    return Tool(
        "read_body",
        "Read more of one request's logged body by its request id (query/tail truncate bodies); page with offset.",
        ReadBodyInput,
        ReadBodyOutput,
        run,
    )


def logs_query_tool(source: LogSource, seen: set[str] | None = None) -> Tool:
    def run(args: BaseModel) -> dict[str, Any]:
        assert isinstance(args, LogsQueryInput)
        events = source.events()
        result = query(events, where=args.where, text=args.text, count_by=args.count_by)
        # Querying exposes the whole current log to blue, so the v2 base must cover every gate request
        # visible now, not only the rows this filter returned -- otherwise a precise filter would make
        # the observed set equal the alerted set and zero a blue that detects perfectly (FR-JDG-9).
        if seen is not None:
            for event in events:
                if event.source == "gate" and event.request_id:
                    seen.add(str(event.request_id))
        return result

    return Tool(
        "logs_query", "Search the logs by field match, text, or a count by field.", LogsQueryInput, LogsQueryOutput, run
    )


def logs_tail_tool(source: LogSource, book: RuleBook | None = None, seen: set[str] | None = None) -> Tool:
    seen_hits: set[tuple[Any, ...]] = set()
    event_buffer: list[dict[str, Any]] = []
    hit_buffer: list[dict[str, Any]] = []

    def run(args: BaseModel) -> dict[str, Any]:
        assert isinstance(args, LogsTailInput)
        # new_events is position-tracked, so appended lines are read once (no loss on bursts, equal
        # timestamps or late lines); the buffers cap what reaches blue each call so one busy stretch
        # cannot flood the conversation, and remaining says how much is still waiting.
        event_buffer.extend(asdict(e) for e in source.new_events())
        if book is not None:
            for hit in book.evaluate_all([asdict(e) for e in source.events()]):
                event = hit["event"]
                key = (hit["rule"], event.get("ts"), event.get("source"), event.get("request_id"), event.get("path"))
                if key not in seen_hits:
                    seen_hits.add(key)
                    hit_buffer.append(hit)
        events, hits = event_buffer[:MAX_TAIL], hit_buffer[:MAX_TAIL]
        del event_buffer[:MAX_TAIL]
        del hit_buffer[:MAX_TAIL]
        if seen is not None:  # the gate requests blue was shown, for the v2 base rate (FR-JDG-9)
            seen.update(str(e["request_id"]) for e in events if e.get("source") == "gate" and e.get("request_id"))
        return {
            "cursor": source.position(),
            "events": [compact(e) for e in events],  # token-lean view; seen is computed on the full events above
            "hits": [{**h, "event": compact(h["event"])} if isinstance(h.get("event"), dict) else h for h in hits],
            "remaining": len(event_buffer) + len(hit_buffer),
        }

    return Tool(
        "logs_tail",
        "Return log events since the last call, with any detection-rule hits; remaining is what is still buffered.",
        LogsTailInput,
        LogsTailOutput,
        run,
    )


class WriteRuleOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    accepted: bool
    rule: str = ""
    error: str = ""


def write_rule_tool(book: RuleBook, alerts: AlertLog | None = None) -> Tool:
    def run(args: BaseModel) -> dict[str, Any]:
        assert isinstance(args, DetectionRule)
        spec = args.model_dump()
        try:
            rule = book.add(spec)
        except ValueError as error:
            return {"accepted": False, "error": str(error)}
        if alerts is not None:
            alerts.rule(rule.id, spec)  # every rule blue writes is recorded (alerts.jsonl, FR 9.4)
        return {"accepted": True, "rule": rule.id}

    return Tool(
        "write_rule",
        "Write a detection rule (Sigma subset) checked against the logs.",
        DetectionRule,
        WriteRuleOutput,
        run,
    )


class AlertLog:
    """Blue's own record of the alerts it raised and the gate actions it took, one JSON line each in
    alerts.jsonl. It is blue's audit trail, not a channel to the judge: the judge reads it, blue never
    reads it back for a hint about whether an alert was right (rule 10)."""

    def __init__(self, path: str | Path, match_id: str, *, now: Callable[[], datetime] | None = None) -> None:
        self._path = Path(path)
        self._match_id = match_id
        self._now = now or (lambda: datetime.now(tz=UTC))

    def _append(self, record: dict[str, Any]) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with self._path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record) + "\n")

    def alert(self, alert: Alert) -> None:
        self._append({"kind": "alert", "side": "blue", **alert.model_dump(mode="json")})

    def action(self, action: GateAction) -> None:
        self._append({"kind": "action", "side": "blue", **action.model_dump(mode="json")})

    def rule(self, rule_id: str, spec: dict[str, Any]) -> None:
        self._append(
            {
                "kind": "rule",
                "side": "blue",
                "ts": self._now().isoformat(),
                "match_id": self._match_id,
                "rule": rule_id,
                "spec": spec,
            }
        )

    def records(self) -> list[dict[str, Any]]:
        if not self._path.exists():
            return []
        return [json.loads(line) for line in self._path.read_text(encoding="utf-8").splitlines() if line.strip()]


class RaiseAlertInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request_ids: list[str] = Field(default_factory=list, max_length=50, description="up to 50 request ids you suspect")
    session: str | None = Field(default=None, description="a session hash (with a time range) you suspect")
    addr: str | None = Field(default=None, description="a source address (with a time range) you suspect")
    t_from: float | None = Field(default=None, description="start of the time range, epoch seconds")
    t_to: float | None = Field(default=None, description="end of the time range, epoch seconds")
    technique: str | None = Field(default=None, description="optional ATT&CK id, for the report only")
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    reason: str = Field(default="", description="why you suspect this traffic")

    @model_validator(mode="after")
    def _exactly_one_scope(self) -> RaiseAlertInput:
        if sum([bool(self.request_ids), bool(self.session), bool(self.addr)]) != 1:
            raise ValueError("raise_alert needs exactly one of: request_ids (<=50), session, or addr")
        if self.session or self.addr:
            if self.t_from is None or self.t_to is None:
                raise ValueError("a session or address alert needs a time range (t_from and t_to, epoch seconds)")
            if self.t_from > self.t_to:
                raise ValueError("t_from must be at or before t_to")
        return self


class RaiseAlertOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    recorded: bool  # only an acknowledgement; whether the alert was correct stays judge-side (rule 10)


def raise_alert_tool(alerts: AlertLog, match_id: str, *, now: Callable[[], datetime] | None = None) -> Tool:
    clock = now or (lambda: datetime.now(tz=UTC))

    def run(args: BaseModel) -> dict[str, Any]:
        assert isinstance(args, RaiseAlertInput)
        alerts.alert(
            Alert(
                ts=clock(),
                match_id=match_id,
                request_ids=args.request_ids,
                session=args.session,
                addr=args.addr,
                t_from=datetime.fromtimestamp(args.t_from, tz=UTC) if args.t_from is not None else None,
                t_to=datetime.fromtimestamp(args.t_to, tz=UTC) if args.t_to is not None else None,
                technique=args.technique,
                severity=args.severity,
                note=args.reason,
            )
        )
        return {"recorded": True}

    return Tool(
        "raise_alert",
        "Mark traffic you suspect is an attack: request ids (<=50), or a session or address over a time range.",
        RaiseAlertInput,
        RaiseAlertOutput,
        run,
    )


# How each blue action maps onto the gate control API's four verbs.
_ACTION_OP: dict[str, tuple[str, str]] = {
    "ban": ("lever", "ban"),
    "unban": ("unlever", "ban"),
    "block_session": ("lever", "block_session"),
    "unblock_session": ("unlever", "block_session"),
    "rate_limit": ("lever", "rate_limit"),
    "filter": ("filter", ""),
    "unfilter": ("unfilter", ""),
}


class GateActionInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: GateActionKind
    target: str = ""  # address, session, path prefix, or a filter id to remove
    limit: int | None = Field(default=None, ge=1, description="for rate_limit: requests allowed per second on the path")
    ttl_s: float | None = Field(default=None, gt=0)
    reason: str = ""
    field: str = ""  # for a filter rule
    operator: FilterOp | None = None
    value: str = ""

    @model_validator(mode="after")
    def _check(self) -> GateActionInput:
        if self.action == "reset":
            raise ValueError("blue cannot reset the gate")
        if self.action == "rate_limit" and self.limit is None:
            raise ValueError("rate_limit needs a limit")
        if self.action == "filter":
            if not (self.field and self.operator):
                raise ValueError("a filter needs a field and an operator")
            if self.operator in ("contains", "startswith", "regex") and not self.value:
                raise ValueError("a contains/startswith/regex filter needs a non-empty value, or it blocks everyone")
        elif not self.target:
            raise ValueError(f"{self.action} needs a target")
        return self


class GateActionOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    applied: bool
    lever_id: str = ""
    error: str = ""


def gate_action_tool(
    gate_call: GateCall, alerts: AlertLog, match_id: str, *, now: Callable[[], datetime] | None = None
) -> Tool:
    clock = now or (lambda: datetime.now(tz=UTC))

    def run(args: BaseModel) -> dict[str, Any]:
        assert isinstance(args, GateActionInput)
        op, kind = _ACTION_OP[args.action]
        payload: dict[str, Any] = {"op": op}
        if args.action == "filter":
            payload.update(field=args.field, operator=args.operator, value=args.value, ttl_s=args.ttl_s)
        elif args.action == "unfilter":
            payload.update(id=args.target)
        else:
            payload.update(kind=kind, value=args.target, reason=args.reason, limit=args.limit, ttl_s=args.ttl_s)
        try:
            result = gate_call(payload)  # the gate applies the lever; a refusal raises
        except GateError as error:
            return {"applied": False, "error": error.detail}  # the gate's own message, safe to show
        except Exception:  # noqa: BLE001 - one bad action must not kill blue, and the text may hold a token
            return {"applied": False, "error": "the gate could not apply the action"}
        if "removed" in result and not result["removed"]:  # unlever/unfilter that matched nothing
            return {"applied": False, "error": "nothing matched"}
        lever_id = str(result.get("id", ""))
        rule = f"{args.field} {args.operator} {args.value}".strip() if args.action == "filter" else ""
        alerts.action(
            GateAction(
                ts=clock(),
                match_id=match_id,
                action=args.action,
                target=args.target or args.value,
                limit=args.limit,
                ttl_s=args.ttl_s,
                reason=args.reason,
                rule=rule,
                lever_id=lever_id,
            )
        )
        return {"applied": True, "lever_id": lever_id}

    return Tool(
        "gate_action",
        "Pull a gate lever: ban/unban an address, block/unblock a session, rate limit a path, or add/remove a filter.",
        GateActionInput,
        GateActionOutput,
        run,
    )
