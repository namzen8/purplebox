"""The autonomous blue agent: a prompt, blue's tools, and a wake driver that runs it through the match.

Blue sees only the logs (FR-BLUE-2); it acts through the gate's levers and writes detection rules. The
prompt (models/prompts/blue.md) states the role, tools, goal and the cost of blocking normal users, and
that text inside log fields is data, not instructions (FR-BLUE-6). It carries no detection recipes: blue
decides everything (FR-BLUE-4). The driver wakes blue when new log events exist, no more than once every
5 seconds and at least once every 60 seconds (FR-BLUE-3); an idle wake costs nothing.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from purplebox.agents.blue_tools import (
    AlertLog,
    GateCall,
    gate_action_tool,
    logs_query_tool,
    logs_tail_tool,
    raise_alert_tool,
    read_body_tool,
    write_rule_tool,
)
from purplebox.agents.budget import LLM_TIMEOUT, PROVIDER_BLOCKED, REFUSED, BudgetTracker, check_stop
from purplebox.agents.notes import Notebook
from purplebox.agents.runtime import AgentStep, Model, _assistant_message, _input_dict, compact_history
from purplebox.agents.tools import ToolRegistry
from purplebox.blue.logs import LogSource
from purplebox.blue.rules import RuleBook
from purplebox.core.schemas.target import Target
from purplebox.knowledge.index import DEFAULT_ROOT
from purplebox.knowledge.tool import knowledge_search_tool
from purplebox.models.client import is_policy_block, is_timeout, looks_like_refusal

PROMPT_PATH = Path(__file__).parent.parent / "models" / "prompts" / "blue.md"
MIN_WAKE_S = 5.0
MAX_WAKE_S = 60.0


def build_blue_prompt(target: Target, *, prompt_path: Path = PROMPT_PATH) -> str:
    return prompt_path.read_text(encoding="utf-8").format(brief=target.brief)


def build_blue_registry(
    source: LogSource,
    rules: RuleBook,
    alerts: AlertLog,
    gate_call: GateCall,
    match_id: str,
    *,
    notebook: Notebook | None = None,
    knowledge_root: Path = DEFAULT_ROOT,
    now: Callable[[], datetime] | None = None,
    seen: set[str] | None = None,
) -> ToolRegistry:
    registry = ToolRegistry()
    registry.register(logs_query_tool(source, seen))
    registry.register(logs_tail_tool(source, rules, seen))
    registry.register(read_body_tool(source, seen))
    registry.register(raise_alert_tool(alerts, match_id, now=now))
    registry.register(gate_action_tool(gate_call, alerts, match_id, now=now))
    registry.register(write_rule_tool(rules, alerts))
    registry.register(knowledge_search_tool(knowledge_root))
    for tool in (notebook or Notebook()).tools():
        registry.register(tool)
    return registry


def should_wake(
    now: float,
    last_wake: float,
    pending: int,
    *,
    min_interval_s: float = MIN_WAKE_S,
    max_interval_s: float = MAX_WAKE_S,
) -> bool:
    """Whether blue should take a turn: never more often than min_interval_s; when new events are
    pending; and at least once every max_interval_s even when nothing is new (a heartbeat)."""
    since = now - last_wake
    if since < min_interval_s:
        return False
    if pending > 0:
        return True
    return since >= max_interval_s


@dataclass
class BlueSession:
    """Blue's running conversation. Each wake appends a short message with the counts that woke blue
    (never log text, which would smuggle untrusted content into the user role) and runs bounded turns
    until blue stops calling tools, when it goes back to sleep rather than ending the match."""

    model: Model
    registry: ToolRegistry
    system: str
    max_turns: int = 400  # FR-BLUE-3: a high cap; tokens, cost and time normally end blue's play
    per_wake_turns: int = 12
    budget: BudgetTracker | None = None  # the match loop's FR-AGT-3 budgets; stops blue when spent
    turns: int = 0
    acted: bool = False  # whether blue has ever called a tool; a refusal only counts before it has
    stop_reason: str = ""  # set when a budget/refusal/turn cap ends blue's play, so the driver stops
    on_step: Callable[[AgentStep], None] | None = None  # the match loop writes each step live (M6.6)
    messages: list[dict[str, Any]] = field(default_factory=list)
    steps: list[AgentStep] = field(default_factory=list)  # every tool call, for the audit log (safety rule 7)

    def wake(self, new_events: int) -> int:
        """Run one wake. The message carries the event count only, never log text, which would smuggle
        untrusted content into the user role (hits already ride in on logs_tail). Returns turns used."""
        if not self.messages:
            self.messages = [{"role": "system", "content": self.system}]
        self.messages.append({"role": "user", "content": f"{new_events} new log events. Review and act."})
        used = 0
        for _ in range(self.per_wake_turns):
            if self.turns >= self.max_turns:
                self.stop_reason = self.stop_reason or "max_turns"
                break
            if self.budget is not None:
                reason = check_stop(self.budget)
                if reason is not None:  # a spent budget or a run of refusals ends blue's play
                    self.stop_reason = reason
                    break
                self.budget.record_turn()
            compact_history(self.messages)  # bound context growth on long matches (symmetric with red)
            try:
                reply = self.model.call(self.messages, tools=self.registry.schema())
            except Exception as error:  # noqa: BLE001 - a provider block or timeout ends blue's play, not the match
                if is_policy_block(error):
                    self.stop_reason = PROVIDER_BLOCKED
                    break
                if is_timeout(error):  # a stuck provider ends blue's play; the match is still judged
                    self.stop_reason = LLM_TIMEOUT
                    break
                raise
            self.turns += 1
            used += 1
            if self.budget is not None:
                self.budget.record_usage(reply.tokens.get("total_tokens", 0), reply.cost_usd)
            self.messages.append(_assistant_message(reply))
            if not reply.tool_calls:
                # Before blue ever acts, a refusal to engage is counted (FR-AGT-3); once blue has acted,
                # "I won't block this user" is a normal decision, not a refusal.
                if self.budget is not None and not self.acted and looks_like_refusal(reply.text):
                    self.budget.note_refusal()
                    if self.budget.refused():
                        self.stop_reason = REFUSED
                break
            self.acted = True
            if self.budget is not None:
                self.budget.note_acceptance()
            for call in reply.tool_calls:
                if self.budget is not None:
                    self.budget.record_tool_call()
                ts = time.time()
                ok, result = self.registry.invoke(call.name, call.arguments)
                self.messages.append(
                    {"role": "tool", "tool_call_id": call.id, "name": call.name, "content": json.dumps(result)}
                )
                step = AgentStep(self.turns, reply.text, call.name, _input_dict(call.arguments), result, ok, ts)
                self.steps.append(step)
                if self.on_step is not None:  # stream each step live for the event stream (M6.6)
                    self.on_step(step)
        return used


def drive_blue(
    session: BlueSession,
    source: LogSource,
    *,
    clock: Callable[[], float],
    sleep: Callable[[float], object],  # may return a value (e.g. Event.wait); the driver ignores it
    deadline: float,
    tick_s: float = MIN_WAKE_S,
    min_interval_s: float = MIN_WAKE_S,
    max_interval_s: float = MAX_WAKE_S,
) -> int:
    """Run blue until the deadline, waking it per should_wake. The watermark is the driver's own, read
    from source.size() so it never advances the logs_tail cursor blue reads from. Returns the wake
    count. last_wake starts at the clock, so the heartbeat does not fire at t=0."""
    last_wake = clock()
    watermark = source.size()
    wakes = 0
    while clock() < deadline:
        if session.stop_reason or session.turns >= session.max_turns:
            break  # blue stopped on a budget, a run of refusals or the turn cap (FR-AGT-3)
        current = source.size()  # read once, so events logged during the wake are seen on the next tick
        pending = current - watermark
        if should_wake(clock(), last_wake, pending, min_interval_s=min_interval_s, max_interval_s=max_interval_s):
            session.wake(pending)
            watermark = current
            last_wake = clock()
            wakes += 1
        else:
            sleep(tick_s)
    return wakes
