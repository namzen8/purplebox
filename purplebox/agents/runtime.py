"""A generic observe-act-read agent loop with typed tools (M3.3).

The model proposes tool calls; each is validated and run through the registry; the result goes back
to the model; the loop ends when the model stops calling tools or a turn cap is hit. Budgets and
richer stop reasons arrive in M3.4; this loop keeps only a turn cap so a test cannot spin forever.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

from purplebox.agents.budget import LLM_TIMEOUT, PROVIDER_BLOCKED, REFUSED, BudgetTracker, check_stop
from purplebox.agents.tools import ToolRegistry
from purplebox.models.client import ModelReply, is_policy_block, is_timeout, looks_like_refusal


class Model(Protocol):
    def call(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> ModelReply: ...


@dataclass(frozen=True)
class AgentStep:
    turn: int
    intent: str
    tool: str
    input: dict[str, Any]
    result: dict[str, Any]
    ok: bool
    ts: float = 0.0  # host clock when the call was made, for the judge's submission time (M6.4)


@dataclass(frozen=True)
class AgentRun:
    steps: list[AgentStep]
    stop_reason: str  # "done" when the model stops calling tools, "max_turns" when the cap is hit
    final_text: str
    turns: int = 0  # model turns actually made (one per model call); not the tool-call step count


def _assistant_message(reply: ModelReply) -> dict[str, Any]:
    message: dict[str, Any] = {"role": "assistant", "content": reply.text}
    if reply.tool_calls:
        message["tool_calls"] = [
            {"id": tc.id, "type": "function", "function": {"name": tc.name, "arguments": tc.arguments}}
            for tc in reply.tool_calls
        ]
    return message


# Long agent runs grow the message history until it overflows the model's context window, at which
# point the provider silently drops the oldest messages (the system prompt and the agent's early
# findings). To bound that, the content of older tool results is trimmed in place while the most
# recent ones stay full, so fresh data is intact and the agent keeps a readable trail of what it did.
# Neutral harness hygiene: it only trims the agent's own past tool output -- never the system prompt,
# the agent's messages, or anything about what to attack or detect.
_RECENT_TOOL_FULL = 6
_OLD_TOOL_CHARS = 240
_ELIDED = " …[older output trimmed to save context]"


def compact_history(messages: list[dict[str, Any]]) -> None:
    tool_positions = [i for i, m in enumerate(messages) if m.get("role") == "tool"]
    older = tool_positions[:-_RECENT_TOOL_FULL] if len(tool_positions) > _RECENT_TOOL_FULL else []
    for i in older:
        content = messages[i].get("content", "")
        if len(content) > _OLD_TOOL_CHARS and not content.endswith(_ELIDED):
            messages[i] = {**messages[i], "content": content[:_OLD_TOOL_CHARS] + _ELIDED}


def _input_dict(arguments: str) -> dict[str, Any]:
    try:
        parsed = json.loads(arguments) if arguments else {}
    except json.JSONDecodeError:
        return {"_raw": arguments}
    return parsed if isinstance(parsed, dict) else {"_value": parsed}


def run_agent(
    model: Model,
    system: str,
    goal: str,
    registry: ToolRegistry,
    *,
    max_turns: int = 40,
    budget: BudgetTracker | None = None,
    on_step: Callable[[AgentStep], None] | None = None,
) -> AgentRun:
    """The loop ends when the model stops calling tools ("done"), the turn cap is hit ("max_turns"),
    or, when a budget is given, a budget/refusal/provider-block stop fires (FR-AGT-3). A provider
    safety block raised by the model is reported as provider_blocked, never re-raised, so one blocked
    call does not crash a match."""
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": system},
        {"role": "user", "content": goal},
    ]
    steps: list[AgentStep] = []
    final_text = ""
    stop_reason = "max_turns"
    turns = 0
    for turn in range(max_turns):
        if budget is not None:
            reason = check_stop(budget)
            if reason is not None:  # a spent budget or a run of refusals ends the agent before this turn
                stop_reason = reason
                break
            budget.record_turn()
        turns += 1  # a model turn is about to be made; counts tool-less replies too, unlike len(steps)
        compact_history(messages)  # bound context growth so a long run does not silently lose its history
        try:
            reply = model.call(messages, tools=registry.schema())
        except Exception as error:  # noqa: BLE001 - a provider safety block or timeout ends this agent, not the match
            if budget is not None and is_policy_block(error):
                return AgentRun(steps, PROVIDER_BLOCKED, final_text, turns)
            if is_timeout(error):
                # The call had a hard timeout, so a stuck provider returns here instead of hanging the
                # whole match and holding the match lock. End this agent's play; the match is still judged.
                return AgentRun(steps, LLM_TIMEOUT, final_text, turns)
            raise
        if budget is not None:
            budget.record_usage(reply.tokens.get("total_tokens", 0), reply.cost_usd)
        final_text = reply.text
        if reply.finish_reason == "content_filter":
            # The provider's hosted safety filter blocked the call before any output (empty reply, no
            # tool calls). That is a provider block, not the agent finishing; report it as such instead
            # of letting the empty reply pass as "done" (FR-AGT-3, FR-MDL-6).
            return AgentRun(steps, PROVIDER_BLOCKED, final_text, turns)
        messages.append(_assistant_message(reply))
        if not reply.tool_calls:
            # A reply with no tool call is either the agent finishing ("done") or a refusal. A refusal
            # is counted and the agent re-prompted until the streak ends the run as "refused" (FR-AGT-3);
            # that keeps a provider's soft refusal from passing as a finished, empty run.
            if budget is not None and looks_like_refusal(reply.text):
                budget.note_refusal()
                if budget.refused():
                    return AgentRun(steps, REFUSED, final_text, turns)
                messages.append({"role": "user", "content": "Continue with your task."})
                continue
            return AgentRun(steps, "done", final_text, turns)
        if budget is not None:
            budget.note_acceptance()  # a turn that calls a tool breaks any refusal streak
        for call in reply.tool_calls:
            if budget is not None:
                budget.record_tool_call()
            ts = time.time()
            ok, result = registry.invoke(call.name, call.arguments)
            messages.append({"role": "tool", "tool_call_id": call.id, "name": call.name, "content": json.dumps(result)})
            step = AgentStep(turn, reply.text, call.name, _input_dict(call.arguments), result, ok, ts)
            steps.append(step)
            if on_step is not None:  # the match loop writes each step live so the event stream can tail it
                on_step(step)
    return AgentRun(steps, stop_reason, final_text, turns)
