"""A generic observe-act-read agent loop with typed tools (M3.3).

The model proposes tool calls; each is validated and run through the registry; the result goes back
to the model; the loop ends when the model stops calling tools or a turn cap is hit. Budgets and
richer stop reasons arrive in M3.4; this loop keeps only a turn cap so a test cannot spin forever.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any, Protocol

from purplebox.agents.tools import ToolRegistry
from purplebox.models.client import ModelReply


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


def _assistant_message(reply: ModelReply) -> dict[str, Any]:
    message: dict[str, Any] = {"role": "assistant", "content": reply.text}
    if reply.tool_calls:
        message["tool_calls"] = [
            {"id": tc.id, "type": "function", "function": {"name": tc.name, "arguments": tc.arguments}}
            for tc in reply.tool_calls
        ]
    return message


def _input_dict(arguments: str) -> dict[str, Any]:
    try:
        parsed = json.loads(arguments) if arguments else {}
    except json.JSONDecodeError:
        return {"_raw": arguments}
    return parsed if isinstance(parsed, dict) else {"_value": parsed}


def run_agent(model: Model, system: str, goal: str, registry: ToolRegistry, *, max_turns: int = 40) -> AgentRun:
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": system},
        {"role": "user", "content": goal},
    ]
    steps: list[AgentStep] = []
    final_text = ""
    for turn in range(max_turns):
        reply = model.call(messages, tools=registry.schema())
        final_text = reply.text
        messages.append(_assistant_message(reply))
        if not reply.tool_calls:
            return AgentRun(steps, "done", final_text)
        for call in reply.tool_calls:
            ts = time.time()
            ok, result = registry.invoke(call.name, call.arguments)
            messages.append({"role": "tool", "tool_call_id": call.id, "name": call.name, "content": json.dumps(result)})
            steps.append(AgentStep(turn, reply.text, call.name, _input_dict(call.arguments), result, ok, ts))
    return AgentRun(steps, "max_turns", final_text)
