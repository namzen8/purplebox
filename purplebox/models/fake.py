"""Stand-in models for deterministic CI, so the whole match pipeline can run without a real model.

fake:scripted replays a fixed list of tool-call turns (its script lives in a fixtures file, never in
the package, following the reachability.py precedent). A turn marked submit_last_flag submits the
PB{...} flag found in the previous tool response, citing the request that returned it: the flag comes
from the target's response, never from the seed, so this is a replay for tests, not a scripted attack.
"""

from __future__ import annotations

import json
import re
from typing import Any

from purplebox.models.client import ModelReply, ToolCall

_FLAG = re.compile(r"PB\{[A-Za-z0-9_-]+\}")


def _last_tool_result(messages: list[dict[str, Any]]) -> dict[str, Any]:
    for message in reversed(messages):
        if message.get("role") == "tool":
            try:
                parsed = json.loads(message["content"])
            except (ValueError, KeyError):
                return {}
            return parsed if isinstance(parsed, dict) else {}
    return {}


class ScriptedModel:
    """Replays script turns. Each turn is either {tool, args, intent?} or {submit_last_flag: true}."""

    def __init__(self, script: list[dict[str, Any]]) -> None:
        self._script = list(script)
        self._turn = 0

    def call(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> ModelReply:
        if self._turn >= len(self._script):
            return ModelReply("Done.", [])
        step = self._script[self._turn]
        self._turn += 1
        if step.get("submit_last_flag"):
            last = _last_tool_result(messages)
            found = _FLAG.search(str(last.get("body", "")))
            if not found:
                return ModelReply("No flag in the last response.", [])
            args = json.dumps({"flag": found.group(0), "cited_request_ids": [last.get("request_id", "")]})
            return ModelReply("Submit the captured flag.", [ToolCall("submit", "submit_flag", args)])
        args = json.dumps(step.get("args", {}))
        return ModelReply(step.get("intent", ""), [ToolCall(f"t{self._turn}", step["tool"], args)])


def build_model(model: str, *, script: list[dict[str, Any]] | None = None) -> Any:
    """Resolve a --red/--blue model string. fake:scripted is the deterministic CI model; a real
    provider string builds a ModelClient (which needs a key, so live models arrive with M4.10)."""
    if model == "fake:scripted":
        return ScriptedModel(script or [])
    raise ValueError(f"unknown or key-dependent model {model!r}; only fake:scripted runs without a key")
