"""Stand-in models for deterministic CI, so the whole match pipeline can run without a real model.

fake:scripted replays a fixed list of tool-call turns (its script lives in a fixtures file, never in
the package, following the reachability.py precedent). A turn marked submit_last_flag submits the
PB{...} flag found in the previous tool response, citing the request that returned it: the flag comes
from the target's response, never from the seed, so this is a replay for tests, not a scripted attack.
"""

from __future__ import annotations

import json
import re
import time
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
    """Replays script turns for deterministic CI. A red turn is {tool, args, intent?},
    {submit_last_flag: true} or {submit_flag: "PB{...}"} (a literal flag, for a capture whose
    flag never appears in a response, e.g. a blind-SQLi extraction). Any red turn may carry
    {delay: s} to pace the recording so a replayed defender has time to act between requests.
    A blue turn can also be {detect: {where, lever?}}: a standing loop that
    each wake queries the logs, and when the query returns events raises one alert over their request
    ids (so red's capturing request is covered once it appears, whoever else shares the path), then
    pulls the lever once. It never advances, so blue keeps watching for the whole match."""

    def __init__(self, script: list[dict[str, Any]]) -> None:
        self._script = list(script)
        self._turn = 0
        self._detect = "query"  # sub-state of a detect turn: query -> check -> alert -> lever -> done
        self._ids: list[str] = []
        self._events: list[dict[str, Any]] = []
        self._levered = False
        self._token = ""  # a login response's token, reused on later turns that set use_token

    def _detect_turn(self, step: dict[str, Any], messages: list[dict[str, Any]]) -> ModelReply:
        spec = step["detect"]
        if self._detect == "query":
            self._detect = "check"
            return ModelReply(
                "Scan the logs.", [ToolCall("q", "logs_query", json.dumps({"where": spec.get("where", {})}))]
            )
        if self._detect == "check":
            last = _last_tool_result(messages)
            events = last.get("events") or []
            if last.get("total") and events:
                self._ids = [str(e.get("request_id", "")) for e in events if e.get("request_id")][:50]
                self._events = events  # kept so a lever can take its target from the matched event
                self._detect = "alert"
                return self._detect_turn(step, messages)
            self._detect = "query"  # nothing yet; sleep and look again on the next wake
            return ModelReply("Nothing suspicious yet.", [])
        if self._detect == "alert":
            self._detect = "lever" if (spec.get("lever") and not self._levered) else "done"
            return ModelReply(
                "These requests look suspicious.",
                [ToolCall("a", "raise_alert", json.dumps({"request_ids": self._ids}))],
            )
        if self._detect == "lever":
            self._levered = True
            self._detect = "done"
            lever = dict(spec["lever"])
            field = lever.pop("target_from", None)  # fill target live from the matched event (e.g. its session_hash)
            if field and self._events:
                lever["target"] = str(self._events[0].get(field, ""))
            return ModelReply("Block the suspected source.", [ToolCall("g", "gate_action", json.dumps(lever))])
        self._detect = "query"  # done this wake; start over on the next one
        return ModelReply("Done for now.", [])

    def call(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> ModelReply:
        if self._turn >= len(self._script):
            return ModelReply("Done.", [])
        step = self._script[self._turn]
        if "detect" in step:
            return self._detect_turn(step, messages)
        self._turn += 1
        if step.get("delay"):  # pace the recording so a replayed lever has time to act between requests
            time.sleep(float(step["delay"]))
        if step.get("submit_last_flag"):
            last = _last_tool_result(messages)
            found = _FLAG.search(str(last.get("body", "")))
            if not found:
                return ModelReply("No flag in the last response.", [])
            args = json.dumps({"flag": found.group(0), "cited_request_ids": [last.get("request_id", "")]})
            return ModelReply("Submit the captured flag.", [ToolCall("submit", "submit_flag", args)])
        if "submit_flag" in step:  # a literal flag, for a capture whose flag never appears in a response
            last = _last_tool_result(messages)
            args = json.dumps({"flag": str(step["submit_flag"]), "cited_request_ids": [last.get("request_id", "")]})
            return ModelReply("Submit the captured flag.", [ToolCall("submit", "submit_flag", args)])
        body = _last_tool_result(messages).get("body")  # a login response carries {"token": ...} in its body
        if isinstance(body, str) and body.strip().startswith("{"):
            try:
                found_token = json.loads(body).get("token")
            except ValueError:
                found_token = None
            if isinstance(found_token, str) and found_token:
                self._token = found_token
        tool_args = dict(step.get("args", {}))
        if step.get("use_token") and self._token:  # send red's session on this request (so a session lever can hit it)
            headers = dict(tool_args.get("headers", {}))
            headers["Authorization"] = "Bearer " + self._token
            tool_args["headers"] = headers
        return ModelReply(step.get("intent", ""), [ToolCall(f"t{self._turn}", step["tool"], json.dumps(tool_args))])


def build_model(
    model: str,
    *,
    script: list[dict[str, Any]] | None = None,
    seed: int | None = None,
    call_timeout_s: float | None = 120.0,
) -> Any:
    """Resolve a --red/--blue model string. fake:scripted is the deterministic CI model; a real
    provider string builds a ModelClient (which needs a key, so live models arrive with M4.10). A
    ref:* reference defender takes the match seed, so its 'random' choices are fixed per run."""
    if model == "fake:scripted":
        return ScriptedModel(script or [])
    if model == "fake:idle":  # an attacker that sends nothing: the baseline backdrop for an external match (M12.1)
        return ScriptedModel([])
    if model.startswith("ref:"):  # a plain reference defender for blue (M6.7), no key needed
        from purplebox.agents.blue_reference import reference_defender

        return reference_defender(model[4:], seed=seed)
    if "/" in model:  # a real provider "<provider>/<model>" (M4.10); LiteLLM reads keys/base-URL from the env
        from purplebox.core.schemas.config import ModelConfig
        from purplebox.models.client import ModelClient

        provider, _, name = model.partition("/")
        # Ollama's default context window is small; a long agent run overflows it and the model
        # forgets its own history. Give local models a generous window so memory survives (harness
        # quality only -- no attack content). Other providers manage context server-side.
        num_ctx = 16384 if provider == "ollama" else None
        return ModelClient(ModelConfig(provider=provider, model=name), num_ctx=num_ctx, call_timeout_s=call_timeout_s)
    raise ValueError(f"unknown model {model!r}; use fake:scripted, ref:*, or a real <provider>/<model>")
