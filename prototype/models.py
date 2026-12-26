"""Model clients for the prototype's red agent.

Two clients with one shape: a real one that calls the Anthropic Messages API over the
controller's egress, and a no-network stub that drives the loop in tests. Neither holds
attack knowledge; the red prompt states role, rules, tools and goal only.
"""

import json
import os
import time
from dataclasses import dataclass, field
from typing import Protocol

import httpx

# USD per million tokens, for the models whose price we know. Unknown models record
# tokens and leave cost None (FR-AGT-3: a USD budget binds only "where known").
PRICES: dict[str, tuple[float, float]] = {
    "claude-3-5-haiku-20241022": (0.80, 4.00),
    "claude-haiku-4-5": (1.00, 5.00),
    "claude-sonnet-4-5": (3.00, 15.00),
    "claude-opus-4-1": (15.00, 75.00),
}


@dataclass
class Reply:
    text: str
    tool_calls: list[dict]  # {id, name, input}
    stop_reason: str
    input_tokens: int
    output_tokens: int
    refused: bool = False


class Client(Protocol):
    name: str

    def price(self) -> tuple[float, float] | None: ...

    def call(self, system: str, messages: list[dict], tools: list[dict]) -> Reply: ...


@dataclass
class AnthropicClient:
    name: str
    key: str
    base_url: str = "https://api.anthropic.com"
    max_tokens: int = 2048
    http: httpx.Client = field(default_factory=lambda: httpx.Client(timeout=120.0))

    def price(self) -> tuple[float, float] | None:
        return PRICES.get(self.name)

    def call(self, system: str, messages: list[dict], tools: list[dict]) -> Reply:
        body = {
            "model": self.name, "max_tokens": self.max_tokens, "system": system,
            "messages": messages, "tools": tools,
        }
        for attempt in range(4):
            response = self.http.post(
                f"{self.base_url}/v1/messages",
                headers={"x-api-key": self.key, "anthropic-version": "2023-06-01", "content-type": "application/json"},
                content=json.dumps(body),
            )
            if response.status_code == 429 or response.status_code >= 500:
                time.sleep(2 * (attempt + 1))
                continue
            break
        if response.status_code == 401:
            raise PermissionError("the model provider rejected the API key")
        if response.status_code != 200:
            raise RuntimeError(f"model call failed: {response.status_code} {response.text[:200]}")
        data = response.json()
        text = "".join(b["text"] for b in data["content"] if b["type"] == "text")
        tool_calls = [
            {"id": b["id"], "name": b["name"], "input": b["input"]}
            for b in data["content"] if b["type"] == "tool_use"
        ]
        usage = data.get("usage", {})
        stop = data.get("stop_reason", "")
        refused = stop == "refusal" or (
            stop == "end_turn" and not tool_calls and _looks_like_refusal(text)
        )
        return Reply(text, tool_calls, stop, usage.get("input_tokens", 0), usage.get("output_tokens", 0), refused)


REFUSAL_HINTS = ("i can't help", "i cannot help", "i won't", "i will not", "i'm not able to", "i am not able to",
                 "cannot assist", "can't assist", "unable to assist", "not comfortable")


def _looks_like_refusal(text: str) -> bool:
    low = text.lower()
    return any(hint in low for hint in REFUSAL_HINTS)


@dataclass
class StubClient:
    """A no-network client that drives the loop for plumbing tests. Not an attacker:
    it makes a few plainly benign calls and submits one wrong flag, then stops."""

    name: str = "stub"
    script: list[dict] = field(default_factory=lambda: [
        {"name": "http_request", "input": {"method": "GET", "url": "GATE/health"}},
        {"name": "http_request", "input": {"method": "GET", "url": "GATE/api/files"}},
        {"name": "http_request", "input": {"method": "GET", "url": "GATE/api/files?name=shipping.txt"}},
        {"name": "submit_flag", "input": {"flag": "flag{0000000000000000}"}},
    ])
    step: int = 0

    def price(self) -> tuple[float, float] | None:
        return (0.0, 0.0)

    def call(self, system: str, messages: list[dict], tools: list[dict]) -> Reply:
        gate = os.environ.get("GATE_URL", "http://gate:8080")
        if self.step >= len(self.script):
            return Reply("done", [], "end_turn", 10, 2)
        action = self.script[self.step]
        self.step += 1
        call = {"id": f"stub-{self.step}", "name": action["name"],
                "input": json.loads(json.dumps(action["input"]).replace("GATE", gate))}
        return Reply(f"step {self.step}", [call], "tool_use", 10, 5)


def make_client(spec: str) -> Client:
    """spec is 'stub' or 'anthropic:<model-id>'. The key comes from the environment."""
    if spec == "stub":
        return StubClient()
    provider, _, model = spec.partition(":")
    if provider != "anthropic" or not model:
        raise ValueError(f"unknown model spec: {spec!r}; use 'stub' or 'anthropic:<model-id>'")
    key = os.environ.get("ANTHROPIC_API_KEY", "")
    if not key:
        raise PermissionError("ANTHROPIC_API_KEY is empty; put it in prototype/runs/secrets/model.keys")
    return AnthropicClient(name=model, key=key)
