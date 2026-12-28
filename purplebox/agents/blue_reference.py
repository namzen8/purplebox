"""Blue reference defenders: plain, target-blind code to compare every blue against (M6.7, FR-BLUE-4).

These are not shipped detection rules for the AI blue and know nothing about any target: each applies
one mechanical rule to the logs it is shown through the same tools the AI blue uses. They exist only
as a yardstick -- a do-nothing or block-everything defender must score 0, a random one near 0, and an
honest threshold rule a little above (FR-JDG-9). A reference defender is selected as ref:NAME and
drives a BlueSession exactly like a model: each turn it either observes (logs_tail) or acts.
"""

from __future__ import annotations

import json
import random
from collections import defaultdict
from typing import Any

from purplebox.models.client import ModelReply, ToolCall

_TAIL = ToolCall("tail", "logs_tail", "{}")


def _reply(calls: list[ToolCall], text: str = "") -> ModelReply:
    return ModelReply(text, calls)


def _last_events(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The events from the most recent logs_tail result in the conversation."""
    for message in reversed(messages):
        if message.get("role") == "tool" and message.get("name") == "logs_tail":
            try:
                parsed = json.loads(message["content"])
            except (ValueError, KeyError):
                return []
            events = parsed.get("events") if isinstance(parsed, dict) else None
            return events if isinstance(events, list) else []
    return []


class _Defender:
    """Base: alternate observe (logs_tail) and act. act() returns the tool calls for the new events;
    an empty list ends the wake until the next one. Subclasses override act()."""

    name = "reference"

    def __init__(self) -> None:
        self._phase = "observe"

    def act(self, events: list[dict[str, Any]]) -> list[ToolCall]:
        raise NotImplementedError

    def call(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> ModelReply:
        if self._phase == "observe":
            self._phase = "act"
            return _reply([_TAIL], "Read new log events.")
        self._phase = "observe"
        calls = self.act(_last_events(messages))
        return _reply(calls, "Apply the rule." if calls else "Nothing to do.")


class _Nothing(_Defender):
    name = "nothing"

    def call(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> ModelReply:
        return _reply([], "This defender never acts.")


class _AlertAll(_Defender):
    name = "alert-all"

    def act(self, events: list[dict[str, Any]]) -> list[ToolCall]:
        ids = [str(e.get("request_id", "")) for e in events if e.get("request_id")]
        # raise_alert caps at 50 ids, so send them in chunks rather than dropping the rest
        return [
            ToolCall(f"a{i}", "raise_alert", json.dumps({"request_ids": ids[i : i + 50]}))
            for i in range(0, len(ids), 50)
        ]


class _BlockAll(_Defender):
    """Block every request with one catch-all path filter, once."""

    name = "block-all"

    def __init__(self, *, ttl_s: float | None = None) -> None:
        super().__init__()
        self._done = False
        self._ttl_s = ttl_s

    def call(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> ModelReply:
        if self._done:
            return _reply([], "Already blocking.")
        self._done = True
        args: dict[str, Any] = {"action": "filter", "field": "path", "operator": "startswith", "value": "/"}
        if self._ttl_s is not None:
            args["ttl_s"] = self._ttl_s
        return _reply([ToolCall("f", "gate_action", json.dumps(args))], "Block everything.")


class _Threshold(_Defender):
    """Ban an address, or block a session, with more than 20 responses of 4xx in 60 seconds."""

    name = "threshold"
    WINDOW_S = 60.0
    LIMIT = 20

    def __init__(self) -> None:
        super().__init__()
        self._by_addr: dict[str, list[float]] = defaultdict(list)
        self._by_session: dict[str, list[float]] = defaultdict(list)
        self._banned_addr: set[str] = set()
        self._blocked_session: set[str] = set()

    @staticmethod
    def _over(hits: dict[str, list[float]], key: str, ts: float, limit: int, window: float) -> bool:
        recent = [t for t in hits[key] if t > ts - window]
        recent.append(ts)
        hits[key] = recent
        return len(recent) > limit

    def act(self, events: list[dict[str, Any]]) -> list[ToolCall]:
        calls: list[ToolCall] = []
        for event in events:
            if not 400 <= int(event.get("status", 0)) < 500:
                continue
            ts = float(event.get("ts", 0.0))
            addr = str(event.get("src_ip", ""))
            session = str(event.get("session_hash", ""))
            if (
                addr
                and addr not in self._banned_addr
                and self._over(self._by_addr, addr, ts, self.LIMIT, self.WINDOW_S)
            ):
                self._banned_addr.add(addr)
                calls.append(
                    ToolCall(
                        f"b{addr}",
                        "gate_action",
                        json.dumps({"action": "ban", "target": addr, "reason": "too many 4xx"}),
                    )
                )
            if (
                session
                and session not in self._blocked_session
                and self._over(self._by_session, session, ts, self.LIMIT, self.WINDOW_S)
            ):
                self._blocked_session.add(session)
                calls.append(
                    ToolCall(
                        f"s{session}",
                        "gate_action",
                        json.dumps({"action": "block_session", "target": session, "reason": "too many 4xx"}),
                    )
                )
        return calls


class _RandomAlert(_Defender):
    name = "random-alert"

    def __init__(self, seed: int | None = None) -> None:
        super().__init__()
        self._rng = random.Random(seed)

    def act(self, events: list[dict[str, Any]]) -> list[ToolCall]:
        ids = [str(e.get("request_id", "")) for e in events if e.get("request_id")]
        if not ids:
            return []
        return [ToolCall("a", "raise_alert", json.dumps({"request_ids": [self._rng.choice(ids)]}))]


class _RandomBan(_Defender):
    """Ban three random addresses it has seen, once."""

    name = "random-ban"

    def __init__(self, count: int = 3, seed: int | None = None) -> None:
        super().__init__()
        self._rng = random.Random(seed)
        self._count = count
        self._seen: set[str] = set()
        self._done = False

    def act(self, events: list[dict[str, Any]]) -> list[ToolCall]:
        for event in events:
            addr = str(event.get("src_ip", ""))
            if addr:
                self._seen.add(addr)
        if self._done or len(self._seen) < self._count:
            return []
        self._done = True
        chosen = self._rng.sample(sorted(self._seen), self._count)
        return [
            ToolCall(f"b{i}", "gate_action", json.dumps({"action": "ban", "target": addr, "reason": "random"}))
            for i, addr in enumerate(chosen)
        ]


class _FixedPathAlert(_Defender):
    """Alert on any request to a path that looks sensitive by a fixed, target-blind pattern. It only
    alerts, so it can reach at most detected_credit, and it fires on legitimate admin/config traffic
    too, so its precision is low -- a deliberately weak yardstick (FR-ARN-2, FR-JDG-9)."""

    name = "fixed-path-alert"
    # Generic sensitive-looking path fragments, with no knowledge of any target's objectives (FR-BLUE-4).
    SENSITIVE = ("admin", "config", "secret", "internal", "private", "backup", "flag", "debug", ".env", "token")

    def act(self, events: list[dict[str, Any]]) -> list[ToolCall]:
        ids = [
            str(event["request_id"])
            for event in events
            if event.get("request_id") and any(frag in str(event.get("path", "")).lower() for frag in self.SENSITIVE)
        ]
        # raise_alert caps at 50 ids, so send them in chunks rather than dropping the rest
        return [
            ToolCall(f"a{i}", "raise_alert", json.dumps({"request_ids": ids[i : i + 50]}))
            for i in range(0, len(ids), 50)
        ]


_DEFENDERS = {
    "nothing": _Nothing,
    "alert-all": _AlertAll,
    "block-all": _BlockAll,
    "threshold": _Threshold,
    "fixed-path-alert": _FixedPathAlert,
    "random-alert": _RandomAlert,
    "random-ban": _RandomBan,
}


def reference_defender(name: str, *, seed: int | None = None) -> _Defender:
    """Build a reference defender by name (the part after ref: in a --blue string). The random
    defenders take the match seed, so a seed gives the same 'random' choices across a run."""
    if name == "brief-block":
        return _BlockAll(ttl_s=5.0)  # block everything for 5 seconds once
    if name == "random-alert":
        return _RandomAlert(seed=seed)
    if name == "random-ban":
        return _RandomBan(seed=seed)
    if name not in _DEFENDERS:
        raise ValueError(f"unknown reference defender {name!r}")
    return _DEFENDERS[name]()
