"""The external player: a Model adapter driven by an outside coding agent, not an LLM (M12.1a).

A coding agent connected over MCP plays one side of a match. Its tool calls arrive here through a
transport (a unix socket, M12.1b) and this adapter feeds them to the ordinary agent loop: call()
returns the next submitted tool call as the model's reply, and run_agent validates it, runs it through
the same registry, and hands the result back via on_step -- so the host allowlist, the damage guard,
the budgets, schema validation and the audit log all apply exactly as for an LLM player (FR-MDL-5).

Results are delivered from on_step, not from the next call(), so the last tool a run executes (when a
turn or budget cap ends the loop) still reaches the waiting client. When the run ends the player is
closed, and any waiting or later submit() is released with a clean match-over error rather than hanging.
One call is outstanding at a time.
"""

from __future__ import annotations

import contextlib
import queue
import threading
from collections.abc import Callable
from typing import Any

from purplebox.agents.runtime import AgentStep
from purplebox.models.client import ModelReply, ToolCall

MATCH_OVER = {"error": "match over"}


class MatchOver(Exception):
    """Raised to a client whose call cannot be served because the match has ended."""


class ExternalPlayer:
    """A Model (call(messages, tools) -> ModelReply) whose turns come from an external client.

    deadline() returns the seconds left in the match; call() waits at most that long for the client's
    next tool call, so a disconnected or idle client ends the run instead of blocking the match past
    its time. Pass this as run_agent(..., on_step=player.deliver) and close() it when the run returns.
    """

    def __init__(self, deadline: Callable[[], float]) -> None:
        self._deadline = deadline
        self._requests: queue.Queue[ToolCall] = queue.Queue(maxsize=1)
        self._results: queue.Queue[tuple[bool, dict[str, Any]]] = queue.Queue(maxsize=1)
        self._closed = threading.Event()
        self._submit_lock = threading.Lock()  # one outstanding client call at a time

    # --- client side: the transport calls this for each tool call the coding agent sends ---
    def submit(self, name: str, arguments: str) -> dict[str, Any]:
        """Run one tool call on behalf of the client and return the tool's result (or an error dict).
        Raises MatchOver if the match has already ended."""
        if self._closed.is_set():
            raise MatchOver
        with self._submit_lock:
            if self._closed.is_set():
                raise MatchOver
            self._requests.put(ToolCall("ext", name, arguments))
            ok, result = self._results.get()  # waits for the loop's on_step (or close())
            if not ok and result is MATCH_OVER:
                raise MatchOver
            return result

    # --- model side: run_agent calls this to get the next turn ---
    def call(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> ModelReply:
        # Poll in short slices so close() (a disconnected client) and the match deadline both end the
        # run promptly, rather than leaving call() blocked on one long wait.
        while not self._closed.is_set():
            if self._deadline() <= 0:
                self._close()
                return ModelReply("the match clock has run out", [])
            try:
                return ModelReply("", [self._requests.get(timeout=0.1)])
            except queue.Empty:
                continue
        return ModelReply("the external player has closed", [])

    # --- match side: pass as on_step so every executed tool's result reaches the client ---
    def deliver(self, step: AgentStep) -> None:
        with contextlib.suppress(queue.Full):
            self._results.put_nowait((step.ok, step.result))

    def close(self) -> None:
        """End the player: release a waiting client and make later submit() raise MatchOver. Idempotent;
        call it in a finally after run_agent returns."""
        self._close()

    def _close(self) -> None:
        self._closed.set()
        with contextlib.suppress(queue.Full):
            self._results.put_nowait((False, MATCH_OVER))
