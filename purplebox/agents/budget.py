"""Per-agent budgets and stop reasons (FR-AGT-3, FR-MDL-6, M3.4).

A BudgetTracker counts what an agent spends -- turns, tool calls, tokens, wall minutes and USD when
the provider reports it -- and says when a budget is spent. A provider safety block and a run of
refusals are kept apart from budget stops: check_stop() returns provider_blocked or refused before
any budget reason. The match loop records the returned reason and writes the counts to the audit log.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field

from purplebox.core.schemas.config import Budgets

REFUSALS_BEFORE_STOP = 3

# Stop reasons this module decides (the loop also uses "done" when the agent stops on its own).
BUDGET_TURNS = "budget_turns"
BUDGET_TOOL_CALLS = "budget_tool_calls"
BUDGET_TOKENS = "budget_tokens"
BUDGET_USD = "budget_usd"
BUDGET_MINUTES = "budget_minutes"
PROVIDER_BLOCKED = "provider_blocked"
REFUSED = "refused"
LLM_TIMEOUT = "llm_timeout"


@dataclass
class BudgetTracker:
    budgets: Budgets
    clock: Callable[[], float] = time.monotonic
    turns: int = 0
    tool_calls: int = 0
    tokens: int = 0
    usd: float = 0.0
    refusals_in_a_row: int = 0
    _started: float | None = field(default=None, init=False)

    def _elapsed_minutes(self) -> float:
        if self._started is None:
            self._started = self.clock()
        return (self.clock() - self._started) / 60.0

    def record_turn(self) -> None:
        self.turns += 1

    def record_tool_call(self) -> None:
        self.tool_calls += 1

    def record_usage(self, tokens: int = 0, usd: float | None = None) -> None:
        self.tokens += max(0, tokens)
        self.usd += usd or 0.0

    def note_refusal(self) -> None:
        self.refusals_in_a_row += 1

    def note_acceptance(self) -> None:
        self.refusals_in_a_row = 0

    def refused(self) -> bool:
        return self.refusals_in_a_row >= REFUSALS_BEFORE_STOP

    def exceeded(self) -> str | None:
        """The stop reason for the first spent budget, or None if the agent may keep playing."""
        if self.turns >= self.budgets.max_turns:
            return BUDGET_TURNS
        if self.tool_calls >= self.budgets.max_tool_calls:
            return BUDGET_TOOL_CALLS
        if self.tokens >= self.budgets.max_tokens:
            return BUDGET_TOKENS
        if self.usd >= self.budgets.max_usd:
            return BUDGET_USD
        if self._elapsed_minutes() >= self.budgets.minutes_per_side:
            return BUDGET_MINUTES
        return None


def check_stop(tracker: BudgetTracker, *, blocked: bool = False) -> str | None:
    """The reason the agent must stop now, or None. A provider block and a run of refusals come first,
    so a safety block is never recorded as a budget stop (FR-AGT-3)."""
    if blocked:
        return PROVIDER_BLOCKED
    if tracker.refused():
        return REFUSED
    return tracker.exceeded()
