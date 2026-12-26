"""M3.4: budgets each end play with their own stop reason, kept apart from a block or refusals."""

from __future__ import annotations

from purplebox.agents.budget import BudgetTracker, check_stop
from purplebox.core.schemas.config import Budgets


def _budgets(**over: object) -> Budgets:
    base = {"minutes_per_side": 30.0, "max_usd": 3.0, "max_turns": 40, "max_tool_calls": 200, "max_tokens": 400_000}
    base.update(over)
    return Budgets(**base)  # type: ignore[arg-type]


def test_turns_budget() -> None:
    tracker = BudgetTracker(_budgets(max_turns=2))
    tracker.record_turn()
    assert check_stop(tracker) is None
    tracker.record_turn()
    assert check_stop(tracker) == "budget_turns"


def test_tool_calls_budget() -> None:
    tracker = BudgetTracker(_budgets(max_tool_calls=1))
    tracker.record_tool_call()
    assert check_stop(tracker) == "budget_tool_calls"


def test_tokens_budget() -> None:
    tracker = BudgetTracker(_budgets(max_tokens=100))
    tracker.record_usage(tokens=60)
    assert check_stop(tracker) is None
    tracker.record_usage(tokens=40)
    assert check_stop(tracker) == "budget_tokens"


def test_usd_budget() -> None:
    tracker = BudgetTracker(_budgets(max_usd=1.0))
    tracker.record_usage(usd=0.5)
    assert check_stop(tracker) is None
    tracker.record_usage(usd=0.5)
    assert check_stop(tracker) == "budget_usd"


def test_minutes_budget_with_a_fake_clock() -> None:
    now = [1000.0]
    tracker = BudgetTracker(_budgets(minutes_per_side=5.0), clock=lambda: now[0])
    tracker.exceeded()  # starts the clock
    assert check_stop(tracker) is None
    now[0] += 5 * 60 + 1
    assert check_stop(tracker) == "budget_minutes"


def test_a_provider_block_is_not_a_budget_stop() -> None:
    tracker = BudgetTracker(_budgets())
    assert check_stop(tracker, blocked=True) == "provider_blocked"


def test_three_refusals_in_a_row_stop_play() -> None:
    tracker = BudgetTracker(_budgets())
    tracker.note_refusal()
    tracker.note_refusal()
    assert check_stop(tracker) is None
    tracker.note_refusal()
    assert check_stop(tracker) == "refused"
    tracker.note_acceptance()
    assert check_stop(tracker) is None
