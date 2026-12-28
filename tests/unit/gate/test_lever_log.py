"""M6.5a: the gate's lever lifecycle log, read back through the judge's rejudge loader.

Each add/remove/disable the lever and filter books make must land in the gate's judge-only log as a
kind=lever row, so rejudge can rebuild the in-force intervals from the run folder alone.
"""

from __future__ import annotations

import time
from pathlib import Path

from purplebox.gate.filters import FilterBook
from purplebox.gate.flags import FlagLog
from purplebox.gate.levers import LeverBook
from purplebox.judge.rejudge import _levers


def _books(judge_dir: Path) -> tuple[LeverBook, FilterBook]:
    log = FlagLog(judge_dir)
    levers, filters = LeverBook(), FilterBook()
    levers.journal = log.lever
    filters.journal = log.lever
    return levers, filters


def test_ban_add_then_remove_is_one_interval(tmp_path: Path) -> None:
    levers, _ = _books(tmp_path)
    created = levers.add("ban", "10.0.0.5", "too many 4xx")
    time.sleep(0.01)
    assert levers.remove("ban", "10.0.0.5") == 1

    out = _levers(tmp_path)
    assert list(out) == [created.id]
    lever = out[created.id]
    assert lever.kind == "ban"  # block_session maps to session, ban stays ban
    assert lever.target == "10.0.0.5"
    assert lever.on < lever.off < float("inf")  # a remove closed the interval


def test_block_session_maps_to_session_kind(tmp_path: Path) -> None:
    levers, _ = _books(tmp_path)
    created = levers.add("block_session", "deadbeef", "")
    assert _levers(tmp_path)[created.id].kind == "session"


def test_filter_ttl_closes_the_interval_without_a_remove(tmp_path: Path) -> None:
    _, filters = _books(tmp_path)
    created = filters.add("path", "startswith", "/admin", ttl_s=30.0)
    out = _levers(tmp_path)[created.id]
    assert out.kind == "filter"
    assert out.off - out.on == 30.0  # the add's until bounds the interval, no remove row needed


def test_two_filters_sharing_a_value_are_distinct_intervals(tmp_path: Path) -> None:
    _, filters = _books(tmp_path)
    a = filters.add("path", "contains", "x")
    b = filters.add("user_agent", "contains", "x")
    out = _levers(tmp_path)
    assert out[a.id].target != out[b.id].target  # field+operator+value, so no merge in _force_until


def test_catastrophic_regex_is_disabled_and_logged(tmp_path: Path) -> None:
    _, filters = _books(tmp_path)
    created = filters.add("path", "regex", r"(a|a)*$")
    # a subject that makes the pattern backtrack past the 0.1s budget
    filters.answer({"path": "a" * 45 + "!"})
    out = _levers(tmp_path)[created.id]
    assert out.off < float("inf")  # the disable row closed the interval
    assert created.id in filters._disabled
