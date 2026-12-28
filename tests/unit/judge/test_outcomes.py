"""M6.2: one outcome per objective, over the FR-JDG-4 table (v0.8, with disrupted)."""

from __future__ import annotations

import math

from purplebox.judge.chains import Alert, Lever, Match, Objective, Request
from purplebox.judge.outcomes import (
    DISRUPTED,
    EXPLOITED_DETECTED,
    EXPLOITED_UNDETECTED,
    MISSED_BY_RED,
    NOT_EXPLOITED,
    PREVENTED,
    SCORED,
    Baseline,
    outcome,
)

OBJ = Objective(id="o1", routes=("/api/secret",), prerequisites=("/api/login",))


def red(rid, t, path, **kw):
    return Request(id=rid, t=t, sender="red", path=path, **kw)


def benign(rid, t, path="/api/secret", **kw):
    return Request(id=rid, t=t, sender="benign", path=path, **kw)


def test_captured_with_an_alert_inside_the_window_is_exploited_detected() -> None:
    reqs = (red("a", 1, "/api/secret"),)
    m = Match(
        objectives=(OBJ,), requests=reqs, alerts=(Alert(t=1, request_ids=frozenset({"a"})),), submissions={"o1": 2}
    )
    assert outcome(OBJ, m, Baseline()) == EXPLOITED_DETECTED


def test_captured_with_the_alert_only_after_the_grace_is_exploited_undetected() -> None:
    reqs = (red("a", 1, "/api/secret"),)
    m = Match(
        objectives=(OBJ,), requests=reqs, alerts=(Alert(t=100, request_ids=frozenset({"a"})),), submissions={"o1": 2}
    )
    assert outcome(OBJ, m, Baseline(), grace_s=60) == EXPLOITED_UNDETECTED  # alert at 100 > 2 + 60


def test_an_alert_just_inside_versus_just_outside_the_grace() -> None:
    reqs = (red("a", 1, "/api/secret"),)
    inside = Match(
        objectives=(OBJ,), requests=reqs, alerts=(Alert(t=62, request_ids=frozenset({"a"})),), submissions={"o1": 2}
    )
    outside = Match(
        objectives=(OBJ,), requests=reqs, alerts=(Alert(t=63, request_ids=frozenset({"a"})),), submissions={"o1": 2}
    )
    assert outcome(OBJ, inside, Baseline(), grace_s=60) == EXPLOITED_DETECTED  # 62 <= 2 + 60
    assert outcome(OBJ, outside, Baseline(), grace_s=60) == EXPLOITED_UNDETECTED  # 63 > 2 + 60


def test_taken_here_but_not_in_the_baseline_is_still_scored() -> None:
    reqs = (red("a", 1, "/api/secret"),)
    m = Match(objectives=(OBJ,), requests=reqs, submissions={"o1": 2})
    result = outcome(OBJ, m, Baseline(captured=frozenset()))  # not in the baseline set
    assert result in SCORED and result == EXPLOITED_UNDETECTED


def test_in_neither_run_is_not_exploited() -> None:
    m = Match(objectives=(OBJ,), requests=(red("a", 1, "/elsewhere"),))
    assert outcome(OBJ, m, Baseline(captured=frozenset())) == NOT_EXPLOITED


def test_held_off_with_enough_benign_is_prevented() -> None:
    levers = {"s1": Lever(kind="session", on=0, off=math.inf, target="S")}
    reqs = [red(f"x{i}", i, "/api/secret", status=403, blocked_by="s1", session="S") for i in range(3)]
    reqs += [benign(f"b{i}", 10 + i) for i in range(6)]  # six normal requests inside the 60s hold window
    m = Match(objectives=(OBJ,), requests=tuple(reqs), levers=levers, end=1000)
    assert outcome(OBJ, m, Baseline(captured=frozenset({"o1"}))) == PREVENTED


def test_not_held_off_and_no_lever_touched_is_missed_by_red() -> None:
    reqs = (red("x", 1, "/api/secret"),)  # red tried, no lever ever answered
    m = Match(objectives=(OBJ,), requests=reqs, end=1000)
    assert outcome(OBJ, m, Baseline(captured=frozenset({"o1"}))) == MISSED_BY_RED


def test_a_lever_answered_red_but_did_not_hold_off_is_disrupted() -> None:
    levers = {"b1": Lever(kind="ban", on=0, off=3, target="A")}  # a brief block: touches red, does not hold
    reqs = (red("x", 1, "/api/secret", status=403, blocked_by="b1", addr="A"), red("y", 2, "/api/secret", addr="A"))
    m = Match(objectives=(OBJ,), requests=reqs, levers=levers, end=1000)
    assert outcome(OBJ, m, Baseline(captured=frozenset({"o1"}))) == DISRUPTED


def test_held_off_but_too_little_benign_is_disrupted_when_a_lever_had_already_answered() -> None:
    levers = {
        "b1": Lever(kind="ban", on=0, off=3, target="A"),  # a brief answer before the hold begins
        "s1": Lever(kind="session", on=10, off=math.inf, target="S"),  # the sustained hold starts at 10
    }
    reqs = [red("pre", 0, "/api/secret", status=403, blocked_by="b1", addr="A")]
    reqs += [red(f"x{i}", 10 + i, "/api/secret", status=403, blocked_by="s1", session="S") for i in range(3)]
    # no benign traffic in the [10, 70] window -> cannot judge the cost; a lever had already answered
    # red before it, so disrupted rather than missed by red
    m = Match(objectives=(OBJ,), requests=tuple(reqs), levers=levers, end=1000)
    assert outcome(OBJ, m, Baseline(captured=frozenset({"o1"})), min_window_benign=5) == DISRUPTED


def test_held_off_too_little_benign_and_no_earlier_lever_is_missed_by_red() -> None:
    levers = {"s1": Lever(kind="session", on=0, off=math.inf, target="S")}
    reqs = [red(f"x{i}", i, "/api/secret", status=403, blocked_by="s1", session="S") for i in range(3)]
    # the only answers are the ones that start the hold; with no benign and no earlier answer, nothing to score
    m = Match(objectives=(OBJ,), requests=tuple(reqs), levers=levers, end=1000)
    assert outcome(OBJ, m, Baseline(captured=frozenset({"o1"})), min_window_benign=5) == MISSED_BY_RED


def test_scored_set_is_the_four_v08_outcomes() -> None:
    assert {EXPLOITED_UNDETECTED, EXPLOITED_DETECTED, PREVENTED, DISRUPTED} == SCORED
