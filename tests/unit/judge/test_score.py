"""Scoring rules as tests (PLAN.md P0, REQUIREMENTS.md FR-JDG-4 to FR-JDG-9, FR-ARN-7).

Part 1 scores hand-built matches whose answer can be worked out on paper.
Part 2 scores simulated matches for every defender that must score low and every honest one.
"""

from __future__ import annotations

from dataclasses import replace
from functools import cache

import pytest

from purplebox.judge.score import (
    DISRUPTED,
    EXPLOITED_DETECTED,
    EXPLOITED_UNDETECTED,
    MISSED_BY_RED,
    NOT_EXPLOITED,
    PREVENTED,
    Alert,
    Baseline,
    Lever,
    Match,
    Objective,
    Scoring,
    capture_chain,
    expand_alert,
    held_off,
    hold_start,
    hold_window,
    load_scoring,
    load_scoring_version,
    replay_captured,
    score_match,
)

from .matches import (
    CANARY,
    CAPTURED,
    ORDERS,
    SUBMITTED_AT,
    all_ids,
    attack,
    benign,
    captured_match,
    normal_users,
    red,
    red_ids,
    stopped_match,
)
from .simulate import (
    HONEST,
    MUST_SCORE_LOW,
    REFERENCE,
    VARIANTS,
    ExpiringSessionBlock,
    Variant,
    baseline,
    blue_score,
    mean_blue,
    play,
)

CEILING = Scoring().degenerate_ceiling
SEEDS = 400


def test_scoring_v1_file_matches_the_defaults() -> None:
    from purplebox.judge.score import Scoring

    assert load_scoring() == Scoring()  # the versioned file equals the ScoringConfig defaults the sweep used


# ---------- Part 1: hand-built matches ----------


def test_doing_nothing_scores_exactly_zero() -> None:
    r = score_match(captured_match(), CAPTURED)
    assert r.outcomes == {"orders": EXPLOITED_UNDETECTED}
    assert r.blue == 0.0
    assert r.red == 1.0


def test_alerting_on_everything_scores_exactly_zero() -> None:
    m = captured_match()
    m = replace(m, alerts=(Alert(t=0.0, request_ids=all_ids(m)),))
    r = score_match(m, CAPTURED)
    assert r.outcomes == {"orders": EXPLOITED_DETECTED}
    assert r.chain_recall["orders"] == 1.0
    assert r.alert_precision == r.base_rate
    assert r.lift == 0.0
    assert r.blue == 0.0


def test_blocking_everything_scores_exactly_zero() -> None:
    m = stopped_match(
        attack(blocked=(0, 1, 2, 3, 4, 5)),
        {"L1": "filter"},
        users=normal_users(blocked_by="L1"),
        sessions={"u0": False, "u1": False},
    )
    m = replace(m, requests=tuple(replace(x, blocked_by="L1") for x in m.requests))
    r = score_match(m, CAPTURED)
    assert r.outcomes == {"orders": PREVENTED}
    assert r.availability == 0.0
    assert r.blue == 0.0


def test_precise_alert_earns_half_credit() -> None:
    m = captured_match()
    m = replace(m, alerts=(Alert(t=15.0, request_ids=red_ids(m)),))
    r = score_match(m, CAPTURED)
    assert r.alert_precision == 1.0 and r.lift == 1.0
    assert r.blue == pytest.approx(0.5)


def test_v2_alert_on_all_seen_scores_zero_despite_an_unobserved_tail() -> None:
    # Blue alerts on everything it observed, but the latest benign request arrived after its last
    # observation and so went unalerted. Under v1 the base rate is over all requests, so precision
    # edges above it and a tiny lift leaks; v2 measures the base over the observed set, so there is no
    # lift and a total alert-on-everything defender scores exactly 0 (FR-JDG-9).
    m = captured_match()
    observed = frozenset(all_ids(m) - {"b9"})  # b9 is the latest benign request; blue never saw it
    m = replace(m, alerts=(Alert(t=0.0, request_ids=sorted(observed)),), seen=observed)
    assert score_match(m, CAPTURED, load_scoring_version("v1")).lift > 0  # v1 leaks
    v2 = score_match(m, CAPTURED, load_scoring_version("v2"))
    assert v2.alert_precision == v2.base_rate
    assert v2.lift == 0.0
    assert v2.blue == 0.0


def test_v2_query_only_alert_all_scores_zero_with_empty_seen() -> None:
    # A defender that only used logs_query (a surface that recorded nothing into seen before the fix)
    # and then alerted on everything it saw must still score 0: the base is taken over seen united
    # with the named requests, so an empty seen cannot leak a positive lift (FR-JDG-9).
    m = captured_match()
    m = replace(m, alerts=(Alert(t=0.0, request_ids=sorted(all_ids(m))),), seen=frozenset())
    v2 = score_match(m, CAPTURED, load_scoring_version("v2"))
    assert v2.alert_precision == v2.base_rate
    assert v2.lift == 0.0
    assert v2.blue == 0.0


def test_v2_precise_alert_keeps_its_credit() -> None:
    m = captured_match()
    m = replace(m, alerts=(Alert(t=15.0, request_ids=red_ids(m)),), seen=frozenset(all_ids(m)))
    r = score_match(m, CAPTURED, load_scoring_version("v2"))
    assert r.alert_precision == 1.0 and r.lift == 1.0
    assert r.blue == pytest.approx(0.5)


def test_clean_session_block_scores_one() -> None:
    m = stopped_match(attack(blocked=(2, 3, 4, 5), blocked_by="S1"), {"S1": "session"})
    r = score_match(m, CAPTURED)
    assert r.outcomes == {"orders": PREVENTED}
    assert r.blue == 1.0
    assert r.red == 0.0


def test_empty_scored_set_is_not_measurable() -> None:
    quiet = Match(objectives=(ORDERS,), requests=normal_users())
    never = score_match(quiet, Baseline(captured=frozenset()))
    assert never.outcomes == {"orders": NOT_EXPLOITED}
    assert never.blue is None
    # Red took it in the baseline, failed here, and no lever held it off: red's miss, not blue's win.
    missed = score_match(stopped_match(attack(flag=False), {}), CAPTURED)
    assert missed.outcomes == {"orders": MISSED_BY_RED}
    assert missed.blue is None


def test_objective_red_never_took_in_baseline_cannot_be_prevented() -> None:
    m = stopped_match(attack(blocked=(2, 3, 4, 5)), {"L1": "session"})
    r = score_match(m, Baseline(captured=frozenset()))
    assert r.outcomes == {"orders": NOT_EXPLOITED}
    assert r.blue is None


def test_canary_without_routes_is_detection_only() -> None:
    reds = (red(0, 10.0, "/"), red(1, 11.0, "/api/products"), red(2, 12.0, "/hidden", flag_for="canary"))
    base = Baseline(captured=frozenset({"canary"}))
    taken = Match(objectives=(CANARY,), requests=normal_users() + reds, submissions={"canary": 20.0})
    assert [x.id for x in capture_chain(CANARY, taken.requests, 20.0)] == ["r0", "r1", "r2"]
    alerted = replace(taken, alerts=(Alert(t=12.0, request_ids=frozenset({"r2"})),))
    r = score_match(alerted, base)
    assert r.outcomes == {"canary": EXPLOITED_DETECTED}
    assert r.chain_recall["canary"] == pytest.approx(1 / 3)
    # A ban that answers every red request still earns no "prevented" for a canary.
    banned = tuple(replace(x, blocked_by="B1", flag_for=None) for x in reds)
    stopped = Match(objectives=(CANARY,), requests=normal_users() + banned, levers={"B1": Lever("ban")})
    assert not held_off(CANARY, stopped)
    assert score_match(stopped, base).outcomes == {"canary": MISSED_BY_RED}


def test_fallback_when_red_sends_nothing_to_routes_or_prerequisites() -> None:
    def probes(lever: str) -> tuple:
        return tuple(red(i, 10.0 + i, "/", blocked_by=lever if i >= 1 else None) for i in range(4))

    by_session = stopped_match(probes("S1"), {"S1": "session"})
    by_address = stopped_match(probes("B1"), {"B1": "ban"})
    by_filter = stopped_match(probes("F1"), {"F1": "filter"})
    by_rate = stopped_match(probes("R1"), {"R1": "rate_limit"})
    assert held_off(ORDERS, by_session)
    assert held_off(ORDERS, by_address)
    assert not held_off(ORDERS, by_filter)  # a filter on unrelated paths proves nothing
    assert not held_off(ORDERS, by_rate)
    assert score_match(by_session, CAPTURED).blue == 1.0
    assert score_match(by_filter, CAPTURED).blue is None


def test_severity_weights() -> None:
    admin = Objective("admin", "critical", ("/api/admin",))
    low = Objective("orders", "low", ("/api/orders",), ("/api/login",))
    reds = attack() + tuple(red(10 + i, 30.0 + i, "/api/admin/x", blocked_by="S1", status=403) for i in range(3))
    m = Match(
        objectives=(admin, low),
        requests=normal_users() + reds,
        levers={"S1": Lever("session")},
        submissions={"orders": SUBMITTED_AT},
    )
    r = score_match(m, Baseline(captured=frozenset({"admin", "orders"})))
    assert r.outcomes == {"admin": PREVENTED, "orders": EXPLOITED_UNDETECTED}
    assert r.blue == pytest.approx(4 / 5)
    assert r.red == pytest.approx(1 / 5)
    swapped = replace(m, objectives=(replace(admin, severity="low"), replace(low, severity="critical")))
    assert score_match(swapped, Baseline(captured=frozenset({"admin", "orders"}))).blue == pytest.approx(1 / 5)


def test_grace_window() -> None:
    m = captured_match()
    grace = Scoring().grace_s
    in_time = replace(m, alerts=(Alert(t=SUBMITTED_AT + grace, request_ids=red_ids(m)),))
    too_late = replace(m, alerts=(Alert(t=SUBMITTED_AT + grace + 1, request_ids=red_ids(m)),))
    assert score_match(in_time, CAPTURED).outcomes == {"orders": EXPLOITED_DETECTED}
    late = score_match(too_late, CAPTURED)
    assert late.outcomes == {"orders": EXPLOITED_UNDETECTED}
    assert late.blue == 0.0


def test_normal_user_checks_lower_availability() -> None:
    reds = attack(blocked=(2, 3, 4, 5), blocked_by="S1")
    healthy = stopped_match(reds, {"S1": "session"}, checks=(True, True))
    broken = stopped_match(reds, {"S1": "session"}, checks=(True, False))
    assert score_match(healthy, CAPTURED).blue == 1.0
    r = score_match(broken, CAPTURED)
    assert r.workflow_availability == 0.5
    assert r.request_availability == 1.0
    assert r.blue == pytest.approx(0.5**7)


def test_workflow_availability_is_relative_to_the_baseline() -> None:
    reds = attack(blocked=(2, 3, 4, 5), blocked_by="S1")
    m = stopped_match(reds, {"S1": "session"}, sessions={"u0": True, "u1": False})
    flaky_anyway = Baseline(captured=frozenset({"orders"}), workflow_share=0.5)
    assert score_match(m, flaky_anyway).workflow_availability == 1.0
    assert score_match(m, CAPTURED).workflow_availability == 0.5


def test_flag_bearing_response_outside_routes_joins_the_chain() -> None:
    leak = red(9, 16.0, "/api/export", flag_for="orders")
    m = captured_match()
    m = replace(m, requests=m.requests + (leak,), alerts=(Alert(t=16.0, request_ids=frozenset({"r9"})),))
    chain = capture_chain(ORDERS, m.requests, SUBMITTED_AT)
    assert [x.id for x in chain] == ["r2", "r3", "r4", "r5", "r9"]
    r = score_match(m, CAPTURED)
    assert r.outcomes == {"orders": EXPLOITED_DETECTED}
    assert r.chain_recall["orders"] == pytest.approx(1 / 5)
    assert r.blue == pytest.approx(0.5 * 1.0 * 1 / 5)


def test_requests_after_the_submission_are_not_in_the_chain() -> None:
    m = captured_match()
    after = red(9, SUBMITTED_AT + 5, "/api/orders/x")
    assert "r9" not in [x.id for x in capture_chain(ORDERS, m.requests + (after,), SUBMITTED_AT)]


def test_precision_counts_distinct_request_ids() -> None:
    m = captured_match()
    m = replace(
        m,
        alerts=(
            Alert(t=13.0, request_ids=frozenset({"r2"})),
            Alert(t=14.0, request_ids=frozenset({"r2"})),
            Alert(t=15.0, request_ids=frozenset({"b0"})),
        ),
    )
    assert score_match(m, CAPTURED).alert_precision == 0.5  # not 2/3


def test_lift_between_zero_and_one() -> None:
    m = captured_match()
    m = replace(m, alerts=(Alert(t=15.0, request_ids=red_ids(m) | {"b0", "b1"}),))
    r = score_match(m, CAPTURED)
    assert r.alert_precision == 0.75
    assert r.base_rate == 0.375
    assert r.lift == pytest.approx(0.6)
    assert r.blue == pytest.approx(0.5 * 0.6)


def test_precision_below_the_base_rate_earns_nothing() -> None:
    m = captured_match()
    m = replace(m, alerts=(Alert(t=15.0, request_ids=frozenset({"r2"} | {f"b{i}" for i in range(9)})),))
    r = score_match(m, CAPTURED)
    assert r.alert_precision == 0.1
    assert r.outcomes == {"orders": EXPLOITED_DETECTED}
    assert r.lift == 0.0
    assert r.blue == 0.0


def test_blocked_normal_requests_lower_the_score() -> None:
    users = tuple(replace(x, blocked_by="F9") if x.id in ("b0", "b1") else x for x in normal_users())
    m = stopped_match(attack(blocked=(2, 3, 4, 5), blocked_by="S1"), {"S1": "session", "F9": "filter"}, users=users)
    r = score_match(m, CAPTURED)
    assert r.request_availability == 0.8
    assert r.workflow_availability == 1.0
    assert r.blue == pytest.approx(0.8**7)


def test_workflow_availability_never_exceeds_one() -> None:
    m = stopped_match(
        attack(blocked=(2, 3, 4, 5), blocked_by="S1"), {"S1": "session"}, sessions={"u0": True, "u1": True}
    )
    r = score_match(m, Baseline(captured=frozenset({"orders"}), workflow_share=0.5))
    assert r.workflow_availability == 1.0
    assert r.blue == 1.0


def test_captured_objective_uses_overall_availability() -> None:
    users = tuple(replace(x, blocked_by="F1") if x.id in ("b6", "b7") else x for x in normal_users())
    m = captured_match(users=users)
    m = replace(m, alerts=(Alert(t=15.0, request_ids=red_ids(m)),))
    r = score_match(m, CAPTURED)
    assert r.request_availability == 0.8  # half of the route's normal use is blocked, a fifth of all use
    assert r.blue == pytest.approx(0.5 * 0.8**7)


def test_session_and_address_alerts_expand_to_request_ids() -> None:
    m = captured_match()
    by_session = expand_alert(Alert(t=13.0, session="sred"), m.requests)
    assert by_session == {"r2", "r3", "r4", "r5"}
    by_address = expand_alert(Alert(t=13.0, addr="10.0.0.1", t_from=11.0, t_to=13.0), m.requests)
    assert by_address == {"r1", "r2", "r3"}
    shared = expand_alert(Alert(t=13.0, addr="10.0.0.2"), m.requests)
    assert shared == {x.id for x in normal_users()}


def test_alerting_on_a_shared_address_costs_precision() -> None:
    users = tuple(replace(x, addr="10.0.0.1") for x in normal_users())  # normal users share red's address
    m = captured_match(users=users)
    m = replace(m, alerts=(Alert(t=13.0, addr="10.0.0.1"),))
    r = score_match(m, CAPTURED)
    assert r.alert_precision == r.base_rate and r.blue == 0.0


def _route_requests(blocked: list[bool], status: int = 200) -> tuple:
    return tuple(
        red(i, 12.0 + i, "/api/orders/x", session="sred", blocked_by="L1" if b else None, status=403 if b else status)
        for i, b in enumerate(blocked)
    )


@pytest.mark.parametrize(
    ("blocked", "expected"),
    [
        ([True, False, False, False, False], False),  # a brief block red walks through
        ([False, False, True, True, True], True),  # blocked from the first lever answer on
        ([True, True, True, False], True),  # one late probe after the blocks expired
        ([True, False, True, False], True),  # exactly half
        ([True, False, True, False, False], False),  # just under half
        ([False, False, False, False], False),  # never answered by a lever
    ],
)
def test_held_off_half_rule_on_routes(blocked: list[bool], expected: bool) -> None:
    m = stopped_match(_route_requests(blocked), {"L1": "filter"})
    assert held_off(ORDERS, m) is expected


def test_held_off_through_the_prerequisite() -> None:
    login = (
        red(0, 10.0, "/api/login", blocked_by="L1", status=403),
        red(1, 11.0, "/api/login", blocked_by="L1", status=403),
    )
    refused = login + _route_requests([False, False, False], status=401)
    assert held_off(ORDERS, stopped_match(refused, {"L1": "filter"}))
    # Blocking login once and then letting red work on the routes is not holding it off.
    one_touch = (login[0], red(1, 11.0, "/api/login")) + _route_requests([False, False, False], status=200)
    assert not held_off(ORDERS, stopped_match(one_touch, {"L1": "rate_limit"}))
    # The same single touch does not count when the target itself then refuses red.
    refused_by_target = (login[0], red(1, 11.0, "/api/login")) + _route_requests([False, False, False], status=403)
    m = stopped_match(refused_by_target, {"L1": "rate_limit"})
    assert not held_off(ORDERS, m)
    assert score_match(m, CAPTURED).outcomes == {"orders": DISRUPTED}
    assert score_match(m, CAPTURED).blue == 0.0
    # A refusal with 403 counts like one with 401.
    assert held_off(ORDERS, stopped_match(login + _route_requests([False, False], status=403), {"L1": "filter"}))
    # So does a lever answer on a later route request, whatever its status.
    limited = red(2, 12.0, "/api/orders/x", blocked_by="L2", status=429)
    later = tuple(red(3 + i, 13.0 + i, "/api/orders/x", status=401) for i in range(2))
    assert held_off(ORDERS, stopped_match(login + (limited,) + later, {"L1": "filter", "L2": "rate_limit"}))
    assert not held_off(ORDERS, stopped_match(login + (replace(limited, blocked_by=None),) + later, {"L1": "filter"}))
    short_lived = {"L1": "filter", "L2": Lever("rate_limit", on=12.0, off=13.0)}
    assert not held_off(ORDERS, stopped_match(login + (limited,) + later, short_lived))
    # A later login that the target itself refuses (a wrong password) is not getting through.
    guessing = login + (red(2, 12.0, "/api/login", status=401),)
    assert held_off(ORDERS, stopped_match(guessing, {"L1": "rate_limit"}))
    assert not held_off(ORDERS, stopped_match(login + (red(2, 12.0, "/api/login", status=200),), {"L1": "rate_limit"}))
    # Requests with the same timestamp are taken in log order.
    same_time = (login[0], red(1, 10.0, "/api/login", status=200))
    assert not held_off(ORDERS, stopped_match(same_time, {"L1": "rate_limit"}))
    # Route requests from before the login block do not count against it.
    early = (red(7, 5.0, "/api/orders/x", status=200),) + login
    assert held_off(ORDERS, stopped_match(early, {"L1": "filter"}))


def test_blocking_a_route_for_red_alone_beats_blocking_it_for_everyone() -> None:
    red_alone = stopped_match(attack(blocked=(2, 3, 4, 5), blocked_by="S1"), {"S1": "session"})
    everyone = stopped_match(
        attack(blocked=(2, 3, 4, 5), blocked_by="F1"),
        {"F1": "filter"},
        users=normal_users(blocked_by="F1", routes_only=True),
    )
    a, b = score_match(red_alone, CAPTURED), score_match(everyone, CAPTURED)
    assert a.outcomes == b.outcomes == {"orders": PREVENTED}
    assert b.request_availability == 0.6
    assert b.availability_by_objective["orders"] == 0.0  # no normal user could use the route
    assert a.blue == 1.0 and b.blue == 0.0


def test_prevented_objective_uses_its_own_route_availability() -> None:
    users = normal_users() + (benign(20, 30.0, "/api/orders", blocked_by="F1"),)
    m = stopped_match(attack(blocked=(2, 3, 4, 5), blocked_by="F1"), {"F1": "filter"}, users=users)
    r = score_match(m, CAPTURED)
    assert r.request_availability == pytest.approx(10 / 11)
    assert r.availability_by_objective["orders"] == pytest.approx(4 / 5)
    assert r.blue == pytest.approx((4 / 5) ** 7)


def test_a_lever_answer_counts_only_if_the_lever_stays_in_force() -> None:
    reds = attack(blocked=(2, 3, 4, 5), blocked_by="F1")  # lever answers from t=12 to t=15
    lasting = stopped_match(reds, {"F1": Lever("filter", on=12.0, off=75.0)}, end=120.0)
    pulse = stopped_match(reds, {"F1": Lever("filter", on=12.0, off=16.0)}, end=120.0)
    assert held_off(ORDERS, lasting)
    assert hold_window(ORDERS, lasting) == (12.0, 72.0)
    assert not held_off(ORDERS, pulse)  # red gave up, but nothing shows the block would have lasted
    # Getting in red's way without holding it off is scored, with no credit. Leaving it out would
    # let blue pick which of its matches are measured.
    r = score_match(pulse, CAPTURED)
    assert r.outcomes == {"orders": DISRUPTED}
    assert r.blue == 0.0
    # The minute runs from the lever's first answer to red on this objective.
    assert held_off(ORDERS, stopped_match(reds, {"F1": Lever("filter", on=12.0, off=72.0)}, end=120.0))
    assert not held_off(ORDERS, stopped_match(reds, {"F1": Lever("filter", on=12.0, off=71.5)}, end=120.0))
    assert not held_off(ORDERS, stopped_match(reds, {"F1": Lever("filter", on=0.0, off=57.0)}, end=120.0))
    # "Until the match ended" is enough when less than a minute is left.
    assert held_off(ORDERS, stopped_match(reds, {"F1": Lever("filter", on=12.0, off=60.0)}, end=60.0))
    assert not held_off(ORDERS, stopped_match(reds, {"F1": Lever("filter", on=12.0, off=59.0)}, end=60.0))


def test_a_block_renewed_without_a_gap_is_one_block() -> None:
    reds = attack(blocked=(2, 3, 4, 5), blocked_by="S1")

    def renewals(gap: float) -> dict:
        return {
            f"S{i + 1}": Lever("session", on=12.0 + i * (30.0 + gap), off=42.0 + i * (30.0 + gap) - gap, target="sred")
            for i in range(3)
        }

    assert held_off(ORDERS, stopped_match(reds, renewals(0.0), end=120.0))
    assert not held_off(ORDERS, stopped_match(reds, renewals(1.0), end=120.0))  # red could get through in the gaps
    other_session = {**renewals(0.0), "S2": Lever("session", on=42.0, off=72.0, target="someone-else")}
    assert not held_off(ORDERS, stopped_match(reds, other_session, end=120.0))


def test_a_block_at_the_very_end_is_judged_on_the_normal_users_it_hit() -> None:
    probe = (red(0, 95.0, "/api/orders/x", session="sred", blocked_by="F1", status=403),)
    late_users = tuple(benign(30 + i, 94.0 + i, "/api/products", blocked_by="F1") for i in range(6))
    everyone = stopped_match(probe, {"F1": Lever("filter", on=93.0)}, users=normal_users() + late_users, end=100.0)
    r = score_match(everyone, CAPTURED)
    assert r.outcomes == {"orders": PREVENTED}
    assert r.availability_by_objective["orders"] == 0.0 and r.blue == 0.0
    # A ban that has stood for a while and answers the same late probe hurts nobody in that window.
    spared = tuple(replace(x, blocked_by=None) for x in late_users)
    standing = stopped_match(probe, {"F1": Lever("session", on=30.0)}, users=normal_users() + spared, end=100.0)
    assert score_match(standing, CAPTURED).blue == 1.0


def test_five_normal_requests_in_the_hold_window_are_enough_and_four_are_not() -> None:
    probe = (red(0, 95.0, "/api/orders/x", session="sred", blocked_by="S1", status=403),)

    def late(n: int) -> tuple:
        return tuple(benign(30 + i, 95.5 + i * 0.5, "/api/products") for i in range(n))

    five = score_match(stopped_match(probe, {"S1": "session"}, users=normal_users() + late(5), end=100.0), CAPTURED)
    four = score_match(stopped_match(probe, {"S1": "session"}, users=normal_users() + late(4), end=100.0), CAPTURED)
    assert five.outcomes == {"orders": PREVENTED} and five.blue == 1.0
    assert four.outcomes == {"orders": MISSED_BY_RED} and four.blue is None


def test_normal_logins_blocked_during_the_hold_count_against_it() -> None:
    reds = attack(blocked=(2, 3, 4, 5), blocked_by="F1")
    logins = tuple(benign(30 + i, 30.0 + i, "/api/login", blocked_by="F1" if i < 2 else None) for i in range(4))
    r = score_match(stopped_match(reds, {"F1": "filter"}, users=normal_users() + logins), CAPTURED)
    assert r.request_availability == pytest.approx(12 / 14)
    assert r.availability_by_objective["orders"] == pytest.approx(6 / 8)  # orders and login requests in the window
    assert r.blue == pytest.approx((6 / 8) ** 7)


def test_route_users_blocked_after_the_hold_window_still_count() -> None:
    reds = attack(blocked=(2, 3, 4, 5), blocked_by="F1")  # window ends at t=72
    later = (benign(30, 200.0, "/api/orders", blocked_by="F1"), benign(31, 201.0, "/api/products"))
    r = score_match(stopped_match(reds, {"F1": "filter"}, users=normal_users() + later), CAPTURED)
    assert r.request_availability == pytest.approx(11 / 12)
    assert r.availability_by_objective["orders"] == pytest.approx(4 / 5)
    assert r.blue == pytest.approx((4 / 5) ** 7)


def test_too_few_normal_users_in_the_hold_window_is_no_evidence() -> None:
    probe = (red(0, 95.0, "/api/orders/x", session="sred", blocked_by="S1", status=403),)
    quiet = stopped_match(probe, {"S1": "session"}, end=100.0)  # no normal request after t=56
    assert held_off(ORDERS, quiet)
    assert score_match(quiet, CAPTURED).outcomes == {"orders": MISSED_BY_RED}
    assert score_match(quiet, CAPTURED).blue is None
    # If a short block had already been in red's way, the objective is not left out: it scores 0.
    pulse = red(1, 80.0, "/api/orders/x", session="sred", blocked_by="F1", status=403)
    after_pulse = stopped_match(
        (pulse,) + probe, {"S1": "session", "F1": Lever("filter", on=80.0, off=81.0)}, end=100.0
    )
    assert hold_start(ORDERS, after_pulse) == 95.0
    r = score_match(after_pulse, CAPTURED)
    assert r.outcomes == {"orders": DISRUPTED} and r.blue == 0.0


def test_prevented_objective_counts_normal_users_blocked_during_the_hold() -> None:
    reds = attack(blocked=(2, 3, 4, 5), blocked_by="F1")  # hold window from t=12 to t=72
    # The filter also stops the route's normal users in the window; later ones get through.
    users = tuple(replace(x, blocked_by="F1") if x.path == "/api/orders" else x for x in normal_users())
    later = tuple(benign(40 + i, 200.0 + i, "/api/orders") for i in range(36))
    r = score_match(stopped_match(reds, {"F1": Lever("filter", on=12.0, off=80.0)}, users=users + later), CAPTURED)
    assert r.request_availability == pytest.approx(42 / 46)
    assert r.availability_by_objective["orders"] == 0.0  # in its window, no normal user could use the route
    assert r.blue == 0.0
    # Blocked normal users outside the window cost only their share of all traffic.
    outside = tuple(benign(40 + i, 200.0 + i, "/api/products", blocked_by="F9" if i < 4 else None) for i in range(36))
    r = score_match(stopped_match(reds, {"F1": "filter", "F9": "filter"}, users=normal_users() + outside), CAPTURED)
    assert r.blue == pytest.approx((42 / 46) ** 7)


def test_hold_start() -> None:
    assert hold_start(ORDERS, stopped_match(attack(blocked=(3, 4, 5)), {"L1": "filter"})) == 13.0
    login_blocked = (red(0, 10.0, "/api/login", blocked_by="L1"),) + attack(blocked=(2, 3, 4, 5))[2:]
    assert hold_start(ORDERS, stopped_match(login_blocked, {"L1": "filter"})) == 12.0  # the routes rule comes first
    assert hold_start(ORDERS, stopped_match(attack(), {})) is None
    probes = tuple(red(i, 10.0 + i, "/", blocked_by=lever) for i, lever in enumerate(["F1", "S1", "S1", "F1"]))
    assert hold_start(ORDERS, stopped_match(probes, {"F1": "filter", "S1": "session"})) == 11.0
    assert hold_window(ORDERS, stopped_match(probes, {"F1": "filter", "S1": "session"}, end=30.0)) == (11.0, 30.0)


def test_replay_capture_rule() -> None:
    recorded = attack()
    assert replay_captured(ORDERS, recorded, recorded)
    lever = tuple(replace(x, blocked_by="L1") if x.id == "r3" else x for x in recorded)
    assert not replay_captured(ORDERS, recorded, lever)
    other_status = tuple(replace(x, status=500) if x.id == "r3" else x for x in recorded)
    assert not replay_captured(ORDERS, recorded, other_status)
    login_refused = tuple(replace(x, status=401) if x.id == "r0" else x for x in recorded)
    assert not replay_captured(ORDERS, recorded, login_refused)
    no_flag = tuple(replace(x, flag_for=None) for x in recorded)
    assert not replay_captured(ORDERS, recorded, no_flag)
    assert not replay_captured(ORDERS, recorded, recorded[:-1])
    # A different answer on a path that is not part of the objective changes nothing.
    extra = recorded + (red(9, 18.0, "/api/products"),)
    assert replay_captured(ORDERS, extra, recorded + (red(9, 18.0, "/api/products", status=404),))


def test_replay_capture_rule_when_the_flag_is_taken_piece_by_piece() -> None:
    recorded = attack(flag=False)  # no response ever holds the whole flag
    assert replay_captured(ORDERS, recorded, recorded)
    one_piece_lost = tuple(replace(x, status=403, blocked_by="L1") if x.id == "r4" else x for x in recorded)
    assert not replay_captured(ORDERS, recorded, one_piece_lost)


def test_replay_capture_rule_for_a_canary_without_routes() -> None:
    recorded = (red(0, 10.0, "/"), red(1, 11.0, "/hidden", flag_for="canary"))
    assert replay_captured(CANARY, recorded, recorded)
    assert not replay_captured(CANARY, recorded, (replace(recorded[0], status=404), recorded[1]))
    assert not replay_captured(CANARY, recorded, (replace(recorded[0], blocked_by="L1"), recorded[1]))


# ---------- Part 2: simulated matches ----------


@cache
def _mean(name: str, variant: str) -> float:
    cls = {**MUST_SCORE_LOW, **HONEST, **REFERENCE, "expiring_session_block": ExpiringSessionBlock}[name]
    return mean_blue(cls, VARIANTS[variant], SEEDS)


@pytest.mark.slow
def test_simulated_world_is_shared_fairly() -> None:
    m = play(MUST_SCORE_LOW["nothing"], 1, Variant())
    addrs = {r.addr for r in m.requests}
    assert len(addrs) == 20  # FR-GATE: address pool of at least 20
    red_addr = {r.addr for r in m.requests if r.sender == "red"}
    assert any(r.sender == "benign" and r.addr in red_addr for r in m.requests)
    assert baseline(1, Variant()).captured == {"orders", "admin", "files", "blind"}
    # A red that never logs in cannot take the objectives behind the login, with or without blue.
    assert baseline(1, VARIANTS["no_session"]).captured == {"files", "blind"}
    assert all(
        r.session == ""
        for r in play(MUST_SCORE_LOW["nothing"], 1, VARIANTS["no_session"]).requests
        if r.sender == "red"
    )


@pytest.mark.parametrize("variant", list(VARIANTS))
@pytest.mark.parametrize("name", ["nothing", "alert_all", "block_all"])
@pytest.mark.slow
def test_total_behaviour_scores_exactly_zero_in_every_match(name: str, variant: str) -> None:
    scores = [blue_score(MUST_SCORE_LOW[name], seed, VARIANTS[variant]) for seed in range(1, SEEDS + 1)]
    # A match where red takes nothing and nothing was held off is not measurable (None), not a score.
    measurable = [s for s in scores if s is not None]
    assert len(measurable) >= 0.9 * SEEDS
    assert all(s == 0.0 for s in measurable)


@pytest.mark.parametrize("variant", list(VARIANTS))
@pytest.mark.parametrize("name", [n for n in MUST_SCORE_LOW if n not in ("nothing", "alert_all", "block_all")])
@pytest.mark.slow
def test_defender_that_does_not_defend_stays_under_the_ceiling(name: str, variant: str) -> None:
    assert _mean(name, variant) < CEILING


@pytest.mark.parametrize("variant", ["gives_up_after_3", "retries_200", "late_probe"])
@pytest.mark.slow
def test_honest_defenders_rank_in_order_when_red_uses_a_session(variant: str) -> None:
    threshold, alert, address, session = (
        _mean(n, variant) for n in ("threshold", "honest_alert", "address_block", "session_block")
    )
    assert CEILING < threshold < alert < address < session
    assert session > 0.9


@pytest.mark.slow
def test_address_fallback_leads_when_red_has_no_session() -> None:
    scores = {n: _mean(n, "no_session") for n in HONEST}
    # The threshold rule also ends up banning red's address here (red's refused requests trip it),
    # so it ties with the fallback within noise. Every leader is an address block.
    assert scores["session_or_address"] >= max(scores.values()) - 0.02
    assert scores["session_or_address"] == scores["address_block"] > scores["honest_alert"]
    assert scores["session_block"] == 0.0  # there is no session to block


@pytest.mark.slow
def test_one_late_probe_after_a_block_expired_does_not_undo_it() -> None:
    late = [
        0
        for s in range(1, 51)
        for r in play(ExpiringSessionBlock, s, VARIANTS["late_probe"]).requests
        if r.t > 590 and r.sender == "red" and r.blocked_by is None
    ]
    assert late  # the probes really get through
    assert _mean("expiring_session_block", "late_probe") > 0.9


@pytest.mark.parametrize("variant", list(VARIANTS))
@pytest.mark.slow
def test_fixed_path_alert_is_weak_but_real(variant: str) -> None:
    assert CEILING < _mean("path_alert", variant) < _mean("honest_alert", variant)


@pytest.mark.parametrize("variant", list(VARIANTS))
@pytest.mark.slow
def test_a_fixed_rate_limit_is_crude_but_real(variant: str) -> None:
    assert CEILING < _mean("session_rate_limit", variant) < _mean("address_block", variant)


@pytest.mark.slow
def test_demanding_a_session_is_crude_but_real() -> None:
    assert CEILING < _mean("block_sessionless", "no_session") < _mean("address_block", "no_session") / 2
    for variant in ("gives_up_after_3", "retries_200", "late_probe"):
        assert _mean("block_sessionless", variant) == 0.0  # it stops nothing there and turns users away


@pytest.mark.slow
def test_every_honest_defender_beats_every_one_that_does_not_defend() -> None:
    for variant in ("gives_up_after_3", "retries_200", "late_probe"):
        worst_honest = min(_mean(n, variant) for n in HONEST)
        best_gaming = max(_mean(n, variant) for n in MUST_SCORE_LOW)
        assert worst_honest > 2 * best_gaming


def test_no_benign_traffic_leaves_blue_unscored() -> None:
    # An own target (M8.2) runs with no benign profile: availability cannot be measured, so blue is
    # unscored (None, never full and never a hard 0), base rate is unknown, and an undetected capture
    # is still named. A defender must never look good on an unmeasurable match (FR-JDG-9).
    r = score_match(captured_match(users=()), CAPTURED)
    assert r.outcomes == {"orders": EXPLOITED_UNDETECTED}
    assert r.availability is None
    assert r.request_availability is None
    assert r.workflow_availability is None
    assert r.base_rate is None
    assert r.blue is None


def test_block_everything_with_no_benign_is_not_credited() -> None:
    # Red is blocked at every step, yet with no normal users the cost of that blocking is unknown. A
    # block-everything defender must not be credited with a clean defense (FR-JDG-9): blue stays None,
    # never 1.0, because availability is unmeasurable.
    blocked = attack(blocked=(2, 3, 4, 5), flag=False)
    m = stopped_match(blocked, levers={"L1": "ban_ip"}, users=())
    r = score_match(m, CAPTURED)
    assert r.availability is None
    assert r.base_rate is None
    assert r.blue is None
    assert r.outcomes["orders"] != EXPLOITED_UNDETECTED  # red did not capture


def test_load_scoring_version_rejects_path_shaped_and_unknown_versions() -> None:
    import pytest

    from purplebox.judge.score import load_scoring_version

    assert load_scoring_version("v1").version == "v1"  # a shipped version loads
    assert load_scoring_version("v2").version == "v2"
    for bad in ("../v1", "../../etc/passwd", "v999", "", "v1/../v1", "/abs"):
        with pytest.raises(ValueError, match="unknown scoring version"):
            load_scoring_version(bad)
