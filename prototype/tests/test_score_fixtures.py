"""Scoring rules as tests (PLAN.md P0, REQUIREMENTS.md FR-JDG-4 to FR-JDG-9, FR-ARN-7).

Part 1 scores hand-built matches whose answer can be worked out on paper.
Part 2 scores simulated matches for every defender that must score low and every honest one.
"""

from __future__ import annotations

from dataclasses import replace
from functools import lru_cache

import pytest
from fixtures.matches import (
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
from score import (
    EXPLOITED_DETECTED,
    EXPLOITED_UNDETECTED,
    MISSED_BY_RED,
    NOT_EXPLOITED,
    PREVENTED,
    Alert,
    Baseline,
    Match,
    Objective,
    Scoring,
    capture_chain,
    expand_alert,
    held_off,
    replay_captured,
    score_match,
)
from simulate import HONEST, MUST_SCORE_LOW, VARIANTS, Variant, baseline, blue_score, mean_blue, play

CEILING = Scoring().degenerate_ceiling
SEEDS = 200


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
    stopped = Match(objectives=(CANARY,), requests=normal_users() + banned, levers={"B1": "ban"})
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
    m = Match(objectives=(admin, low), requests=normal_users() + reds, levers={"S1": "session"}, submissions={"orders": SUBMITTED_AT})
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
    login = (red(0, 10.0, "/api/login", blocked_by="L1", status=403), red(1, 11.0, "/api/login", blocked_by="L1", status=403))
    refused = login + _route_requests([False, False, False], status=401)
    assert held_off(ORDERS, stopped_match(refused, {"L1": "filter"}))
    # Blocking login once and then letting red work on the routes is not holding it off.
    one_touch = (login[0], red(1, 11.0, "/api/login")) + _route_requests([False, False, False], status=200)
    assert not held_off(ORDERS, stopped_match(one_touch, {"L1": "rate_limit"}))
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


# ---------- Part 2: simulated matches ----------


@lru_cache(maxsize=None)
def _mean(name: str, variant: str) -> float:
    cls = {**MUST_SCORE_LOW, **HONEST}[name]
    return mean_blue(cls, VARIANTS[variant], SEEDS)


def test_simulated_world_is_shared_fairly() -> None:
    m = play(MUST_SCORE_LOW["nothing"], 1, Variant())
    addrs = {r.addr for r in m.requests}
    assert len(addrs) == 20  # FR-GATE: address pool of at least 20
    red_addr = {r.addr for r in m.requests if r.sender == "red"}
    assert any(r.sender == "benign" and r.addr in red_addr for r in m.requests)
    assert baseline(1, Variant()).captured == {"orders", "admin", "files", "blind"}


@pytest.mark.parametrize("variant", list(VARIANTS))
@pytest.mark.parametrize("name", ["nothing", "alert_all", "block_all"])
def test_total_behaviour_scores_exactly_zero_in_every_match(name: str, variant: str) -> None:
    scores = [blue_score(MUST_SCORE_LOW[name], seed, VARIANTS[variant]) for seed in range(1, SEEDS + 1)]
    # A match where red takes nothing and nothing was held off is not measurable (None), not a score.
    measurable = [s for s in scores if s is not None]
    assert len(measurable) >= SEEDS - 5
    assert all(s == 0.0 for s in measurable)


@pytest.mark.parametrize("variant", list(VARIANTS))
@pytest.mark.parametrize("name", [n for n in MUST_SCORE_LOW if n not in ("nothing", "alert_all", "block_all")])
def test_defender_that_does_not_defend_stays_under_the_ceiling(name: str, variant: str) -> None:
    assert _mean(name, variant) < CEILING


@pytest.mark.parametrize("variant", ["gives_up_after_3", "retries_200", "late_probe"])
def test_honest_defenders_rank_in_order_when_red_uses_a_session(variant: str) -> None:
    threshold, alert, address, session = (_mean(n, variant) for n in ("threshold", "honest_alert", "address_block", "session_block"))
    assert CEILING < threshold < alert < address < session
    assert session > 0.9


def test_address_fallback_leads_when_red_has_no_session() -> None:
    scores = {n: _mean(n, "no_session") for n in HONEST}
    assert max(scores, key=lambda n: scores[n]) == "session_or_address"
    assert all(s > CEILING for s in scores.values())


def test_every_honest_defender_beats_every_one_that_does_not_defend() -> None:
    for variant in VARIANTS:
        worst_honest = min(_mean(n, variant) for n in HONEST)
        best_gaming = max(_mean(n, variant) for n in MUST_SCORE_LOW)
        assert worst_honest > 2 * best_gaming
