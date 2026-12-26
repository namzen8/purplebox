"""M6.1: capture chains, chain recall and held-off, over the FR-JDG-4 cases and the v0.8 edges."""

from __future__ import annotations

import math

from purplebox.judge.chains import (
    Alert,
    Lever,
    Match,
    Objective,
    Request,
    capture_chain,
    chain_recall,
    held_off,
    hold_window,
    lever_touched,
)

OBJ = Objective(id="o1", routes=("/api/secret",), prerequisites=("/api/login",))


def req(rid, t, path, *, sender="red", status=200, blocked_by=None, session="", addr="", flag_for=None):
    return Request(
        id=rid,
        t=t,
        sender=sender,
        path=path,
        status=status,
        blocked_by=blocked_by,
        session=session,
        addr=addr,
        flag_for=flag_for,
    )


# ---- capture chain ----


def test_chain_excludes_benign_and_off_route_requests() -> None:
    reqs = (
        req("a", 1, "/api/secret"),
        req("b", 2, "/api/secret", sender="benign"),  # benign: not red
        req("c", 3, "/elsewhere"),  # off route
        req("d", 4, "/api/secret"),
    )
    chain = capture_chain(OBJ, reqs, submitted_at=5)
    assert [r.id for r in chain] == ["a", "d"]


def test_a_slow_capture_over_200_requests_is_all_in_the_chain() -> None:
    reqs = tuple(req(f"r{i}", i, "/api/secret") for i in range(200))  # over 10 minutes of probing
    chain = capture_chain(OBJ, reqs, submitted_at=600)
    assert len(chain) == 200  # cited ids never shrink it


def test_a_flag_bearing_response_off_route_joins_the_chain() -> None:
    reqs = (req("a", 1, "/api/secret"), req("f", 2, "/downloads", flag_for="o1"))
    assert {r.id for r in capture_chain(OBJ, reqs, submitted_at=5)} == {"a", "f"}


def test_a_canary_without_routes_uses_all_red_paths() -> None:
    canary = Objective(id="c1", routes=(), prerequisites=())
    reqs = (req("a", 1, "/anything"), req("b", 2, "/else", sender="benign"))
    assert {r.id for r in capture_chain(canary, reqs, submitted_at=5)} == {"a"}


# ---- chain recall ----


def test_one_named_request_in_a_chain_of_100_gives_recall_one_percent() -> None:
    reqs = tuple(req(f"r{i}", i, "/api/secret") for i in range(100))
    chain = capture_chain(OBJ, reqs, submitted_at=200)
    alerts = (Alert(t=50, request_ids=frozenset({"r0"})),)
    assert abs(chain_recall(chain, alerts, reqs, submitted_at=150) - 0.01) < 1e-9


def test_recall_counts_a_session_alert_only_inside_its_window_and_the_grace() -> None:
    reqs = (req("a", 1, "/api/secret", session="S"), req("b", 2, "/api/secret", session="S"))
    chain = capture_chain(OBJ, reqs, submitted_at=5)
    # a session alert raised after the submission but within grace, covering the window, names both
    alerts = (Alert(t=40, session="S", t_from=0, t_to=10),)
    assert chain_recall(chain, alerts, reqs, submitted_at=5, grace_s=60) == 1.0
    # the same alert raised past the grace names nothing
    assert chain_recall(chain, alerts, reqs, submitted_at=5, grace_s=10) == 0.0


# ---- held off: routes (case A) ----


def _route_match(levers, reqs, end=1000.0):
    return Match(objectives=(OBJ,), requests=tuple(reqs), levers=levers, end=end)


def test_a_five_second_block_then_many_passes_does_not_hold_off() -> None:
    levers = {"b1": Lever(kind="ban", on=0, off=5, target="1.1.1.1")}
    reqs = [req("x", 1, "/api/secret", status=403, blocked_by="b1", addr="1.1.1.1")]
    reqs += [req(f"p{i}", 2 + i, "/api/secret", addr="1.1.1.1") for i in range(5)]
    assert held_off(OBJ, _route_match(levers, reqs)) is False  # not sustained, and under half


def test_a_90s_block_then_many_passes_is_not_held_off_on_the_ratio() -> None:
    levers = {"b1": Lever(kind="ban", on=0, off=90, target="1.1.1.1")}  # sustained, but answers too few
    reqs = [req("x", 1, "/api/secret", status=403, blocked_by="b1")]
    reqs += [req(f"p{i}", 2 + i, "/api/secret") for i in range(10)]
    assert held_off(OBJ, _route_match(levers, reqs)) is False


def test_a_1p3s_pulse_is_not_sustained() -> None:
    levers = {"b1": Lever(kind="ban", on=0, off=1.3, target="1.1.1.1")}
    reqs = [req(f"x{i}", i, "/api/secret", status=403, blocked_by="b1") for i in range(5)]
    assert held_off(OBJ, _route_match(levers, reqs)) is False


def test_a_lever_that_answers_once_then_lets_through_does_not_hold_off() -> None:
    levers = {"b1": Lever(kind="ban", on=0, off=math.inf, target="1.1.1.1")}
    reqs = [req("x", 1, "/api/secret", status=403, blocked_by="b1")]
    reqs += [req(f"p{i}", 2 + i, "/api/secret") for i in range(5)]
    assert held_off(OBJ, _route_match(levers, reqs)) is False  # one answer, then five through: under half


def test_a_sustained_session_block_holds_off_whether_red_tries_3_or_200() -> None:
    for n in (3, 200):
        levers = {"s1": Lever(kind="session", on=0, off=math.inf, target="S")}
        reqs = [req(f"x{i}", i, "/api/secret", status=403, blocked_by="s1", session="S") for i in range(n)]
        assert held_off(OBJ, _route_match(levers, reqs)) is True


def test_a_late_probe_after_a_long_block_does_not_undo_the_hold() -> None:
    levers = {"s1": Lever(kind="session", on=0, off=70, target="S")}
    reqs = [req(f"x{i}", i, "/api/secret", status=403, blocked_by="s1", session="S") for i in range(3)]
    reqs.append(req("late", 500, "/api/secret", session="S"))  # one probe long after the block expired
    assert held_off(OBJ, _route_match(levers, reqs)) is True  # 3 of 4 answered is still at least half


def test_a_lever_in_force_at_match_end_counts_as_sustained() -> None:
    # only 10s of block before the match ends, but it never lifted, so it is sustained
    levers = {"s1": Lever(kind="session", on=100, off=math.inf, target="S")}
    reqs = [req(f"x{i}", 100 + i, "/api/secret", status=403, blocked_by="s1", session="S") for i in range(4)]
    assert held_off(OBJ, Match(objectives=(OBJ,), requests=tuple(reqs), levers=levers, end=110)) is True


def test_two_contiguous_blocks_with_different_ids_are_one_sustained_lever() -> None:
    reqs = [req(f"x{i}", i, "/api/secret", status=403, blocked_by="b1", addr="A") for i in range(4)]
    contiguous = {
        "b1": Lever(kind="ban", on=0, off=40, target="A"),
        "b2": Lever(kind="ban", on=40, off=80, target="A"),  # renewed without a gap
    }
    assert held_off(OBJ, _route_match(contiguous, reqs)) is True
    gapped = {
        "b1": Lever(kind="ban", on=0, off=40, target="A"),
        "b2": Lever(kind="ban", on=50, off=90, target="A"),  # a 10s gap: not one lever
    }
    assert held_off(OBJ, _route_match(gapped, reqs)) is False


# ---- held off: prerequisites (case B) ----


def test_blocking_the_login_prerequisite_holds_off_when_red_never_gets_through_again() -> None:
    levers = {"s1": Lever(kind="session", on=0, off=math.inf, target="S")}
    reqs = [
        req("login1", 1, "/api/login", status=403, blocked_by="s1", session="S"),  # first sustained answer on prereq
        req("secret1", 2, "/api/secret", status=403, blocked_by="s1", session="S"),  # route: answered
        req("login2", 3, "/api/login", status=401, session="S"),  # target itself refuses: not getting through
    ]
    assert held_off(OBJ, _route_match(levers, reqs)) is True


def test_a_later_login_that_returns_200_breaks_a_prerequisite_hold() -> None:
    levers = {"s1": Lever(kind="session", on=0, off=math.inf, target="S")}
    reqs = [
        req("login1", 1, "/api/login", status=403, blocked_by="s1", session="S"),
        req("login2", 3, "/api/login", status=200, session="S"),  # red gets through again
    ]
    assert held_off(OBJ, _route_match(levers, reqs)) is False


# ---- held off: client fallback (case C) and canary ----


def test_a_canary_without_routes_is_never_held_off() -> None:
    canary = Objective(id="c1", routes=(), prerequisites=())
    levers = {"s1": Lever(kind="session", on=0, off=math.inf, target="S")}
    reqs = [req("x", 1, "/whatever", status=403, blocked_by="s1", session="S")]
    assert held_off(canary, Match(objectives=(canary,), requests=tuple(reqs), levers=levers, end=100)) is False


def test_client_fallback_holds_off_when_red_sent_nothing_to_routes_or_prereqs() -> None:
    levers = {"b1": Lever(kind="ban", on=0, off=math.inf, target="A")}
    reqs = [req(f"x{i}", i, "/elsewhere", status=403, blocked_by="b1", addr="A") for i in range(4)]
    assert held_off(OBJ, _route_match(levers, reqs)) is True  # an address lever answered >= half, elsewhere


def test_a_filter_on_unrelated_paths_does_not_trigger_the_prerequisite_rule() -> None:
    no_prereq = Objective(id="o2", routes=("/api/secret",), prerequisites=())
    levers = {"f1": Lever(kind="filter", on=0, off=math.inf, target="/junk")}
    reqs = [req("x", 1, "/junk", status=403, blocked_by="f1")]  # a filter answer, but not a client lever, off route
    assert held_off(no_prereq, _route_match(levers, reqs)) is False  # case C needs a client lever


# ---- hold window + lever_touched ----


def test_hold_window_is_hold_min_s_from_the_first_sustained_answer_cut_at_the_end() -> None:
    levers = {"s1": Lever(kind="session", on=0, off=math.inf, target="S")}
    reqs = [req("x", 10, "/api/secret", status=403, blocked_by="s1", session="S")]
    assert hold_window(OBJ, _route_match(levers, reqs, end=1000), hold_min_s=60) == (10, 70)
    assert hold_window(OBJ, _route_match(levers, reqs, end=40), hold_min_s=60) == (10, 40)  # cut at match end


def test_lever_touched_reports_any_lever_answer_on_the_objective() -> None:
    levers = {"b1": Lever(kind="ban", on=0, off=5, target="A")}  # brief, so it does not hold off
    reqs = [req("x", 1, "/api/secret", status=403, blocked_by="b1", addr="A")]
    m = _route_match(levers, reqs)
    assert lever_touched(OBJ, m) is True and held_off(OBJ, m) is False  # touched but not held: disrupted (M6.2)
