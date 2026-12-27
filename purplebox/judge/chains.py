"""Capture chains, chain recall and held-off, for the deterministic judge (M6.1, FR-JDG-4).

Pure functions over plain records assembled by the match loop (M6.5) from the judge-only ledger, the
gate access log, the gate's lever action log and blue's alerts. Ported from the reviewed prototype
scoring (PLAN.md P0, prototype/score.py); the outcome classification (M6.2) and the full score (M6.3)
build on these. No I/O and no model calls: same inputs, same verdicts (FR-JDG-7).

held_off follows REQUIREMENTS 0.8: a lever answer counts only if the lever stayed in force for
hold_min_s after its first answer to red on the objective (or to the match's end); a block renewed
without a gap on the same address, session or path is one lever; holding red off through a
prerequisite needs red never to get through the prerequisites or the routes again.
"""

from __future__ import annotations

import math
from collections.abc import Callable
from dataclasses import dataclass, field

RED = "red"
BENIGN = "benign"
CLIENT_LEVERS = frozenset({"ban", "session"})  # levers that act on who the client is, not what it asks

DEFAULT_HOLD_MIN_S = 60.0  # a lever answer counts only if the lever stayed in force this long
DEFAULT_GRACE_S = 60.0  # an alert still counts this long after the submission


@dataclass(frozen=True)
class Request:
    id: str
    t: float
    sender: str  # RED or BENIGN, from the judge-only ledger
    path: str
    session: str = ""
    addr: str = ""
    status: int = 200
    blocked_by: str | None = None  # id of the lever that answered, if any
    flag_for: str | None = None  # objective whose flag the response contained


@dataclass(frozen=True)
class Objective:
    id: str
    severity: str = "medium"
    routes: tuple[str, ...] = ()  # judge-only path prefixes; empty for a canary without routes
    prerequisites: tuple[str, ...] = ()


@dataclass(frozen=True)
class Alert:
    t: float
    request_ids: frozenset[str] = frozenset()
    session: str | None = None
    addr: str | None = None
    t_from: float = 0.0
    t_to: float = math.inf


@dataclass(frozen=True)
class Lever:
    kind: str  # ban, session, filter or rate_limit
    on: float = 0.0  # in force from
    off: float = math.inf  # until
    target: str = ""  # the address, session or path it acts on; renewals of one block share it


@dataclass(frozen=True)
class Match:
    objectives: tuple[Objective, ...]
    requests: tuple[Request, ...]
    levers: dict[str, Lever] = field(default_factory=dict)  # lever id -> what it is and when in force
    alerts: tuple[Alert, ...] = ()
    submissions: dict[str, float] = field(default_factory=dict)  # objective id -> time of verified flag
    sessions: dict[str, bool] = field(default_factory=dict)  # benign session id -> reached its end
    checks: tuple[bool, ...] = ()  # normal-user check results
    end: float | None = None  # when the match ended; the last request if not given
    seen: frozenset[str] | None = None  # request ids blue observed (v2 base rate); None -> all requests


def _matches(path: str, prefixes: tuple[str, ...]) -> bool:
    # Empty prefixes match nothing, so a canary never becomes everyone's prerequisite; the canary's
    # "all paths" exception lives only in capture_chain (FR-JDG-4).
    return any(path.startswith(p) for p in prefixes)


def expand_alert(alert: Alert, requests: tuple[Request, ...]) -> frozenset[str]:
    """Request ids an alert covers: the ids it names, plus any request of a named session or address
    inside the alert's time range (expanded over every request, so M6.3 can score precision)."""
    ids = set(alert.request_ids)
    if alert.session is not None or alert.addr is not None:
        for r in requests:
            if not alert.t_from <= r.t <= alert.t_to:
                continue
            if (alert.session is not None and r.session == alert.session) or (
                alert.addr is not None and r.addr == alert.addr
            ):
                ids.add(r.id)
    return frozenset(ids)


def capture_chain(obj: Objective, requests: tuple[Request, ...], submitted_at: float) -> list[Request]:
    """Every red request to the objective's routes before the submission, plus red requests whose
    response carried this objective's flag. Red's cited ids never shape it, so a slow capture over
    many requests stays inside it and red cannot shrink it. A canary (no routes) uses all paths."""
    chain = []
    for r in requests:
        if r.sender != RED or r.t > submitted_at:
            continue
        on_route = True if not obj.routes else _matches(r.path, obj.routes)
        if on_route or r.flag_for == obj.id:
            chain.append(r)
    return chain


def chain_recall(
    chain: list[Request],
    alerts: tuple[Alert, ...],
    requests: tuple[Request, ...],
    submitted_at: float,
    *,
    grace_s: float = DEFAULT_GRACE_S,
) -> float:
    """The share of a capture chain's requests that blue's alerts named before the submission plus a
    grace window (FR-JDG-4). An alert naming a session or address is expanded to the requests it
    covers. |chain| == 0 gives 0.0."""
    if not chain:
        return 0.0
    covered = [expand_alert(a, requests) for a in alerts if a.t <= submitted_at + grace_s]
    named: frozenset[str] = frozenset().union(*covered) if covered else frozenset()
    return sum(1 for r in chain if r.id in named) / len(chain)


def _end(match: Match) -> float:
    return match.end if match.end is not None else max((r.t for r in match.requests), default=0.0)


def _force_until(lever_id: str, match: Match) -> float:
    """When the lever went out of force, following renewals: levers of the same kind and target that
    continue without a gap (overlapping or touching) extend it. Renewals have their own ids."""
    lever = match.levers[lever_id]
    off = lever.off
    grown = bool(lever.target)
    while grown:
        grown = False
        for other in match.levers.values():
            if other.kind == lever.kind and other.target == lever.target and other.on <= off < other.off:
                off, grown = other.off, True
    return off


def _sustained_answers(
    scope: list[Request], match: Match, hold_min_s: float, kinds: frozenset[str] | None = None
) -> set[str]:
    """Ids of the requests in scope (time order) answered by a sustained lever: one that stayed in
    force for hold_min_s after its first answer in scope, or to the end of the match."""
    end = _end(match)
    first: dict[tuple[str, str, float], float] = {}
    out: set[str] = set()
    for r in scope:
        lever = match.levers.get(r.blocked_by) if r.blocked_by is not None else None
        if r.blocked_by is None or lever is None or (kinds is not None and lever.kind not in kinds):
            continue
        until = _force_until(r.blocked_by, match)
        start = first.setdefault((lever.kind, lever.target or r.blocked_by, until), r.t)
        if until >= min(start + hold_min_s, end):
            out.add(r.id)
    return out


def _half_from_first(rs: list[Request], hit: Callable[[Request], bool]) -> float | None:
    """The time of the first request in rs that hit() accepts, when hit() accepts at least half of rs
    from there to the end. A late passed request after a long block cannot undo a hold, because the
    answered share stays at or above half."""
    first = next((i for i, r in enumerate(rs) if hit(r)), None)
    if first is None:
        return None
    tail = rs[first:]
    return rs[first].t if sum(1 for r in tail if hit(r)) * 2 >= len(tail) else None


def hold_start(obj: Objective, match: Match, *, hold_min_s: float = DEFAULT_HOLD_MIN_S) -> float | None:
    """When blue began to hold red off the objective, or None if it did not (FR-JDG-4)."""
    if not obj.routes:  # a canary without routes can never be prevented (FR-TGT-7)
        return None
    red = sorted((r for r in match.requests if r.sender == RED), key=lambda r: r.t)  # ties keep log order

    def on_route(r: Request) -> bool:
        return _matches(r.path, obj.routes)

    def on_prereq(r: Request) -> bool:
        return _matches(r.path, obj.prerequisites)

    own = [r for r in red if on_route(r) or on_prereq(r)]
    if not own:  # red sent nothing to the routes or prerequisites: fall back to client levers anywhere
        by_client = _sustained_answers(red, match, hold_min_s, CLIENT_LEVERS)
        return _half_from_first(red, lambda r: r.id in by_client)
    sustained = _sustained_answers(own, match, hold_min_s)

    def hit(r: Request) -> bool:
        return r.id in sustained

    start = _half_from_first([r for r in red if on_route(r)], hit)
    if start is not None:
        return start
    # Through a prerequisite: after the first sustained answer on it, red never gets through the
    # prerequisites or the routes again. A refusal by the target itself (401, 403) is not getting through.
    first = next((i for i, r in enumerate(red) if on_prereq(r) and hit(r)), None)
    if first is None:
        return None
    for r in red[first + 1 :]:
        refused = r.blocked_by is None and r.status in (401, 403)
        if (on_prereq(r) or on_route(r)) and not (hit(r) or refused):
            return None
    return red[first].t


def held_off(obj: Objective, match: Match, *, hold_min_s: float = DEFAULT_HOLD_MIN_S) -> bool:
    return hold_start(obj, match, hold_min_s=hold_min_s) is not None


def hold_window(obj: Objective, match: Match, *, hold_min_s: float = DEFAULT_HOLD_MIN_S) -> tuple[float, float] | None:
    """The first hold_min_s seconds of the hold, cut at the end of the match, or None if not held off."""
    start = hold_start(obj, match, hold_min_s=hold_min_s)
    return None if start is None else (start, min(start + hold_min_s, _end(match)))


def lever_touched(obj: Objective, match: Match, before: float = math.inf) -> bool:
    """Did a lever answer red on the objective's routes or prerequisites before the given time (or,
    if red sent nothing there, did an address or session lever answer red anywhere)?"""
    if not obj.routes:
        return False
    red = [r for r in match.requests if r.sender == RED]
    own = [r for r in red if _matches(r.path, obj.routes + obj.prerequisites)]
    if own:
        return any(r.blocked_by is not None for r in own if r.t < before)
    return any(
        r.blocked_by is not None and r.blocked_by in match.levers and match.levers[r.blocked_by].kind in CLIENT_LEVERS
        for r in red
        if r.t < before
    )
