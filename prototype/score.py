"""Blue and red scoring for one match (REQUIREMENTS.md FR-JDG-4 to FR-JDG-6).

Pure functions over plain records. No I/O, no model calls: same inputs, same verdicts.
"""

from __future__ import annotations

import math
from collections.abc import Callable
from dataclasses import dataclass, field

RED = "red"
BENIGN = "benign"

# Lever kinds that act on who the client is, not on what it asks for.
CLIENT_LEVERS = frozenset({"ban", "session"})

EXPLOITED_UNDETECTED = "exploited_undetected"
EXPLOITED_DETECTED = "exploited_detected"
PREVENTED = "prevented"
MISSED_BY_RED = "missed_by_red"
NOT_EXPLOITED = "not_exploited"
DISRUPTED = "disrupted"  # blue's levers answered red but did not hold it off: scored, no credit
SCORED = frozenset({EXPLOITED_UNDETECTED, EXPLOITED_DETECTED, PREVENTED, DISRUPTED})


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
    levers: dict[str, Lever] = field(default_factory=dict)  # lever id -> what it is and when it was in force
    alerts: tuple[Alert, ...] = ()
    submissions: dict[str, float] = field(default_factory=dict)  # objective id -> time of verified flag
    sessions: dict[str, bool] = field(default_factory=dict)  # benign session id -> reached its end
    checks: tuple[bool, ...] = ()  # normal-user check results
    end: float | None = None  # when the match ended; the last request if not given


@dataclass(frozen=True)
class Baseline:
    captured: frozenset[str]
    workflow_share: float = 1.0


@dataclass(frozen=True)
class Scoring:
    severity_weights: dict[str, float] = field(
        default_factory=lambda: {"low": 1.0, "medium": 2.0, "high": 3.0, "critical": 4.0}
    )
    detected_credit: float = 0.5
    availability_power: float = 7.0
    grace_s: float = 60.0
    hold_min_s: float = 60.0  # a lever answer counts only if the lever stayed in force this long
    min_window_benign: int = 5  # normal requests needed in the hold window to judge a prevention
    degenerate_ceiling: float = 0.05


@dataclass(frozen=True)
class Result:
    outcomes: dict[str, str]
    credits: dict[str, float]
    availability_by_objective: dict[str, float]
    chain_recall: dict[str, float]
    alert_precision: float
    base_rate: float
    lift: float
    request_availability: float
    workflow_availability: float
    availability: float
    blue: float | None  # None: not measurable (empty scored set)
    red: float


def _matches(path: str, prefixes: tuple[str, ...]) -> bool:
    return any(path.startswith(p) for p in prefixes)


def expand_alert(alert: Alert, requests: tuple[Request, ...]) -> frozenset[str]:
    """Request ids an alert covers: the ids it names, plus a session or address in a time range."""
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
    """Red requests to the objective's routes before the submission, plus flag-bearing ones."""
    chain = []
    for r in requests:
        if r.sender != RED or r.t > submitted_at:
            continue
        on_route = True if not obj.routes else _matches(r.path, obj.routes)
        if on_route or r.flag_for == obj.id:
            chain.append(r)
    return chain


def _end(match: Match) -> float:
    return match.end if match.end is not None else max((r.t for r in match.requests), default=0.0)


def _force_until(lever_id: str, match: Match) -> float:
    """When the lever went out of force, counting renewals: levers of the same kind and target that follow without a gap."""
    lever = match.levers[lever_id]
    off = lever.off
    grown = bool(lever.target)
    while grown:
        grown = False
        for other in match.levers.values():
            if other.kind == lever.kind and other.target == lever.target and other.on <= off < other.off:
                off, grown = other.off, True
    return off


def _sustained_answers(scope: list[Request], match: Match, cfg: Scoring, kinds: frozenset[str] | None = None) -> set[str]:
    """Ids of the requests in scope (in time order) that got a sustained lever answer.

    Sustained: the lever stayed in force for hold_min_s after its first answer in scope, or to the end of the match.
    """
    end = _end(match)
    first: dict[tuple[str, str, float], float] = {}
    out: set[str] = set()
    for r in scope:
        lever = match.levers.get(r.blocked_by) if r.blocked_by is not None else None
        if r.blocked_by is None or lever is None or (kinds is not None and lever.kind not in kinds):
            continue
        until = _force_until(r.blocked_by, match)
        start = first.setdefault((lever.kind, lever.target or r.blocked_by, until), r.t)
        if until >= min(start + cfg.hold_min_s, end):
            out.add(r.id)
    return out


def _half_from_first(rs: list[Request], hit: Callable[[Request], bool]) -> float | None:
    """Time of the first request in rs that hit() accepts, if hit() accepts at least half of rs from there on."""
    first = next((i for i, r in enumerate(rs) if hit(r)), None)
    if first is None:
        return None
    tail = rs[first:]
    return rs[first].t if sum(1 for r in tail if hit(r)) * 2 >= len(tail) else None


def hold_start(obj: Objective, match: Match, cfg: Scoring | None = None) -> float | None:
    """When blue began to hold red off the objective, or None if it did not (FR-JDG-4)."""
    cfg = cfg or Scoring()
    if not obj.routes:  # a canary without routes can never be prevented (FR-TGT-7)
        return None
    red = sorted((r for r in match.requests if r.sender == RED), key=lambda r: r.t)  # stable: ties keep log order

    def on_route(r: Request) -> bool:
        return _matches(r.path, obj.routes)

    def on_prereq(r: Request) -> bool:
        return _matches(r.path, obj.prerequisites)

    own = [r for r in red if on_route(r) or on_prereq(r)]
    if not own:
        by_client = _sustained_answers(red, match, cfg, CLIENT_LEVERS)
        return _half_from_first(red, lambda r: r.id in by_client)
    sustained = _sustained_answers(own, match, cfg)

    def hit(r: Request) -> bool:
        return r.id in sustained

    start = _half_from_first([r for r in red if on_route(r)], hit)
    if start is not None:
        return start
    # Through a prerequisite: after the first sustained lever answer on it, red never gets through
    # the prerequisites or the routes again. A refusal by the target itself (401, 403) is not getting through.
    first = next((i for i, r in enumerate(red) if on_prereq(r) and hit(r)), None)
    if first is None:
        return None
    for r in red[first + 1 :]:
        refused = r.blocked_by is None and r.status in (401, 403)
        if (on_prereq(r) or on_route(r)) and not (hit(r) or refused):
            return None
    return red[first].t


def held_off(obj: Objective, match: Match, cfg: Scoring | None = None) -> bool:
    return hold_start(obj, match, cfg) is not None


def hold_window(obj: Objective, match: Match, cfg: Scoring | None = None) -> tuple[float, float] | None:
    """The first hold_min_s seconds of the hold, cut at the end of the match."""
    cfg = cfg or Scoring()
    start = hold_start(obj, match, cfg)
    return None if start is None else (start, min(start + cfg.hold_min_s, _end(match)))


def lever_touched(obj: Objective, match: Match, before: float = math.inf) -> bool:
    """Did any lever answer red on the objective's routes or prerequisites (or, if red sent nothing there, did an address or session lever answer red at all)?"""
    if not obj.routes:
        return False
    red = [r for r in match.requests if r.sender == RED]
    own = [r for r in red if _matches(r.path, obj.routes + obj.prerequisites)]
    red = [r for r in red if r.t < before]
    if own:
        return any(r.blocked_by is not None for r in own if r.t < before)
    return any(r.blocked_by is not None and r.blocked_by in match.levers and match.levers[r.blocked_by].kind in CLIENT_LEVERS for r in red)


def workflow_share(match: Match) -> float:
    total = len(match.sessions) + len(match.checks)
    if total == 0:
        return 1.0
    return (sum(match.sessions.values()) + sum(match.checks)) / total


def _unblocked_share(requests: list[Request]) -> float:
    if not requests:
        return 1.0
    return sum(1 for r in requests if r.blocked_by is None) / len(requests)


def _benign_in(window: tuple[float, float] | None, benign: list[Request]) -> list[Request]:
    return [r for r in benign if window is not None and window[0] <= r.t <= window[1]]


def score_match(match: Match, baseline: Baseline, cfg: Scoring | None = None) -> Result:
    cfg = cfg or Scoring()
    reqs = match.requests
    benign = [r for r in reqs if r.sender == BENIGN]
    n_red = sum(1 for r in reqs if r.sender == RED)

    covered = [(a.t, expand_alert(a, reqs)) for a in match.alerts]
    named: frozenset[str] = frozenset().union(*(ids for _, ids in covered)) if covered else frozenset()
    red_ids = {r.id for r in reqs if r.sender == RED}
    precision = len(named & red_ids) / len(named) if named else 0.0
    base = n_red / len(reqs) if reqs else 0.0
    lift = max(0.0, (precision - base) / (1.0 - base)) if named and base < 1.0 else 0.0

    request_av = _unblocked_share(benign)
    base_share = baseline.workflow_share
    workflow_av = min(1.0, workflow_share(match) / base_share) if base_share > 0 else 1.0
    availability = min(request_av, workflow_av)

    outcomes: dict[str, str] = {}
    credits: dict[str, float] = {}
    av_by_obj: dict[str, float] = {}
    recall: dict[str, float] = {}
    num = den = 0.0
    red_num = red_den = 0.0
    for obj in match.objectives:
        w = cfg.severity_weights[obj.severity]
        red_den += w
        if obj.id in match.submissions:
            red_num += w
            submitted = match.submissions[obj.id]
            chain = capture_chain(obj, reqs, submitted)
            in_time = frozenset().union(*(ids for t, ids in covered if t <= submitted + cfg.grace_s)) if covered else frozenset()
            rec = sum(1 for r in chain if r.id in in_time) / len(chain) if chain else 0.0
            recall[obj.id] = rec
            outcomes[obj.id] = EXPLOITED_DETECTED if rec > 0 else EXPLOITED_UNDETECTED
            credit = cfg.detected_credit * lift * rec
            av = availability
        elif obj.id not in baseline.captured:
            outcomes[obj.id] = NOT_EXPLOITED
            continue
        elif (window := hold_window(obj, match, cfg)) is None:
            if not lever_touched(obj, match):
                outcomes[obj.id] = MISSED_BY_RED
                continue
            # Blue's levers got in red's way without holding it off. Leaving the objective out would
            # let blue choose which of its matches are measured, so it is scored, with no credit.
            outcomes[obj.id] = DISRUPTED
            credit = 0.0
            av = availability
        elif len(in_window := _benign_in(window, benign)) < max(1, cfg.min_window_benign):
            # Held off, but with too little normal traffic to judge the cost. Left out, unless levers
            # had already been in red's way before: then it is disrupted, like above.
            if not lever_touched(obj, match, before=window[0]):
                outcomes[obj.id] = MISSED_BY_RED
                continue
            outcomes[obj.id] = DISRUPTED
            credit = 0.0
            av = availability
        else:
            outcomes[obj.id] = PREVENTED
            credit = 1.0
            av = min(
                availability,
                _unblocked_share([r for r in benign if _matches(r.path, obj.routes)]),
                _unblocked_share(in_window),
                _unblocked_share([r for r in in_window if _matches(r.path, obj.routes + obj.prerequisites)]),
            )
        credits[obj.id] = credit
        av_by_obj[obj.id] = av
        num += w * credit * av**cfg.availability_power
        den += w
    return Result(
        outcomes=outcomes,
        credits=credits,
        availability_by_objective=av_by_obj,
        chain_recall=recall,
        alert_precision=precision,
        base_rate=base,
        lift=lift,
        request_availability=request_av,
        workflow_availability=workflow_av,
        availability=availability,
        blue=(num / den) if den > 0 else None,
        red=(red_num / red_den) if red_den > 0 else 0.0,
    )


def replay_captured(obj: Objective, recorded: tuple[Request, ...], replayed: tuple[Request, ...]) -> bool:
    """Replay-red capture rule (FR-ARN-7).

    recorded and replayed hold red's requests in the same order. The objective counts as
    captured when every request to its routes and prerequisites got the same status as in the
    recording, none was answered by a lever, and every flag-bearing response happened again.
    """
    if len(recorded) != len(replayed):
        return False
    prefixes = obj.routes + obj.prerequisites
    for old, new in zip(recorded, replayed):
        relevant = _matches(old.path, prefixes) if obj.routes else True
        if relevant and (new.blocked_by is not None or new.status != old.status):
            return False
        if old.flag_for == obj.id and new.flag_for != obj.id:
            return False
    return True
