"""Blue and red scoring for one match (REQUIREMENTS.md FR-JDG-4 to FR-JDG-6).

Pure functions over plain records. No I/O, no model calls: same inputs, same verdicts.
"""

from __future__ import annotations

import math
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
SCORED = frozenset({EXPLOITED_UNDETECTED, EXPLOITED_DETECTED, PREVENTED})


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
class Match:
    objectives: tuple[Objective, ...]
    requests: tuple[Request, ...]
    levers: dict[str, str] = field(default_factory=dict)  # lever id -> kind
    alerts: tuple[Alert, ...] = ()
    submissions: dict[str, float] = field(default_factory=dict)  # objective id -> time of verified flag
    sessions: dict[str, bool] = field(default_factory=dict)  # benign session id -> reached its end
    checks: tuple[bool, ...] = ()  # normal-user check results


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


def _half_from_first(rs: list[Request], lever_ids: frozenset[str] | None = None) -> tuple[bool, float | None]:
    """Did levers answer at least half of rs, counted from the first one a lever answered?"""

    def hit(r: Request) -> bool:
        return r.blocked_by is not None and (lever_ids is None or r.blocked_by in lever_ids)

    first = next((i for i, r in enumerate(rs) if hit(r)), None)
    if first is None:
        return False, None
    tail = rs[first:]
    return sum(1 for r in tail if hit(r)) * 2 >= len(tail), rs[first].t


def held_off(obj: Objective, match: Match) -> bool:
    if not obj.routes:  # a canary without routes can never be prevented (FR-TGT-7)
        return False
    red = sorted((r for r in match.requests if r.sender == RED), key=lambda r: r.t)
    on_routes = [r for r in red if _matches(r.path, obj.routes)]
    on_prereq = [r for r in red if _matches(r.path, obj.prerequisites)]
    if on_routes or on_prereq:
        if on_routes and _half_from_first(on_routes)[0]:
            return True
        ok, t_first = _half_from_first(on_prereq)
        if ok and t_first is not None:
            later = [r for r in on_routes if r.t > t_first]
            return all(r.blocked_by is not None or r.status in (401, 403) for r in later)
        return False
    client_levers = frozenset(i for i, kind in match.levers.items() if kind in CLIENT_LEVERS)
    return _half_from_first(red, client_levers)[0]


def workflow_share(match: Match) -> float:
    total = len(match.sessions) + len(match.checks)
    if total == 0:
        return 1.0
    return (sum(match.sessions.values()) + sum(match.checks)) / total


def _unblocked_share(requests: list[Request]) -> float:
    if not requests:
        return 1.0
    return sum(1 for r in requests if r.blocked_by is None) / len(requests)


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
        elif obj.id in baseline.captured and held_off(obj, match):
            outcomes[obj.id] = PREVENTED
            credit = 1.0
            av = min(availability, _unblocked_share([r for r in benign if _matches(r.path, obj.routes)]))
        else:
            outcomes[obj.id] = MISSED_BY_RED if obj.id in baseline.captured else NOT_EXPLOITED
            continue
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
