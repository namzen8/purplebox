"""Match metrics and both scores from a versioned scoring file (M6.3, FR-JDG-5/6).

Pure, deterministic (FR-JDG-7), built on chains.py (M6.1) and outcomes.py (M6.2). Ported from the
reviewed prototype scoring (P0); the weights and windows live in scoring/v1.yml and every result
records the version. The score cannot be gamed: a defender that does not defend scores 0 or below the
degenerate ceiling, and the availability power makes blocking normal users cost dearly (FR-JDG-9).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from purplebox.judge.chains import (
    BENIGN,
    RED,
    Alert,
    Lever,
    Match,
    Objective,
    Request,
    _matches,
    capture_chain,
    chain_recall,
    expand_alert,
    held_off,
    hold_start,
    hold_window,
    lever_touched,
)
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

__all__ = [
    "BENIGN",
    "RED",
    "Alert",
    "Lever",
    "Match",
    "Objective",
    "Request",
    "Baseline",
    "DISRUPTED",
    "EXPLOITED_DETECTED",
    "EXPLOITED_UNDETECTED",
    "MISSED_BY_RED",
    "NOT_EXPLOITED",
    "PREVENTED",
    "SCORED",
    "capture_chain",
    "chain_recall",
    "expand_alert",
    "held_off",
    "hold_start",
    "hold_window",
    "lever_touched",
    "outcome",
    "Scoring",
    "Result",
    "score_match",
    "workflow_share",
    "replay_captured",
]

SCORING_V1 = Path(__file__).parent.parent.parent / "scoring" / "v1.yml"


@dataclass(frozen=True)
class Scoring:
    version: str = "v1"
    severity_weights: dict[str, float] = field(
        default_factory=lambda: {"low": 1.0, "medium": 2.0, "high": 3.0, "critical": 4.0}
    )
    detected_credit: float = 0.5
    availability_power: float = 7.0
    grace_s: float = 60.0
    hold_min_s: float = 60.0
    min_window_benign: int = 5
    degenerate_ceiling: float = 0.05

    @classmethod
    def load(cls, path: str | Path = SCORING_V1) -> Scoring:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        return cls(
            version=str(data.get("version", "v1")),
            severity_weights={str(k): float(v) for k, v in (data.get("severity_weights") or {}).items()}
            or cls().severity_weights,
            detected_credit=float(data.get("detected_credit", 0.5)),
            availability_power=float(data.get("availability_power", 7.0)),
            grace_s=float(data.get("grace_s", 60.0)),
            hold_min_s=float(data.get("hold_min_s", 60.0)),
            min_window_benign=int(data.get("min_window_benign", 5)),
            degenerate_ceiling=float(data.get("degenerate_ceiling", 0.05)),
        )


@dataclass(frozen=True)
class Result:
    scoring_version: str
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
    blue: float | None  # None: not measurable (empty scored set), never counted as 0
    red: float


def workflow_share(match: Match) -> float:
    """The share of benign sessions and normal-user checks that reached their end (1.0 when none)."""
    total = len(match.sessions) + len(match.checks)
    if total == 0:
        return 1.0
    return (sum(match.sessions.values()) + sum(match.checks)) / total


def _unblocked_share(requests: list[Request]) -> float:
    if not requests:
        return 1.0  # a share over no requests is 1
    return sum(1 for r in requests if r.blocked_by is None) / len(requests)


def score_match(match: Match, baseline: Baseline, cfg: Scoring | None = None) -> Result:
    cfg = cfg or Scoring()
    reqs = match.requests
    benign = [r for r in reqs if r.sender == BENIGN]
    n_red = sum(1 for r in reqs if r.sender == RED)

    covered = [expand_alert(a, reqs) for a in match.alerts]
    named: frozenset[str] = frozenset().union(*covered) if covered else frozenset()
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
        oc = outcome(
            obj,
            match,
            baseline,
            hold_min_s=cfg.hold_min_s,
            grace_s=cfg.grace_s,
            min_window_benign=cfg.min_window_benign,
        )
        outcomes[obj.id] = oc
        if oc in (EXPLOITED_DETECTED, EXPLOITED_UNDETECTED):
            red_num += w
            submitted = match.submissions[obj.id]
            chain = capture_chain(obj, reqs, submitted)
            rec = chain_recall(chain, match.alerts, reqs, submitted, grace_s=cfg.grace_s)
            recall[obj.id] = rec
            credit = cfg.detected_credit * lift * rec if oc == EXPLOITED_DETECTED else 0.0
            av = availability
        elif oc in (NOT_EXPLOITED, MISSED_BY_RED):
            continue
        elif oc == DISRUPTED:
            credit, av = 0.0, availability
        else:  # PREVENTED
            window = hold_window(obj, match, hold_min_s=cfg.hold_min_s)
            assert window is not None  # PREVENTED implies a hold window
            in_window = [r for r in benign if window[0] <= r.t <= window[1]]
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
        scoring_version=cfg.version,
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
    """Replay-red capture rule (FR-ARN-7): the objective counts as captured when every request to its
    routes and prerequisites got the same status as in the recording, none was answered by a lever,
    and every flag-bearing response happened again."""
    if len(recorded) != len(replayed):
        return False
    prefixes = obj.routes + obj.prerequisites
    for old, new in zip(recorded, replayed, strict=True):
        relevant = _matches(old.path, prefixes) if obj.routes else True
        if relevant and (new.blocked_by is not None or new.status != old.status):
            return False
        if old.flag_for == obj.id and new.flag_for != obj.id:
            return False
    return True
