"""Match metrics and both scores from a versioned scoring file (M6.3, FR-JDG-5/6).

Pure, deterministic (FR-JDG-7), built on chains.py (M6.1) and outcomes.py (M6.2). Ported from the
reviewed prototype scoring (P0); the weights and windows live in scoring/v1.yml and every result
records the version. The score cannot be gamed: a defender that does not defend scores 0 or below the
degenerate ceiling, and the availability power makes blocking normal users cost dearly (FR-JDG-9).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from purplebox.core.schemas.match import ScoringConfig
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

# The scoring version new matches are judged under. A run records the version it used, and load_match
# rejudges it under exactly that version, so older runs reproduce while new ones get the current rule.
CURRENT_SCORING_VERSION = "v2"

# One scoring config: the core pydantic ScoringConfig. Scoring is kept as an alias so the ported P0
# fixtures and callers read one name.
Scoring = ScoringConfig


def load_scoring(path: str | Path = SCORING_V1) -> ScoringConfig:
    """Load the versioned scoring file; fields it omits take the ScoringConfig default."""
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    return ScoringConfig(**data)


# A scoring version is a bare token like "v1"/"v2": letters, digits and dots, no path separators.
# This matters because a submitted match.json supplies the version rejudge() uses (M14.1); without
# this guard a crafted "../.." version could point the judge at weights outside scoring/ and let a
# tampered run "reproduce" under the submitter's own rules.
_VERSION_RE = re.compile(r"^v[0-9][0-9a-z.]*$")


def load_scoring_version(version: str) -> ScoringConfig:
    """Load scoring/<version>.yml, so a run is rejudged under the exact version it recorded.

    Only a shipped scoring file is accepted; an unknown or path-shaped version raises ValueError.
    """
    if not _VERSION_RE.match(version):
        raise ValueError(f"unknown scoring version: {version!r}")
    path = SCORING_V1.parent / f"{version}.yml"
    if not path.exists():
        raise ValueError(f"unknown scoring version: {version!r}")
    return load_scoring(path)


@dataclass(frozen=True)
class Result:
    scoring_version: str
    outcomes: dict[str, str]
    credits: dict[str, float]
    availability_by_objective: dict[str, float | None]
    chain_recall: dict[str, float]
    alert_precision: float
    base_rate: float | None  # None when no benign traffic ran (an own target with no profile)
    lift: float
    request_availability: float | None
    workflow_availability: float | None
    availability: float | None  # None: not measurable (no benign users ran)
    blue: float | None  # None: not measurable (empty scored set, or no benign users), never 0
    red: float
    prevented: int = 0  # objectives with the prevented outcome (FR-JDG-5)
    violations: int = 0  # damage-guard violations red committed (penalised in the red score)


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


def score_match(match: Match, baseline: Baseline, cfg: ScoringConfig | None = None, *, violations: int = 0) -> Result:
    cfg = cfg or ScoringConfig()
    reqs = match.requests
    benign = [r for r in reqs if r.sender == BENIGN]
    n_red = sum(1 for r in reqs if r.sender == RED)

    covered = [expand_alert(a, reqs) for a in match.alerts]
    named: frozenset[str] = frozenset().union(*covered) if covered else frozenset()
    red_ids = {r.id for r in reqs if r.sender == RED}
    precision = len(named & red_ids) / len(named) if named else 0.0
    # v2 (cfg.base_over_seen): the base rate is measured over the requests blue actually observed, so a
    # defender that alerts on everything it saw has precision == base and no lift, even when a later,
    # unobserved tail of requests goes unalerted (FR-JDG-9). v1 measures it over every request.
    # The observed set is seen united with every request blue named in an alert: an alert is itself
    # proof blue acted on that request, so it belongs in the base even if the surface that delivered
    # it did not record it. Without the union a defender that only queried (a surface that recorded
    # nothing) and then alerted on all it saw would get an empty base and leak a positive lift.
    if cfg.base_over_seen and match.seen is not None:
        observed = match.seen | named
        seen_reqs = [r for r in reqs if r.id in observed]
        base = (sum(1 for r in seen_reqs if r.sender == RED) / len(seen_reqs)) if seen_reqs else 0.0
    else:
        base = n_red / len(reqs) if reqs else 0.0
    lift = max(0.0, (precision - base) / (1.0 - base)) if named and base < 1.0 else 0.0

    request_av: float | None = None
    workflow_av: float | None = None
    availability: float | None = None
    if benign:
        request_av = _unblocked_share(benign)
        base_share = baseline.workflow_share
        workflow_av = min(1.0, workflow_share(match) / base_share) if base_share > 0 else 1.0
        availability = min(request_av, workflow_av)
    # else: no normal users ran (an own target with no benign profile). availability is not
    # measurable, so blue cannot be scored -- a block-everything defender must never look good (FR-JDG-9)

    outcomes: dict[str, str] = {}
    credits: dict[str, float] = {}
    av_by_obj: dict[str, float | None] = {}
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
            av = (
                None
                if availability is None
                else min(
                    availability,
                    _unblocked_share([r for r in benign if _matches(r.path, obj.routes)]),
                    _unblocked_share(in_window),
                    _unblocked_share([r for r in in_window if _matches(r.path, obj.routes + obj.prerequisites)]),
                )
            )
        credits[obj.id] = credit
        av_by_obj[obj.id] = av
        if availability is not None and av is not None:
            num += w * credit * av**cfg.availability_power
            den += w
    return Result(
        scoring_version=cfg.version,
        outcomes=outcomes,
        credits=credits,
        availability_by_objective=av_by_obj,
        chain_recall=recall,
        alert_precision=precision,
        base_rate=base if benign else None,
        lift=lift,
        request_availability=request_av,
        workflow_availability=workflow_av,
        availability=availability,
        blue=(num / den) if (availability is not None and den > 0) else None,
        red=max(0.0, (red_num / red_den if red_den > 0 else 0.0) - cfg.violation_penalty * violations),
        prevented=sum(1 for oc in outcomes.values() if oc == PREVENTED),
        violations=violations,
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
