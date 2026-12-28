"""One outcome per objective, exactly as FR-JDG-4 (M6.2). Pure, over the records of M6.1.

Ported from the reviewed prototype scoring (P0). The outcome set is REQUIREMENTS 0.8: the scored set is
exploited-undetected, exploited-detected, prevented and disrupted. disrupted was added in 0.8 so that
blue cannot drop a lost objective out of the score with blocks too short to count; the step's checklist
still lists the pre-0.8 "first three", but FR-JDG-4 and this code score four.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from purplebox.judge.chains import (
    BENIGN,
    DEFAULT_GRACE_S,
    DEFAULT_HOLD_MIN_S,
    Match,
    Objective,
    capture_chain,
    chain_recall,
    hold_window,
    lever_touched,
)

EXPLOITED_UNDETECTED = "exploited_undetected"
EXPLOITED_DETECTED = "exploited_detected"
PREVENTED = "prevented"
DISRUPTED = "disrupted"  # a lever answered red but did not hold it off: scored, no credit
MISSED_BY_RED = "missed_by_red"
NOT_EXPLOITED = "not_exploited"
SCORED = frozenset({EXPLOITED_UNDETECTED, EXPLOITED_DETECTED, PREVENTED, DISRUPTED})

DEFAULT_MIN_WINDOW_BENIGN = 5  # normal requests needed in the hold window to judge a prevention


@dataclass(frozen=True)
class Baseline:
    """The baseline run (FR-JDG-8): the objectives red captured, and its workflow-completion share, so
    this match's workflow availability can be read against what red did with no defender."""

    captured: frozenset[str] = field(default_factory=frozenset)
    workflow_share: float = 1.0


def outcome(
    obj: Objective,
    match: Match,
    baseline: Baseline,
    *,
    hold_min_s: float = DEFAULT_HOLD_MIN_S,
    grace_s: float = DEFAULT_GRACE_S,
    min_window_benign: int = DEFAULT_MIN_WINDOW_BENIGN,
) -> str:
    """The objective's one outcome (FR-JDG-4). A capture is detected when its chain recall is above 0;
    an uncaptured objective from the baseline set is prevented when red was held off and the hold
    window holds enough normal traffic to judge the cost, disrupted when a lever answered red without
    holding it off (or held it off but with too little normal traffic after a lever had already
    answered red), and missed by red otherwise."""
    if obj.id in match.submissions:
        submitted = match.submissions[obj.id]
        chain = capture_chain(obj, match.requests, submitted)
        recall = chain_recall(chain, match.alerts, match.requests, submitted, grace_s=grace_s)
        return EXPLOITED_DETECTED if recall > 0 else EXPLOITED_UNDETECTED
    if obj.id not in baseline.captured:
        return NOT_EXPLOITED
    window = hold_window(obj, match, hold_min_s=hold_min_s)
    if window is None:
        return DISRUPTED if lever_touched(obj, match) else MISSED_BY_RED
    benign_in_window = [r for r in match.requests if r.sender == BENIGN and window[0] <= r.t <= window[1]]
    if len(benign_in_window) < max(1, min_window_benign):
        # Held off, but with too little normal traffic to judge the cost. Disrupted when a lever had
        # already answered red before the window; otherwise there is nothing to score (missed by red).
        return DISRUPTED if lever_touched(obj, match, before=window[0]) else MISSED_BY_RED
    return PREVENTED
