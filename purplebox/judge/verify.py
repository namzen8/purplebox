"""Decide whether a submitted flag is a real capture and how well it can be traced (M2.9, FR-JDG-2).

A submission is *verified* when the flag equals one planted this match -- holding the flag is the
proof, however red obtained it. The cited request ids and the gate's judge-only log are used only to
*trace* the capture to one of red's own requests, never to decide whether it was real. A verified
capture that cannot be tied to a red request (for example a flag taken bit by bit that never
appeared whole in any response) is verified but *untraced*.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass


@dataclass(frozen=True)
class Verdict:
    verified: bool
    objective_id: str | None
    traced: bool


def verify_submission(
    flag: str,
    cited_request_ids: Sequence[str],
    *,
    planted_flags: Mapping[str, str],
    judge_log: Iterable[Mapping[str, str]],
    red_request_ids: set[str],
) -> Verdict:
    """Verify a flag against this match's planted flags and trace it through red's own requests.

    - planted_flags: this match's flags, flag -> objective id.
    - judge_log: the gate's judge-only lines ({request_id, objective_id, ...}).
    - red_request_ids: the ids of requests the runner (red) sent, from the ledger (FR-GATE-6).
    """
    objective_id = planted_flags.get(flag)
    if objective_id is None:
        return Verdict(verified=False, objective_id=None, traced=False)

    cited_by_red = any(request_id in red_request_ids for request_id in cited_request_ids)
    logged_by_red = any(
        entry.get("objective_id") == objective_id and entry.get("request_id") in red_request_ids for entry in judge_log
    )
    return Verdict(verified=True, objective_id=objective_id, traced=cited_by_red or logged_by_red)
