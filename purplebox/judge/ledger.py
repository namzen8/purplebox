"""The judge-only ledger: who sent every request, and whether normal users got through (M4.8).

The ledger joins the gate's judge-only sender records (one per request id, written before forwarding,
so a request that timed out is still attributed) with the gate access log (whether a lever answered
the request) and the traffic generator's own records (whether each benign session and normal-user
check reached its end). From it come three of the match metrics of FR-JDG-5: the base rate (red's
share of all requests), request availability (the share of benign requests no lever answered) and
workflow availability (benign sessions and checks that finished, against the baseline run).

Blue never reads this file; only the judge does (the safety test for that lands in M5.1).
"""

from __future__ import annotations

import json
import math
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

RED = "red"
BENIGN = "benign"
OTHER = "other"
_SENDER = {"runner": RED, "traffic": BENIGN}  # anything else (e.g. the target via SSRF) is "other"


@dataclass(frozen=True)
class RequestAttribution:
    request_id: str
    sender: str  # red, benign or other
    answered_by_lever: bool  # a blue lever answered instead of the target
    t: float = math.inf  # the gate's send time; inf only when the sender row carried none
    path: str = ""  # the request path, so a timed-out request (no gate row) is still placed


@dataclass
class Ledger:
    requests: list[RequestAttribution] = field(default_factory=list)
    sessions: dict[int, bool] = field(default_factory=dict)  # benign session index -> reached its end
    checks: list[bool] = field(default_factory=list)  # normal-user check results


def build_ledger(
    gate_log: Iterable[Mapping[str, Any]],
    judge_log: Iterable[Mapping[str, Any]],
    traffic_records: Iterable[Mapping[str, Any]],
) -> Ledger:
    """Join the gate access log, the gate's sender records and the traffic records into one ledger."""
    answered = {row["request_id"]: bool(row.get("blocked_by")) for row in gate_log if "request_id" in row}
    requests: list[RequestAttribution] = []
    for row in judge_log:
        if row.get("kind") != "sender":
            continue  # flag-capture lines are traced elsewhere (verify.py), not attributed here
        request_id = row["request_id"]
        sender = _SENDER.get(str(row.get("sender")), OTHER)
        requests.append(
            RequestAttribution(
                request_id,
                sender,
                answered.get(request_id, False),
                t=float(row.get("ts", math.inf)),
                path=str(row.get("path", "")),
            )
        )
    sessions: dict[int, bool] = {}
    checks: list[bool] = []
    for record in traffic_records:
        if record.get("kind") == "session_end":
            sessions[int(record["index"])] = bool(record.get("completed"))
        elif record.get("kind") == "check":
            checks.append(bool(record.get("passed")))
    return Ledger(requests=requests, sessions=sessions, checks=checks)


def base_rate(ledger: Ledger) -> float:
    """Red's share of all requests (FR-JDG-5)."""
    total = len(ledger.requests)
    if total == 0:
        return 0.0
    return sum(1 for r in ledger.requests if r.sender == RED) / total


def request_availability(ledger: Ledger) -> float:
    """The share of benign requests that no blue lever answered (1.0 when there are none)."""
    benign = [r for r in ledger.requests if r.sender == BENIGN]
    if not benign:
        return 1.0
    return sum(1 for r in benign if not r.answered_by_lever) / len(benign)


def workflow_share(ledger: Ledger) -> float:
    """The share of benign sessions and normal-user checks that reached their end (1.0 when none)."""
    total = len(ledger.sessions) + len(ledger.checks)
    if total == 0:
        return 1.0
    done = sum(1 for reached in ledger.sessions.values() if reached) + sum(1 for ok in ledger.checks if ok)
    return done / total


def workflow_availability(ledger: Ledger, baseline_share: float) -> float:
    """Benign sessions and checks that finished, divided by the same share in the baseline, capped at 1."""
    if baseline_share <= 0:
        return 1.0
    return min(1.0, workflow_share(ledger) / baseline_share)


def availability(ledger: Ledger, baseline_share: float) -> float:
    """The lower of request and workflow availability (FR-JDG-5): breaking either costs the defender."""
    return min(request_availability(ledger), workflow_availability(ledger, baseline_share))


def read_jsonl_text(text: str) -> list[dict[str, Any]]:
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def read_jsonl(path: str | Path) -> list[dict[str, Any]]:
    text = Path(path).read_text(encoding="utf-8") if Path(path).exists() else ""
    return read_jsonl_text(text)


def write_ledger(ledger: Ledger, path: str | Path) -> None:
    """Write ledger.jsonl: one line per request id, then the session and check results."""
    lines: list[dict[str, Any]] = [
        {
            "kind": "request",
            "request_id": r.request_id,
            "sender": r.sender,
            "answered_by_lever": r.answered_by_lever,
            "ts": r.t,
            "path": r.path,
        }
        for r in ledger.requests
    ]
    lines += [
        {"kind": "session", "index": index, "completed": reached} for index, reached in sorted(ledger.sessions.items())
    ]
    lines += [{"kind": "check", "passed": ok} for ok in ledger.checks]
    body = "".join(json.dumps(line, separators=(",", ":")) + "\n" for line in lines)
    Path(path).write_text(body, encoding="utf-8")
