"""Turn a recorded match (the proxy's real logs) into score.py inputs, and replay it under a
defender. This is where the P0 scoring rules meet real traffic (PLAN.md P3).

A recording is a folder with gate.jsonl, ledger.jsonl, flags.jsonl, captures.jsonl and
traffic.json, as match.py writes them. score.py is not changed: we only build its records.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, replace
from pathlib import Path

from score import BENIGN, RED, Alert, Baseline, Lever, Match, Objective, Request, replay_captured

OBJECTIVES_FILE = Path(__file__).parent / "shop" / "objectives.json"


def _rows(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def load_objectives() -> tuple[Objective, ...]:
    data = json.loads(OBJECTIVES_FILE.read_text())
    return tuple(
        Objective(o["id"], o["severity"], tuple(o["routes"]), tuple(o["prerequisites"]))
        for o in data["objectives"]
    )


@dataclass(frozen=True)
class Recording:
    objectives: tuple[Objective, ...]
    requests: tuple[Request, ...]  # every request, red and benign, in time order
    red: tuple[Request, ...]  # red's requests only, in order (the replay source)
    submissions: dict[str, float]  # objective -> time red's flag was accepted, with no defender
    sessions: dict[str, bool]  # benign session -> reached its end, as recorded
    end: float

    def baseline(self) -> Baseline:
        completed = sum(self.sessions.values())
        share = completed / len(self.sessions) if self.sessions else 1.0
        return Baseline(captured=frozenset(self.submissions), workflow_share=share)


def load(folder: str | Path) -> Recording:
    root = Path(folder)
    gate = {r["request_id"]: r for r in _rows(root / "gate.jsonl")}
    sender = {r["request_id"]: ("runner" if r["sender"] == "runner" else "traffic") for r in _rows(root / "ledger.jsonl")}
    flag_for: dict[str, str] = {}
    for row in _rows(root / "flags.jsonl"):
        flag_for.setdefault(row["request_id"], row["objective"])

    requests = []
    for rid, g in gate.items():
        requests.append(Request(
            id=rid, t=g["ts"], sender=RED if sender.get(rid) == "runner" else BENIGN,
            path=g["path"], session=g.get("session_hash", ""), addr=g.get("src_ip", ""),
            status=g["status"], blocked_by=(g["blocked_by"] or None), flag_for=flag_for.get(rid),
        ))
    requests.sort(key=lambda r: (r.t, r.id))
    red = tuple(r for r in requests if r.sender == RED)

    submissions = {row["objective"]: row["ts"] for row in _rows(root / "captures.jsonl")}
    traffic = json.loads((root / "traffic.json").read_text())
    sessions = {str(o["session"]): bool(o.get("completed")) for o in traffic.get("outcomes", [])}
    end = max((r.t for r in requests), default=0.0)
    return Recording(load_objectives(), tuple(requests), red, submissions, sessions, end)


GATE_TO_SCORE_KIND = {"ban": "ban", "session": "session", "path": "filter", "rate": "rate_limit"}


def live(folder: str | Path) -> Match:
    """Score a match where blue acted live: its levers and alerts are already in the recording,
    and the gate's own blocked_by marks what it answered. The judge reads only these records.
    """
    import math

    root = Path(folder)
    rec = load(root)
    levers: dict[str, Lever] = {}
    for row in _rows(root / "levers.jsonl") if (root / "levers.jsonl").exists() else []:
        lid = row["id"]
        kind = GATE_TO_SCORE_KIND.get(row["kind"], "filter")
        if row.get("event") == "on":
            levers[lid] = Lever(kind=kind, on=row.get("on", 0.0),
                                off=(row.get("off") if row.get("off") is not None else math.inf), target=row.get("target", ""))
        elif row.get("event") == "off" and lid in levers:
            levers[lid] = replace(levers[lid], off=row.get("off", row.get("ts", math.inf)))
    alerts = []
    alert_file = root / "blue_alerts.jsonl"
    for row in _rows(alert_file) if alert_file.exists() else []:
        alerts.append(Alert(t=row["ts"], request_ids=frozenset(row.get("request_ids") or ()),
                            session=row.get("session"), addr=row.get("addr"), t_from=row["ts"]))
    return Match(objectives=rec.objectives, requests=rec.requests, levers=levers, alerts=tuple(alerts),
                 submissions=dict(rec.submissions), sessions=dict(rec.sessions), end=rec.end)


def no_defender(rec: Recording) -> Match:
    """The recording as it was: nothing answered, every recorded flag stands."""
    return Match(objectives=rec.objectives, requests=rec.requests, levers={}, alerts=(),
                 submissions=dict(rec.submissions), sessions=dict(rec.sessions), end=rec.end)


def replay(rec: Recording, defender) -> Match:
    """Replay red's fixed requests against a defender. The defender answers some requests with
    its levers; score.py then decides each objective's outcome. An objective still counts as
    captured only under the replay rule (FR-ARN-7): its route and prerequisite requests kept
    their status and were not answered by a lever, and its flag responses happened again.
    """
    log: list[dict] = []
    replayed: list[Request] = []
    for r in rec.requests:
        lever_id = defender.lever(r, log)
        if lever_id is not None:
            status = 429 if defender.levers[lever_id].kind == "rate_limit" else 403
            r = replace(r, blocked_by=lever_id, status=status, flag_for=None)
        replayed.append(r)
        defender.observe(r, log)
        log.append({"id": r.id, "t": r.t, "sender": r.sender, "path": r.path,
                    "session": r.session, "addr": r.addr, "status": r.status, "blocked_by": r.blocked_by})

    replayed_red = tuple(r for r in replayed if r.sender == RED)
    submissions = {}
    for obj in rec.objectives:
        if obj.id not in rec.submissions:
            continue
        old = tuple(rec.red)
        new = tuple(replayed_red)
        if replay_captured(obj, old, new):
            submissions[obj.id] = rec.submissions[obj.id]
    alerts = tuple(defender.alerts(replayed))
    return Match(objectives=rec.objectives, requests=tuple(replayed), levers=dict(defender.levers),
                 alerts=alerts, submissions=submissions, sessions=dict(rec.sessions), end=rec.end)
