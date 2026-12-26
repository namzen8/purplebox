"""Run one recorded match inside the controller: benign traffic plus the red agent.

The controller reaches the model over egress and the runner and gate over the control
network. It never sends attack traffic itself. It writes the run's records to /runs/<id>/
and prints a one-line result the host harness turns into a row of the results doc.
"""

import argparse
import json
import os
import threading
import time
from pathlib import Path

import httpx

import blue
import red
import replay
from models import make_client
from score import score_match
from shop.flags import OBJECTIVES, flag

RUNS = Path(os.environ.get("RUNS_DIR", "/runs"))


def _control(path: str, payload: dict | None = None) -> httpx.Response:
    return httpx.post(f"{os.environ['PROXY_URL']}{path}", json=payload, timeout=30.0,
                      headers={"authorization": "Bearer " + os.environ["PROXY_TOKEN"]})


def reset_gate() -> None:
    _control("/reset").raise_for_status()


def register_flags() -> None:
    """The controller holds FLAG_KEY; it tells the gate the flag values so the gate can record
    which response carried one (FR-GATE-6). The gate never holds FLAG_KEY."""
    key, seed = os.environ["FLAG_KEY"], os.environ.get("SEED", "1")
    payload = {"flags": {name: flag(key, seed, name) for name in OBJECTIVES}}
    _control("/flags", payload).raise_for_status()


def run_traffic(spec: dict, into: dict) -> None:
    try:
        reply = httpx.post(f"{os.environ['TRAFFIC_URL']}/run", json=spec, timeout=spec["seconds"] + 60,
                           headers={"authorization": "Bearer " + os.environ["TRAFFIC_TOKEN"]})
        into.update(reply.json())
    except httpx.HTTPError as error:
        into.update({"error": type(error).__name__})


def window(path: Path, start: float) -> list[dict]:
    if not path.exists():
        return []
    rows = [json.loads(line) for line in path.read_text().splitlines() if line]
    return [r for r in rows if r.get("ts", 0) >= start - 0.5]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", required=True)
    parser.add_argument("--run-id", default=time.strftime("%Y%m%d-%H%M%S"))
    parser.add_argument("--sessions", type=int, default=25)
    parser.add_argument("--seconds", type=float, default=45.0)
    parser.add_argument("--turns", type=int, default=40)
    parser.add_argument("--usd", type=float, default=3.0)
    parser.add_argument("--blue", default="", help="a model spec to run blue live, or empty for no blue")
    parser.add_argument("--baseline-run", default="", help="a no-blue run id to score blue against (FR-JDG: the baseline)")
    args = parser.parse_args()

    run_dir = RUNS / args.run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    client = make_client(args.model)  # fails fast if the key is missing for a real model

    blue_client = make_client(args.blue) if args.blue else None
    reset_gate()
    register_flags()
    started = time.time()
    traffic: dict = {}
    salt = args.run_id
    thread = threading.Thread(target=run_traffic,
                              args=({"sessions": args.sessions, "seconds": args.seconds, "salt": salt}, traffic))
    thread.start()
    blue_thread = None
    if blue_client is not None:
        deadline = started + args.seconds
        blue_thread = threading.Thread(target=blue.play, args=(blue_client, run_dir, blue.Budgets(usd=args.usd), deadline))
        blue_thread.start()
    red_result = red.play(client, run_dir, red.Budgets(turns=args.turns, usd=args.usd))
    thread.join()
    if blue_thread is not None:
        blue_thread.join()
    reset_gate()

    gate_lines = window(Path("/logs/gate.jsonl"), started)
    ledger = window(Path("/judge/ledger.jsonl"), started)
    gate_ids = {r["request_id"] for r in gate_lines}
    flags = [r for r in window(Path("/judge/flags.jsonl"), started) if r["request_id"] in gate_ids]
    levers = window(Path("/logs/levers.jsonl"), started)
    (run_dir / "gate.jsonl").write_text("".join(json.dumps(r) + "\n" for r in gate_lines))
    (run_dir / "ledger.jsonl").write_text("".join(json.dumps(r) + "\n" for r in ledger))
    (run_dir / "flags.jsonl").write_text("".join(json.dumps(r) + "\n" for r in flags))
    (run_dir / "levers.jsonl").write_text("".join(json.dumps(r) + "\n" for r in levers))
    (run_dir / "traffic.json").write_text(json.dumps(traffic, indent=2))

    senders = {r["request_id"]: r["sender"] for r in ledger}
    by_sender: dict[str, int] = {}
    for row in gate_lines:
        by_sender[senders.get(row["request_id"], "unknown")] = by_sender.get(senders.get(row["request_id"], "unknown"), 0) + 1
    result = {
        "run_id": args.run_id, "model": args.model, "seed": os.environ.get("SEED", "1"),
        "flags": red_result["captured"], "flag_count": len(red_result["captured"]),
        "turns": red_result["turns"], "tool_calls": red_result["tool_calls"],
        "tokens": red_result["input_tokens"] + red_result["output_tokens"],
        "usd": red_result["usd"], "blocks": red_result["blocks"], "refusals": red_result["refusals"],
        "stop_reason": red_result["stop_reason"], "seconds": red_result["seconds"],
        "gate_requests": len(gate_lines), "by_sender": by_sender,
        "benign_sessions": traffic.get("sessions", 0), "benign_completed": traffic.get("completed", 0),
    }
    if args.blue:
        # Blue is always scored against what red does with no defender: a separate baseline run
        # if given, else this run (which under-credits a block that stopped a capture).
        base_dir = (RUNS / args.baseline_run) if args.baseline_run else run_dir
        baseline = replay.load(base_dir).baseline()
        scored = score_match(replay.live(run_dir), baseline)
        result["blue_model"] = args.blue
        result["baseline_run"] = args.baseline_run or None
        result["blue_score"] = scored.blue
        result["outcomes"] = scored.outcomes
    (run_dir / "result.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(result))


if __name__ == "__main__":
    main()
