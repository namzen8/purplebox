"""In-container entrypoint for one match (M6.6).

The controller runs this with PURPLEBOX_IN_CONTAINER=1 (set in its compose environment) after the lab
is proved sealed. It plays one baseline or full match entirely inside the container -- every control
call over the internal networks, no docker CLI -- into a run folder under /srv/runs. The CLI spawns
it through "docker compose exec" and copies the folder out; the match API (events.py) spawns it as a
child, pre-creating the folder and passing --match-id so it can answer with the id at once.

Only one match runs at a time (a flock), a SIGTERM stops the match cleanly (terminal status, the
traffic job removed), and any failure writes a terminal 'failed' status so a watcher never hangs.
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import json
import os
import signal
import sys
from pathlib import Path
from typing import Any

from purplebox.controller import matchlock
from purplebox.controller.match import run_baseline, run_match

_JOBS_DIR = Path("/trafficjobs")


def _install_stop(run_dir: Path) -> None:
    """On SIGTERM, terminate the match: mark it stopped, remove the traffic job, and exit at once.
    The dedicated child process ends here, which leaves the lab clean for the next match (no verdicts
    are written, so a stopped run is never judged)."""

    def handler(signum: int, frame: Any) -> None:
        with contextlib.suppress(Exception):
            run_dir.mkdir(parents=True, exist_ok=True)
            path = run_dir / "match.json"
            try:
                meta = json.loads(path.read_text())
            except (OSError, ValueError):
                meta = {"match_id": run_dir.name}
            meta["status"] = "stopped"  # keep target, seed, mode from the record the API pre-wrote
            path.write_text(json.dumps(meta, indent=2))
        with contextlib.suppress(OSError):
            (_JOBS_DIR / "job.json").unlink()
        os._exit(0)

    signal.signal(signal.SIGTERM, handler)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="purplebox.controller.run")
    parser.add_argument("--mode", choices=["baseline", "full", "replay"], required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--red", default="")  # a replay takes its attacker from the recording
    parser.add_argument("--blue", default="")
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--minutes", type=int, default=0)
    parser.add_argument("--turns", type=int, default=0)
    parser.add_argument("--duration-s", dest="duration_s", type=float, default=None)  # internal: fast runs
    parser.add_argument("--match-id", dest="match_id", default=None)  # API pre-creates the folder and passes it
    parser.add_argument("--replay-red", dest="replay_red", default="")  # recording id for replay mode (M6.9)
    parser.add_argument("--own-bundle", dest="own_bundle", default="")  # own target: OwnSpec JSON, stdin "-" or a path
    args = parser.parse_args(argv)

    own = None
    if args.own_bundle:
        from purplebox.controller.own import from_json

        own = from_json(sys.stdin.read() if args.own_bundle == "-" else Path(args.own_bundle).read_text())

    try:
        lock_fd = matchlock.acquire(args.match_id)
    except RuntimeError as error:
        print(json.dumps({"error": str(error)}))
        return 2

    if args.match_id:
        _install_stop(Path("runs") / args.match_id)

    try:
        if args.mode == "baseline":
            run_dir = run_baseline(
                args.target,
                args.red,
                args.seed,
                minutes=args.minutes,
                turns=args.turns,
                duration_s=args.duration_s,
                match_id=args.match_id,
                own=own,
            )
        else:  # "full" or "replay"; replay_red is empty for a live match
            run_dir = run_match(
                args.target,
                args.red,
                args.blue,
                args.seed,
                minutes=args.minutes,
                turns=args.turns,
                duration_s=args.duration_s,
                match_id=args.match_id,
                replay_of=args.replay_red,
                own=own,
            )
    except Exception as error:  # noqa: BLE001 - any failure writes a terminal status so a watcher never hangs
        if args.match_id:
            run_dir = Path("runs") / args.match_id
            run_dir.mkdir(parents=True, exist_ok=True)
            path = run_dir / "match.json"
            try:
                meta = json.loads(path.read_text())
            except (OSError, ValueError):
                meta = {"match_id": args.match_id, "mode": args.mode}
            meta["status"] = "failed"
            meta["error"] = str(error)  # keep the record's other fields (target, seed, mode)
            path.write_text(json.dumps(meta, indent=2))
        print(json.dumps({"match_id": args.match_id, "status": "failed", "error": str(error)}))
        return 1
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)

    meta = json.loads((run_dir / "match.json").read_text())
    summary = {
        "match_id": run_dir.name,
        "baseline_run_id": meta.get("baseline_run_id"),
        "status": meta.get("status", "complete"),
    }
    print(json.dumps(summary))  # the CLI launcher reads this last line to find and copy out the run folder(s)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
