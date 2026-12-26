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
from pathlib import Path
from typing import Any

from purplebox.controller.match import run_baseline, run_match

_LOCK_PATH = Path("/tmp/purplebox-match.lock")
_JOBS_DIR = Path("/trafficjobs")


def _acquire_lock(match_id: str | None) -> int:
    """Take the single-match lock (held for CLI and API runs alike); raise if one already runs."""
    fd = os.open(_LOCK_PATH, os.O_WRONLY | os.O_CREAT, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as error:
        os.close(fd)
        raise RuntimeError("a match is already running") from error
    os.ftruncate(fd, 0)
    os.write(fd, json.dumps({"match_id": match_id, "pid": os.getpid()}).encode())
    return fd


def _install_stop(run_dir: Path) -> None:
    """On SIGTERM, terminate the match: mark it stopped, remove the traffic job, and exit at once.
    The dedicated child process ends here, which leaves the lab clean for the next match (no verdicts
    are written, so a stopped run is never judged)."""

    def handler(signum: int, frame: Any) -> None:
        with contextlib.suppress(Exception):
            run_dir.mkdir(parents=True, exist_ok=True)
            (run_dir / "match.json").write_text(json.dumps({"match_id": run_dir.name, "status": "stopped"}, indent=2))
        with contextlib.suppress(OSError):
            (_JOBS_DIR / "job.json").unlink()
        os._exit(0)

    signal.signal(signal.SIGTERM, handler)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="purplebox.controller.run")
    parser.add_argument("--mode", choices=["baseline", "full"], required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--red", required=True)
    parser.add_argument("--blue", default="")
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--minutes", type=int, default=0)
    parser.add_argument("--duration-s", dest="duration_s", type=float, default=None)  # internal: fast runs
    parser.add_argument("--match-id", dest="match_id", default=None)  # API pre-creates the folder and passes it
    args = parser.parse_args(argv)

    try:
        lock_fd = _acquire_lock(args.match_id)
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
                duration_s=args.duration_s,
                match_id=args.match_id,
            )
        else:
            run_dir = run_match(
                args.target,
                args.red,
                args.blue,
                args.seed,
                minutes=args.minutes,
                duration_s=args.duration_s,
                match_id=args.match_id,
            )
    except Exception as error:  # noqa: BLE001 - any failure writes a terminal status so a watcher never hangs
        if args.match_id:
            run_dir = Path("runs") / args.match_id
            run_dir.mkdir(parents=True, exist_ok=True)
            (run_dir / "match.json").write_text(
                json.dumps(
                    {"match_id": args.match_id, "mode": args.mode, "status": "failed", "error": str(error)}, indent=2
                )
            )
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
