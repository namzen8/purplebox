"""Idle traffic poller (M6.6): watch /trafficjobs for a benign-traffic job and run it.

The traffic container runs this as its CMD. When the controller writes job.json (a loop config with
an id), the poller truncates the traffic log and runs the benign loop; it stops when the loop reaches
its duration or the controller removes or replaces the job. The host path (compose exec ... runner
with a config on stdin) is unaffected: with no job file the poller stays idle.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
from pathlib import Path
from typing import Any

from purplebox.traffic.runner import loop

JOBS = Path("/trafficjobs")


def _read(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return None
    return data if isinstance(data, dict) else None


def _write_status(out: str, job_id: str, state: str) -> None:
    """Record the job's state next to the traffic log (running/done/error) so the controller, which
    mounts the traffic log read-only, can tell that this match's loop started and when it finished."""
    status_path = Path(out).parent / "status.json"
    with contextlib.suppress(OSError):
        tmp = status_path.with_name("status.json.tmp")
        tmp.write_text(json.dumps({"id": job_id, "state": state}), encoding="utf-8")
        tmp.replace(status_path)


async def poll(poll_s: float = 1.0) -> None:
    job_path = JOBS / "job.json"
    done: set[str] = set()
    while True:
        cfg = _read(job_path)
        if cfg and cfg.get("id") and cfg["id"] not in done:
            job_id = str(cfg["id"])
            done.add(job_id)
            with contextlib.suppress(OSError):
                open(cfg["out"], "w", encoding="utf-8").close()  # a fresh traffic log per match
            _write_status(cfg["out"], job_id, "running")  # the controller waits for this before timing a match
            task = asyncio.create_task(loop(cfg))
            while not task.done():
                live = _read(job_path)
                if not live or live.get("id") != job_id:  # the controller removed or replaced the job
                    task.cancel()
                    break
                await asyncio.sleep(poll_s)
            state = "done"
            try:
                await task
            except asyncio.CancelledError:
                pass  # a controller stop or replace is a clean end, not a failure
            except Exception:  # noqa: BLE001 - the loop crashed; report it so the controller fails the match
                state = "error"
            _write_status(cfg["out"], job_id, state)
        await asyncio.sleep(poll_s)


def main() -> None:
    asyncio.run(poll())


if __name__ == "__main__":
    main()
