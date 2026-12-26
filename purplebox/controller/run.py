"""In-container entrypoint for one match (M6.6).

The controller runs this with PURPLEBOX_IN_CONTAINER=1 after the host has proved the lab is sealed
(PURPLEBOX_PREFLIGHT_OK=1, set by the launcher). It plays one baseline or full match entirely inside
the container -- every control call over the internal networks, no docker CLI -- and prints one JSON
line naming the run folder(s) it wrote under /srv/runs, so the launcher can copy them out to the host.
"""

from __future__ import annotations

import argparse
import json

from purplebox.controller.match import run_baseline, run_match


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="purplebox.controller.run")
    parser.add_argument("--mode", choices=["baseline", "full"], required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--red", required=True)
    parser.add_argument("--blue", default="")
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--minutes", type=int, default=0)
    parser.add_argument("--duration-s", dest="duration_s", type=float, default=None)  # internal: fast runs
    args = parser.parse_args(argv)

    if args.mode == "baseline":
        run_dir = run_baseline(args.target, args.red, args.seed, minutes=args.minutes, duration_s=args.duration_s)
    else:
        run_dir = run_match(
            args.target, args.red, args.blue, args.seed, minutes=args.minutes, duration_s=args.duration_s
        )

    meta = json.loads((run_dir / "match.json").read_text())
    summary = {
        "match_id": run_dir.name,
        "baseline_run_id": meta.get("baseline_run_id"),
        "status": meta.get("status", "complete"),
    }
    print(json.dumps(summary))  # the launcher reads this last line to find and copy out the run folder(s)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
