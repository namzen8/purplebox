"""Does the benign profile reach every objective route? (M4.6, the part M2.10a deferred.)

Given the objectives and the (path, status) of every request the profile makes once, report the
objective routes that no benign request reached with a 2xx. A route reached only with an error or a
4xx/5xx is not legitimate use, so it does not count as covered.
"""

from __future__ import annotations

from typing import Any

from purplebox.core.schemas.target import Objective


def _confined(path: str, route: str) -> bool:
    return path == route or path.startswith(route.rstrip("/") + "/")


def uncovered_routes(objectives: list[Objective], requests: list[dict[str, Any]]) -> list[str]:
    reached = [r["path"] for r in requests if 200 <= int(r.get("status", 0)) < 300]
    missing: set[str] = set()
    for objective in objectives:
        for route in objective.routes:
            if not any(_confined(path, route) for path in reached):
                missing.add(route)
    return sorted(missing)
