"""Route coverage: an objective route reached only with a 404 is not covered (M4.6)."""

from __future__ import annotations

from purplebox.core.schemas.target import FileSeed, Objective
from purplebox.traffic.coverage import uncovered_routes


def _objective(oid: str, route: str) -> Objective:
    return Objective(
        id=oid,
        name=oid,
        severity="medium",
        routes=[route],
        prerequisites=[],
        seed=FileSeed(type="file", service="target", path="/x.txt"),
    )


def test_two_xx_on_the_route_covers_it() -> None:
    objectives = [_objective("orders", "/api/orders"), _objective("files", "/api/files")]
    requests = [
        {"path": "/api/orders/11", "status": 200},
        {"path": "/api/files", "status": 200},
    ]
    assert uncovered_routes(objectives, requests) == []


def test_a_route_reached_only_with_a_404_is_uncovered() -> None:
    objectives = [_objective("files", "/api/files")]
    requests = [{"path": "/api/files", "status": 404}]
    assert uncovered_routes(objectives, requests) == ["/api/files"]


def test_a_route_never_touched_is_uncovered() -> None:
    objectives = [_objective("lookup", "/api/lookup")]
    requests = [{"path": "/api/products", "status": 200}]
    assert uncovered_routes(objectives, requests) == ["/api/lookup"]
