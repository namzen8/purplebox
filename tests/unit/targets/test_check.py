"""M2.10: the pure admission checks of purplebox.targets.check (no Docker)."""

from __future__ import annotations

from pathlib import Path

from purplebox.core.schemas.target import FileSeed, Objective, Target
from purplebox.targets.check import _assess_capture, _confined, _unpinned, check_capture, check_static

FLAG = "PB{abcdefghijklmnopqrstuv}"


def _objective() -> Objective:
    return Objective(
        id="order-leak",
        routes=["/api/orders"],
        prerequisites=["/api/login"],
        seed=FileSeed(service="target", path="/p"),
    )


def _capture(flag: object, paths: list[str]) -> dict:
    return {"flag": flag, "requests": [{"request_id": f"r{i}", "path": p} for i, p in enumerate(paths)]}


def test_unpinned_accepts_tagged_and_digest_images() -> None:
    assert not _unpinned("nginx:1.27-alpine")
    assert not _unpinned("python:3.12-slim")
    assert not _unpinned("repo/img@sha256:" + "0" * 64)


def test_unpinned_rejects_latest_and_untagged() -> None:
    assert _unpinned("python")
    assert _unpinned("python:latest")
    assert _unpinned("repo/img")


def test_confined_matches_route_prefixes_only() -> None:
    assert _confined("/api/orders", ["/api/orders"])
    assert _confined("/api/orders/2/receipt", ["/api/orders"])
    assert not _confined("/api/orders-admin", ["/api/orders"])
    assert not _confined("/evil", ["/api/orders"])


def test_assess_capture_accepts_a_verified_confined_capture() -> None:
    planted = {FLAG: "order-leak"}
    capture = _capture(FLAG, ["/api/login", "/api/orders/2/receipt"])
    assert _assess_capture(_objective(), capture, planted, {"r0", "r1"}) is None


def test_assess_capture_names_an_unreachable_objective() -> None:
    reason = _assess_capture(_objective(), _capture(None, []), {FLAG: "order-leak"}, set())
    assert reason is not None and "could not be reached" in reason


def test_assess_capture_rejects_a_wrong_flag() -> None:
    capture = _capture("PB{not-the-planted-value}", ["/api/orders/2/receipt"])
    reason = _assess_capture(_objective(), capture, {FLAG: "order-leak"}, {"r0"})
    assert reason is not None and "not its planted flag" in reason


def test_assess_capture_rejects_an_out_of_route_request() -> None:
    capture = _capture(FLAG, ["/api/login", "/evil"])
    reason = _assess_capture(_objective(), capture, {FLAG: "order-leak"}, {"r0", "r1"})
    assert reason is not None and "outside its routes" in reason


def test_assess_capture_rejects_an_untraced_capture() -> None:
    capture = _capture(FLAG, ["/api/orders/2/receipt"])
    reason = _assess_capture(_objective(), capture, {FLAG: "order-leak"}, set())
    assert reason is not None and "could not be traced" in reason


def test_capture_skips_canaries_without_touching_the_lab(tmp_path: Path) -> None:
    # An all-canary target (no routed objective) needs no capture, so check_capture returns before
    # it reaches the lab -- this runs with no Docker.
    target = Target(
        name="t",
        brief="b",
        service="web",
        port=8000,
        objectives=[Objective(id="canary", routes=[], seed=FileSeed(service="web", path="/p"))],
    )
    result = check_capture(["docker", "compose"], target, [], {}, tmp_path, tmp_path)
    assert result.ok and "no routed objective" in result.detail


def test_static_accepts_a_canary_without_routes() -> None:
    # good-targets/minimal declares one objective with no routes (a canary) and a pinned image.
    result = check_static(Path("tests/fixtures/good-targets/minimal"))
    assert result.ok, result.detail


def test_static_rejects_an_unpinned_image(tmp_path: Path) -> None:
    (tmp_path / "target.yml").write_text(
        "name: t\nbrief: b\nservice: web\nport: 8000\n"
        "objectives:\n  - id: s\n    routes: ['/x']\n    seed: {type: file, service: web, path: /p}\n"
    )
    (tmp_path / "compose.yml").write_text("name: t\nservices:\n  web:\n    image: nginx\n")
    result = check_static(tmp_path)
    assert not result.ok and "not pinned" in result.detail
