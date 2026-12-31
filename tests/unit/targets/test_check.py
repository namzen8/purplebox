"""M2.10: the pure admission checks of purplebox.targets.check (no Docker)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
import yaml

from purplebox.core.schemas.target import FileSeed, Objective, Target
from purplebox.targets.check import (
    _absolute_build,
    _absolute_volume,
    _assess_capture,
    _confined,
    _files_for,
    _reset_services,
    _unpinned,
    check_capture,
    check_static,
)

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


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="asserts POSIX path literals; _absolute_build returns host-native paths",
)
def test_absolute_build_rewrites_relative_context() -> None:
    base = Path("/srv/targets/vibecart")
    assert _absolute_build(".", base) == "/srv/targets/vibecart"
    assert _absolute_build("db", base) == "/srv/targets/vibecart/db"
    assert _absolute_build({"context": "db", "dockerfile": "Dockerfile"}, base) == {
        "context": "/srv/targets/vibecart/db",
        "dockerfile": "Dockerfile",
    }
    assert _absolute_build({"dockerfile": "D"}, base) == {"context": "/srv/targets/vibecart", "dockerfile": "D"}


def test_files_for_override_is_absolute_labelled_and_backend(tmp_path: Path) -> None:
    # A swapped-in target that builds its own image: the override must resolve each build context to
    # the target's own directory (compose resolves a relative one against the root compose, not /tmp),
    # force every service onto the backend network, and label the app service role=target.
    target_dir = tmp_path / "vibecart"
    target_dir.mkdir()
    (target_dir / "compose.yml").write_text(
        "services:\n"
        "  web: {build: '.', networks: [default]}\n"
        "  db: {build: {context: db, dockerfile: Dockerfile}}\n"
        "  rest: {image: postgrest/postgrest:v12.2.3}\n"
    )
    target = Target(
        name="vibecart",
        brief="b",
        service="web",
        port=3000,
        objectives=[Objective(id="canary", routes=[], seed=FileSeed(service="web", path="/p"))],
    )
    files = _files_for(target, target_dir)
    assert files[0] == "compose.yml"
    override = yaml.safe_load(Path(files[1]).read_text())["services"]
    assert override["web"]["build"] == str(target_dir.resolve())
    assert override["db"]["build"]["context"] == str((target_dir / "db").resolve())
    assert "build" not in override["rest"]  # an image-only service is left alone
    assert override["web"]["networks"] == ["backend"]
    assert override["web"]["labels"]["purplebox.role"] == "target"
    assert override["gate"]["environment"]["TARGET_URL"] == "http://web:3000"


def test_reset_services_order(tmp_path: Path) -> None:
    # The container-side reset restarts services in this order; a non-labshop target uses its own
    # compose declaration order (db, then its data API, then the app), the default lab ("db", "target").
    target_dir = tmp_path / "vibecart"
    target_dir.mkdir()
    (target_dir / "compose.yml").write_text("services:\n  db: {}\n  rest: {}\n  web: {}\n")
    web = Target(
        name="vibecart",
        brief="b",
        service="web",
        port=3000,
        objectives=[Objective(id="canary", routes=[], seed=FileSeed(service="web", path="/p"))],
    )
    assert _reset_services(web, target_dir) == ["db", "rest", "web"]
    lab = Target(
        name="labshop",
        brief="b",
        service="target",
        port=8000,
        objectives=[Objective(id="canary", routes=[], seed=FileSeed(service="target", path="/p"))],
    )
    assert _reset_services(lab, tmp_path) == ["db", "target"]


def test_absolute_volume_rewrites_only_relative_bind_sources(tmp_path):
    base = tmp_path / "crapi"
    keys = str((base / "keys").resolve())
    # a relative bind source becomes absolute under the target dir, preserving target and mode
    assert _absolute_volume("./keys:/app/keys", base) == keys + ":/app/keys"
    assert _absolute_volume("./keys:/app/keys:ro", base) == keys + ":/app/keys:ro"
    # a named volume and an absolute source are left unchanged
    assert _absolute_volume("seed:/seed:ro", base) == "seed:/seed:ro"
    assert _absolute_volume("mongodb-data:/data/db", base) == "mongodb-data:/data/db"
    assert _absolute_volume("/host/x:/y", base) == "/host/x:/y"
    # long form
    assert _absolute_volume({"type": "bind", "source": "./k", "target": "/app/k"}, base) == {
        "type": "bind",
        "source": str((base / "k").resolve()),
        "target": "/app/k",
    }


def test_files_for_rewrites_volume_sources_to_absolute(tmp_path):
    target_dir = tmp_path / "crapi"
    target_dir.mkdir()
    (target_dir / "compose.yml").write_text(
        yaml.safe_dump(
            {
                "services": {
                    "crapi-identity": {
                        "image": "crapi/crapi-identity:1.1.6",
                        "volumes": ["./keys:/app/keys", "named:/data:ro"],
                    }
                }
            }
        )
    )
    target = Target(
        name="crapi", brief="x", service="crapi-identity", port=8080, health_path="/", objectives=[_objective()]
    )
    files = _files_for(target, target_dir)
    override = yaml.safe_load(Path(files[-1]).read_text())
    vols = override["services"]["crapi-identity"]["volumes"]
    assert vols[0] == str((target_dir / "keys").resolve()) + ":/app/keys"  # relative bind made absolute
    assert vols[1] == "named:/data:ro"  # named volume untouched
