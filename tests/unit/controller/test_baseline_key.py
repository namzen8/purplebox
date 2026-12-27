"""The baseline key must separate own targets (M8.2a): two apps whose folders share a name must not
reuse each other's baseline, because an own target has no files in targets/ to hash."""

from __future__ import annotations

from purplebox.controller.match import baseline_key
from purplebox.controller.own import OwnSpec
from purplebox.core.byo import to_target
from purplebox.core.schemas.target import OwnTarget


def _spec(canary_id: str, *, service: str = "web", port: int = 8000) -> OwnSpec:
    cfg = OwnTarget.model_validate(
        {
            "target": {"compose_file": "docker-compose.yml", "service": service, "port": port, "brief": "x"},
            "scope": {"i_own_this_target": True},
            "canaries": [
                {
                    "id": canary_id,
                    "severity": "high",
                    "routes": ["/api/notes"],
                    "seed": {
                        "type": "sql",
                        "service": "db",
                        "statement": "INSERT INTO n(b) VALUES ({{flag}})",
                        "read_back": "SELECT b FROM n WHERE b = {{flag}}",
                    },
                }
            ],
        }
    )
    return OwnSpec(
        target=to_target(cfg, "my-app"),
        reset_order=["db", service],
        dsns={"db": "postgresql://u:p@db:5432/app"},
        log_note="",
    )


def _key(own: OwnSpec | None) -> str:
    return baseline_key("own-my-app", "fake:scripted", 1, 0, duration=10.0, own=own)


def test_own_targets_with_different_canaries_do_not_share_a_baseline() -> None:
    assert _key(_spec("victim-a")) != _key(_spec("victim-b"))  # different canary -> different baseline


def test_own_targets_with_different_entry_service_do_not_share_a_baseline() -> None:
    assert _key(_spec("victim", service="web")) != _key(_spec("victim", service="api"))


def test_same_own_spec_is_stable_and_differs_from_no_own() -> None:
    assert _key(_spec("victim")) == _key(_spec("victim"))  # content hash is stable
    assert _key(_spec("victim")) != _key(None)  # an own baseline never collides with a plain-target key
