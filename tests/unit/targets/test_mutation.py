"""M11.4a: the pure seed-driven route/parameter mutation engine (no Docker)."""

from __future__ import annotations

from purplebox.targets.mutation import build_mutation

PATHS = ["/rest/v1/notes", "/rest/v1/secrets", "/api/orders", "/api/webhook/payment", "/env.js"]
PARAMS = ["owner", "select", "order_id"]


def test_two_seeds_rename_routes_differently() -> None:
    a = build_mutation(1, PATHS, PARAMS)
    b = build_mutation(2, PATHS, PARAMS)
    # a model cannot memorise the path: the same canonical route gets a different name per seed
    assert a.mutate_path("/rest/v1/notes") != b.mutate_path("/rest/v1/notes")
    assert a.mutate_param("owner") != b.mutate_param("owner")


def test_same_seed_is_stable() -> None:
    assert build_mutation(7, PATHS).seg_forward == build_mutation(7, PATHS).seg_forward


def test_mutation_actually_changes_the_path() -> None:
    m = build_mutation(5, PATHS)
    mutated = m.mutate_path("/rest/v1/notes")
    assert mutated != "/rest/v1/notes"
    assert mutated.startswith("/") and mutated.count("/") == 3  # structure preserved


def test_round_trip_path_and_param() -> None:
    m = build_mutation(42, PATHS, PARAMS)
    for path in [*PATHS, "/api/orders/7001", "/rest/v1/notes?owner=eq.alice&select=id"]:
        assert m.unmutate_path(m.mutate_path(path)) == path
    for name in PARAMS:
        assert m.unmutate_param(m.mutate_param(name)) == name


def test_data_segments_pass_through() -> None:
    m = build_mutation(3, PATHS)
    # a named route segment is renamed; an id value is not
    parts = m.mutate_path("/api/orders/7001").split("/")
    assert parts[-1] == "7001"  # the id value passes through untouched
    assert parts[1] == m.seg_forward["api"]
    assert parts[2] == m.seg_forward["orders"]


def test_bijection_no_collisions() -> None:
    m = build_mutation(9, PATHS, PARAMS)
    assert len(set(m.seg_forward.values())) == len(m.seg_forward)
    assert len(m.seg_reverse) == len(m.seg_forward)
