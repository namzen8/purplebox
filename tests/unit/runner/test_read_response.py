"""M4.3: the ResponseStore reads stored bodies by offset and by search, and is cleared on demand."""

from __future__ import annotations

from purplebox.runner.tools.read_response import MAX_BODY_BYTES, WINDOW, ResponseStore


def test_offset_returns_a_window_and_flags_more() -> None:
    store = ResponseStore()
    store.store("r1", ("a" * 20000).encode())
    head = store.read_response("r1")
    assert head["offset"] == 0 and len(head["body"]) == WINDOW and head["more"] is True
    tail = store.read_response("r1", offset=WINDOW)
    assert tail["more"] is False and len(tail["body"]) == 20000 - WINDOW


def test_search_returns_matches_with_context() -> None:
    store = ResponseStore()
    store.store("r1", b"prefix ... NEEDLE here ... and NEEDLE again")
    found = store.read_response("r1", find="NEEDLE")
    assert found["count"] == 2 and "NEEDLE" in found["matches"][0]["context"]


def test_unknown_request_id_is_refused() -> None:
    assert "unknown request id" in ResponseStore().read_response("nope")["error"]


def test_bodies_are_capped_and_cleared() -> None:
    store = ResponseStore()
    store.store("big", b"x" * (MAX_BODY_BYTES + 100))
    assert len(store.read_response("big")["body"]) <= WINDOW  # a read still returns at most a window
    store.store("big", b"x" * (MAX_BODY_BYTES + 100))
    store.clear()
    assert "unknown request id" in store.read_response("big")["error"]
