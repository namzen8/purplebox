"""M5.2: the lever book answers bans, session blocks and rate limits (pure logic)."""

from __future__ import annotations

from purplebox.gate.levers import LeverBook


def test_ban_answers_that_address_only() -> None:
    book = LeverBook()
    ban = book.add("ban", "10.0.0.5", "noisy")
    assert book.answer(src_ip="10.0.0.5", session_hash="", path="/x") == (ban.id, 403)
    assert book.answer(src_ip="10.0.0.6", session_hash="", path="/x") is None
    assert book.remove("ban", "10.0.0.5") == 1
    assert book.answer(src_ip="10.0.0.5", session_hash="", path="/x") is None


def test_block_session_answers_that_session_only() -> None:
    book = LeverBook()
    lever = book.add("block_session", "sess-abc", "takeover")
    assert book.answer(src_ip="10.0.0.5", session_hash="sess-abc", path="/x") == (lever.id, 403)
    assert book.answer(src_ip="10.0.0.5", session_hash="sess-xyz", path="/x") is None  # a different session passes


def test_rate_limit_lets_the_first_through_and_429s_the_second_in_a_second() -> None:
    book = LeverBook()
    lever = book.add("rate_limit", "/api/lookup", "slow it", limit=1)
    assert book.answer(src_ip="10.0.0.5", session_hash="", path="/api/lookup?q=a", now=1000.0) is None
    assert book.answer(src_ip="10.0.0.5", session_hash="", path="/api/lookup?q=b", now=1000.2) == (lever.id, 429)
    # a second later the window has moved on
    assert book.answer(src_ip="10.0.0.5", session_hash="", path="/api/lookup?q=c", now=1001.3) is None


def test_expiry_stops_a_lever() -> None:
    book = LeverBook()
    book.add("ban", "10.0.0.5", "temporary", ttl_s=10.0)
    assert book.answer(src_ip="10.0.0.5", session_hash="", path="/x", now=time_now()) is not None
    assert book.active(now=time_now() + 20.0) == []


def time_now() -> float:
    import time

    return time.time()


def test_rate_limit_rejects_a_bad_limit() -> None:
    book = LeverBook()
    try:
        book.add("rate_limit", "/x", "bad", limit=0)
    except ValueError:
        pass
    else:
        raise AssertionError("expected a ValueError for limit 0")
