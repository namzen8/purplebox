"""M5.3: the filter book matches fields by operator, honours expiry, and refuses bad rules."""

from __future__ import annotations

from purplebox.gate.filters import FilterBook


def test_each_operator_matches_and_others_pass() -> None:
    book = FilterBook()
    rule = book.add("path", "contains", "/api/admin")
    assert book.answer({"path": "/api/admin/report"}) == (rule.id, 403)
    assert book.answer({"path": "/api/products"}) is None

    book.reset()
    book.add("method", "equals", "DELETE")
    assert book.answer({"method": "DELETE"}) is not None
    assert book.answer({"method": "GET"}) is None

    book.reset()
    book.add("path", "startswith", "/internal")
    assert book.answer({"path": "/internal/x"}) is not None
    assert book.answer({"path": "/public/internal"}) is None

    book.reset()
    book.add("query", "regex", r"id=\d+")
    assert book.answer({"query": "id=42"}) is not None
    assert book.answer({"query": "id=abc"}) is None


def test_expiry_stops_a_rule() -> None:
    book = FilterBook()
    book.add("path", "contains", "/api/admin", ttl_s=10.0)
    assert book.active(now=_now() + 20.0) == []


def test_invalid_rules_are_refused() -> None:
    book = FilterBook()
    for bad in [("path", "glob", "x"), ("", "equals", "x"), ("query", "regex", "(")]:
        try:
            book.add(*bad)
        except ValueError:
            continue
        raise AssertionError(f"expected a ValueError for {bad}")


def test_remove() -> None:
    book = FilterBook()
    rule = book.add("path", "contains", "/x")
    assert book.remove(rule.id) == 1
    assert book.answer({"path": "/x"}) is None


def _now() -> float:
    import time

    return time.time()


def test_a_catastrophic_regex_filter_is_disabled_after_one_timeout() -> None:
    import time

    from purplebox.gate.filters import FilterBook

    book = FilterBook()
    book.add("path", "regex", r"(a|a)*$")
    fields = {"path": "a" * 45 + "!"}
    start = time.monotonic()
    assert book.answer(fields) is None  # a timeout forwards (no block) rather than freezing the gate
    assert time.monotonic() - start < 1.0  # bounded by the 0.1s per-call budget
    assert book.active() == []  # the filter is disabled, so it is not run again
    start = time.monotonic()
    assert book.answer(fields) is None and time.monotonic() - start < 0.05  # not re-run per request
