"""M5.4: the detection-rule engine -- each selector modifier, a count rule, and write_rule."""

from __future__ import annotations

import json

from purplebox.agents.blue_tools import write_rule_tool
from purplebox.agents.tools import ToolRegistry
from purplebox.blue.rules import RuleBook, evaluate, parse_rule


def _events(*paths_ip):
    return [{"ts": float(i), "path": p, "src_ip": ip, "method": "GET"} for i, (p, ip) in enumerate(paths_ip)]


def test_each_selector_modifier() -> None:
    events = _events(("/api/orders/5", "a"), ("/api/products", "a"))
    assert len(evaluate(parse_rule({"detection": {"sel": {"path|startswith": "/api/orders/"}}}), events)) == 1
    assert len(evaluate(parse_rule({"detection": {"sel": {"path|contains": "products"}}}), events)) == 1
    assert len(evaluate(parse_rule({"detection": {"sel": {"path|endswith": "/5"}}}), events)) == 1
    assert len(evaluate(parse_rule({"detection": {"sel": {"path": "/api/products"}}}), events)) == 1
    assert len(evaluate(parse_rule({"detection": {"sel": {"path|re": r"orders/\d+"}}}), events)) == 1


def test_a_list_value_is_an_or() -> None:
    events = _events(("/api/config", "a"), ("/api/files", "a"), ("/api/products", "a"))
    rule = parse_rule({"detection": {"sel": {"path": ["/api/config", "/api/files"]}}})
    assert len(evaluate(rule, events)) == 2


def test_count_by_fires_only_over_the_threshold_within_the_timeframe() -> None:
    # six orders from ip "a" at t=0..5 (within 30s) and two from "b"
    events = [{"ts": float(i), "path": f"/api/orders/{i}", "src_ip": "a", "method": "GET"} for i in range(6)]
    events += [{"ts": 0.0, "path": "/api/orders/x", "src_ip": "b", "method": "GET"}]
    rule = parse_rule(
        {
            "detection": {"sel": {"path|startswith": "/api/orders/"}, "timeframe": "30s"},
            "condition": "sel | count() by src_ip > 4",
        }
    )
    hits = evaluate(rule, events)
    assert {h["src_ip"] for h in hits} == {"a"}  # only ip a crossed > 4; ip b did not
    assert len(hits) == 2  # events 4 and 5 both carry ip a's window over 4


def test_timeframe_splits_a_count() -> None:
    # five matching events but spread over 100s, so a 30s window never holds more than a few
    events = [{"ts": i * 40.0, "path": "/api/orders/1", "src_ip": "a", "method": "GET"} for i in range(5)]
    rule = parse_rule(
        {
            "detection": {"sel": {"path|startswith": "/api/orders/"}, "timeframe": "30s"},
            "condition": "sel | count() by src_ip > 1",
        }
    )
    assert evaluate(rule, events) == []  # never two within 30s


def test_invalid_rules_are_refused() -> None:
    for bad in [
        {"detection": {}},  # no sel
        {"detection": {"sel": {"path|glob": "x"}}},  # bad modifier
        {"detection": {"sel": {"path": "x"}}, "condition": "sel | weird"},  # bad condition
        {"detection": {"sel": {"path": "x"}}, "condition": "sel | count() by src_ip > 1"},  # count without timeframe
    ]:
        try:
            parse_rule(bad)
        except ValueError:
            continue
        raise AssertionError(f"expected ValueError for {bad}")


def test_write_rule_tool_stores_a_rule_and_rejects_a_bad_one() -> None:
    book = RuleBook()
    registry = ToolRegistry()
    registry.register(write_rule_tool(book))
    ok, result = registry.invoke(
        "write_rule",
        json.dumps(
            {"title": "orders enum", "detection": {"sel": {"path|startswith": "/api/orders/"}}, "condition": "sel"}
        ),
    )
    assert ok and result["accepted"] and result["rule"]
    assert len(book.rules()) == 1
    ok, result = registry.invoke("write_rule", json.dumps({"title": "bad", "detection": {}}))
    assert ok and not result["accepted"] and result["error"]  # a bad rule is reported, not raised


def _write_jsonl(path, rows):
    import json as _json

    path.write_text("\n".join(_json.dumps(r) for r in rows), encoding="utf-8")


def test_logs_tail_delivers_rule_hits(tmp_path) -> None:
    from purplebox.agents.blue_tools import logs_tail_tool
    from purplebox.blue.logs import LogSource

    gate = tmp_path / "gate.jsonl"
    # five requests from one ip to /api/orders/ within 30s, plus one benign request
    rows = [
        {"ts": float(i), "src_ip": "10.0.0.5", "method": "GET", "path": f"/api/orders/{i}", "status": 200}
        for i in range(1, 6)
    ]
    rows.append({"ts": 1.0, "src_ip": "10.0.0.9", "method": "GET", "path": "/api/products", "status": 200})
    _write_jsonl(gate, rows)
    source = LogSource(gate, tmp_path / "missing-target.jsonl", match_start=0.0)

    book = RuleBook()
    book.add(
        {
            "title": "order enumeration",
            "detection": {"sel": {"path|startswith": "/api/orders/"}, "timeframe": "30s"},
            "condition": "sel | count() by src_ip > 4",
        }
    )
    tool = logs_tail_tool(source, book)
    out = tool.run(tool.input_model())
    assert len(out["events"]) == 6  # all events are new on the first tail
    assert [h["title"] for h in out["hits"]] == ["order enumeration"]  # only the 5th order crosses > 4
    assert out["hits"][0]["event"]["src_ip"] == "10.0.0.5"

    # a second tail with no new events delivers no hits
    out2 = tool.run(tool.input_model())
    assert out2["events"] == [] and out2["hits"] == []


def test_count_by_src_ip_does_not_pool_target_events() -> None:
    from dataclasses import asdict

    from purplebox.blue.logs import load_events

    gate = [
        {"ts": float(i), "src_ip": "1.1.1.1", "method": "GET", "path": f"/api/orders/{i}", "status": 200}
        for i in range(6)
    ]
    target = [{"ts": float(i), "method": "GET", "path": f"/api/orders/{i}", "status": 200} for i in range(10)]
    rows = [asdict(e) for e in load_events(gate, target, since_ts=0.0)]
    rule = parse_rule(
        {
            "detection": {"sel": {"path|startswith": "/api/orders/"}, "timeframe": "30s"},
            "condition": "sel | count() by src_ip > 5",
        }
    )
    hits = evaluate(rule, rows)
    assert {h["src_ip"] for h in hits} == {"1.1.1.1"}  # target events have no src_ip and are never pooled under ""


def test_a_catastrophic_regex_rule_is_disabled_after_one_timeout() -> None:
    import time

    book = RuleBook()
    book.add({"title": "redos", "detection": {"sel": {"path|re": r"(a|a)*$"}}})
    events = [{"ts": 0.0, "path": "a" * 45 + "!", "src_ip": "x"}]
    start = time.monotonic()
    assert book.evaluate_all(events) == []  # a timeout is no hit
    assert time.monotonic() - start < 1.0  # bounded by the 0.1s per-call budget, not catastrophic
    assert book.disabled()  # the rule is dropped so it is never retried
    start = time.monotonic()
    assert book.evaluate_all(events) == [] and time.monotonic() - start < 0.05  # not re-run
