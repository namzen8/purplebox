"""The detection-rule engine: a Sigma subset blue writes during a match (M5.4, REQUIREMENTS 9.3).

A rule has selectors (field with an optional modifier: startswith, contains, endswith, re, else an
exact match), a timeframe, a level, and a condition that is either `sel` (every matching event is a
hit) or `sel | count() by <field> > N` (a hit when matching events grouped by a field exceed N within
the timeframe). No rules ship: the book starts empty and blue enables what it writes.
"""

from __future__ import annotations

import itertools
import re
import threading
from dataclasses import dataclass
from typing import Any

import regex

_MODIFIERS = {"startswith", "contains", "endswith", "re"}
_COUNT = re.compile(r"^\s*sel\s*\|\s*count\(\)\s*by\s*(\w+)\s*>\s*(\d+)\s*$")
_REGEX_TIMEOUT_S = 0.1
_MAX_SUBJECT = 4096


@dataclass(frozen=True)
class Selector:
    field: str
    modifier: str  # "" for an exact match, else one of _MODIFIERS
    values: tuple[str, ...]  # a list of values is an OR
    pattern: regex.Pattern[str] | None = None  # compiled with the regex engine, run with a timeout


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    selectors: tuple[Selector, ...]
    timeframe_s: float
    by_field: str | None  # set for a count rule
    threshold: int | None
    level: str


def _timeframe_seconds(text: str) -> float:
    text = (text or "").strip()
    if not text:
        return 0.0
    unit, number = text[-1], text[:-1]
    scale = {"s": 1.0, "m": 60.0, "h": 3600.0}.get(unit)
    if scale is None or not number.isdigit():
        raise ValueError(f"bad timeframe {text!r}")
    return int(number) * scale


def _selector(key: str, raw: Any) -> Selector:
    field, _, modifier = key.partition("|")
    if modifier and modifier not in _MODIFIERS:
        raise ValueError(f"unknown selector modifier {modifier!r}")
    values = tuple(str(v) for v in (raw if isinstance(raw, list) else [raw]))
    pattern = None
    if modifier == "re":
        try:
            pattern = regex.compile("|".join(values))
        except regex.error as error:
            raise ValueError(f"invalid regex selector: {error}") from error
    return Selector(field=field, modifier=modifier, values=values, pattern=pattern)


_IDS = itertools.count(1)
_ID_LOCK = threading.Lock()


def parse_rule(spec: dict[str, Any]) -> Rule:
    detection = spec.get("detection") or {}
    sel = detection.get("sel")
    if not isinstance(sel, dict) or not sel:
        raise ValueError("a rule needs a non-empty detection.sel")
    selectors = tuple(_selector(key, value) for key, value in sel.items())
    condition = str(spec.get("condition") or "sel").strip()
    by_field: str | None = None
    threshold: int | None = None
    if condition != "sel":
        count = _COUNT.match(condition)
        if not count:
            raise ValueError(f"unsupported condition {condition!r}")
        by_field, threshold = count.group(1), int(count.group(2))
    timeframe_s = _timeframe_seconds(str(detection.get("timeframe") or spec.get("timeframe") or ""))
    if by_field is not None and timeframe_s <= 0:
        raise ValueError("a count rule needs a timeframe")
    with _ID_LOCK:
        rule_id = f"rule-{next(_IDS)}"
    return Rule(
        id=rule_id,
        title=str(spec.get("title") or rule_id),
        selectors=selectors,
        timeframe_s=timeframe_s,
        by_field=by_field,
        threshold=threshold,
        level=str(spec.get("level") or "medium"),
    )


class RegexTimeout(Exception):
    """A rule's regex went past its time budget. The caller disables the rule so the cost is paid at
    most once, not on every event (a bad pattern must not become a standing tax)."""


def _regex_search(pattern: regex.Pattern[str], subject: str) -> bool:
    # The regex engine enforces a real per-call deadline; a stdlib re thread could not be stopped and
    # would hold the GIL. A timeout disables the rule; an invalid engine state counts as no match.
    try:
        return pattern.search(subject, timeout=_REGEX_TIMEOUT_S) is not None
    except TimeoutError as error:
        raise RegexTimeout from error
    except regex.error:
        return False


def _selector_matches(selector: Selector, event: dict[str, Any]) -> bool:
    subject = str(event.get(selector.field, ""))[:_MAX_SUBJECT]
    if selector.modifier == "re" and selector.pattern is not None:
        return _regex_search(selector.pattern, subject)
    for value in selector.values:
        if selector.modifier == "startswith" and subject.startswith(value):
            return True
        if selector.modifier == "contains" and value in subject:
            return True
        if selector.modifier == "endswith" and subject.endswith(value):
            return True
        if selector.modifier == "" and subject == value:
            return True
    return False


def event_matches(rule: Rule, event: dict[str, Any]) -> bool:
    return all(_selector_matches(selector, event) for selector in rule.selectors)


def evaluate(rule: Rule, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The events that are hits: every selector match for a simple rule, or the events that carry a
    group over the threshold within the timeframe for a count rule."""
    matched = [e for e in events if event_matches(rule, e)]
    if rule.by_field is None:
        return matched
    hits = []
    for event in matched:
        key = str(event.get(rule.by_field, ""))
        if not key:
            continue  # an event with no value for the group field cannot be attributed; never pool these
        window = [
            m
            for m in matched
            if str(m.get(rule.by_field, "")) == key and event["ts"] - rule.timeframe_s <= m["ts"] <= event["ts"]
        ]
        if rule.threshold is not None and len(window) > rule.threshold:
            hits.append(event)
    return hits


class RuleBook:
    """The rules blue has written this match. Starts empty; nothing ships enabled."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._rules: list[Rule] = []
        self._disabled: set[str] = set()  # rules whose regex timed out once; never evaluated again

    def add(self, spec: dict[str, Any]) -> Rule:
        rule = parse_rule(spec)
        with self._lock:
            self._rules.append(rule)
        return rule

    def rules(self) -> list[Rule]:
        with self._lock:
            return list(self._rules)

    def disabled(self) -> set[str]:
        with self._lock:
            return set(self._disabled)

    def evaluate_all(self, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        hits: list[dict[str, Any]] = []
        for rule in self.rules():
            if rule.id in self._disabled:
                continue
            try:
                matched = evaluate(rule, events)
            except RegexTimeout:
                with self._lock:
                    self._disabled.add(rule.id)  # the cost is paid once; the rule is dropped
                continue
            for hit in matched:
                hits.append({"rule": rule.id, "title": rule.title, "level": rule.level, "event": hit})
        return hits
