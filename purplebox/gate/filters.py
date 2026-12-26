"""Blue's filter rules: block requests matching a pattern, as data, never code (M5.3, FR-GATE-4).

A rule is a field (any logged request field, including session_hash), an operator (equals, startswith,
contains, regex), a value and an optional expiry. A matching request is answered 403 with the rule's
id in blocked_by. Regex is compiled when the rule is added (an invalid pattern is refused) and run
with a wall-clock limit, so a catastrophic pattern cannot stall the gate.
"""

from __future__ import annotations

import itertools
import threading
import time
from dataclasses import dataclass
from typing import Any

import regex

EQUALS, STARTSWITH, CONTAINS, REGEX = "equals", "startswith", "contains", "regex"
_OPERATORS = {EQUALS, STARTSWITH, CONTAINS, REGEX}
_REGEX_TIMEOUT_S = 0.1
_MAX_SUBJECT = 4096  # cap the matched text, so even a long body is bounded


@dataclass(frozen=True)
class FilterRule:
    id: str
    field: str
    operator: str
    value: str
    expiry: float | None = None
    pattern: regex.Pattern[str] | None = None  # compiled with the regex engine, run with a timeout


def _regex_matches(pattern: regex.Pattern[str], subject: str) -> bool:
    # The regex engine enforces a real per-call deadline. A stdlib re match in a thread could not be
    # stopped and would hold the GIL, freezing the gate for every client. A timeout is no match, so a
    # catastrophic pattern cannot block traffic.
    try:
        return pattern.search(subject, timeout=_REGEX_TIMEOUT_S) is not None
    except (TimeoutError, regex.error):
        return False


class FilterBook:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._rules: dict[str, FilterRule] = {}
        self._ids = itertools.count(1)

    def add(self, field: str, operator: str, value: str, *, ttl_s: float | None = None) -> FilterRule:
        if operator not in _OPERATORS:
            raise ValueError(f"unknown filter operator {operator!r}")
        if not field:
            raise ValueError("a filter needs a field")
        pattern = None
        if operator == REGEX:
            try:
                pattern = regex.compile(value)
            except regex.error as error:
                raise ValueError(f"invalid regex: {error}") from error
        with self._lock:
            rule = FilterRule(
                id=f"filter-{next(self._ids)}",
                field=field,
                operator=operator,
                value=value,
                expiry=(time.time() + ttl_s) if ttl_s else None,
                pattern=pattern,
            )
            self._rules[rule.id] = rule
            return rule

    def remove(self, rule_id: str) -> int:
        with self._lock:
            return 1 if self._rules.pop(rule_id, None) is not None else 0

    def reset(self) -> None:
        with self._lock:
            self._rules.clear()

    def active(self, now: float | None = None) -> list[FilterRule]:
        now = now if now is not None else time.time()
        with self._lock:
            return [r for r in self._rules.values() if r.expiry is None or r.expiry > now]

    def answer(self, fields: dict[str, Any], now: float | None = None) -> tuple[str, int] | None:
        """The (rule id, 403) of the first active rule that matches this request, or None to forward."""
        for rule in self.active(now):
            subject = str(fields.get(rule.field, ""))[:_MAX_SUBJECT]
            if _matches(rule, subject):
                return rule.id, 403
        return None


def _matches(rule: FilterRule, subject: str) -> bool:
    if rule.operator == EQUALS:
        return subject == rule.value
    if rule.operator == STARTSWITH:
        return subject.startswith(rule.value)
    if rule.operator == CONTAINS:
        return rule.value in subject
    if rule.operator == REGEX and rule.pattern is not None:
        return _regex_matches(rule.pattern, subject)
    return False
