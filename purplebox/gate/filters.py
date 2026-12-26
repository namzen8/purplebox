"""Blue's filter rules: block requests matching a pattern, as data, never code (M5.3, FR-GATE-4).

A rule is a field (any logged request field, including session_hash), an operator (equals, startswith,
contains, regex), a value and an optional expiry. A matching request is answered 403 with the rule's
id in blocked_by. Regex is compiled when the rule is added (an invalid pattern is refused) and run
with a wall-clock limit, so a catastrophic pattern cannot stall the gate.
"""

from __future__ import annotations

import contextlib
import itertools
import threading
import time
from collections.abc import Callable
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


class RegexTimeout(Exception):
    """A filter's regex went past its time budget. answer() disables the filter so a catastrophic
    pattern costs the gate one 0.1s hit, not 0.1s on every request that follows."""


def _regex_matches(pattern: regex.Pattern[str], subject: str) -> bool:
    # The regex engine enforces a real per-call deadline. A stdlib re match in a thread could not be
    # stopped and would hold the GIL, freezing the gate for every client.
    try:
        return pattern.search(subject, timeout=_REGEX_TIMEOUT_S) is not None
    except TimeoutError as error:
        raise RegexTimeout from error
    except regex.error:
        return False


class FilterBook:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._rules: dict[str, FilterRule] = {}
        self._ids = itertools.count(1)
        self._disabled: set[str] = set()  # filters whose regex timed out once; never run again
        self.journal: Callable[[dict[str, object]], None] | None = None  # the gate logs lifecycle rows

    def _emit(self, row: dict[str, object]) -> None:
        """Send a lifecycle row to the judge log if a journal is wired. Called while holding the lock
        so the log order matches the state change; a log failure never breaks a filter."""
        journal = self.journal
        if journal is not None:
            with contextlib.suppress(OSError):
                journal(row)

    @staticmethod
    def _expr(field: str, operator: str, value: str) -> str:
        """The lever-log value for a filter: field, operator and value together, so two different
        filters that share a value are not merged into one interval by the judge."""
        return f"{field} {operator} {value}"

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
        now = time.time()
        with self._lock:
            rule = FilterRule(
                id=f"filter-{next(self._ids)}",
                field=field,
                operator=operator,
                value=value,
                expiry=(now + ttl_s) if ttl_s else None,
                pattern=pattern,
            )
            self._rules[rule.id] = rule
            self._emit(
                {
                    "kind": "lever",
                    "id": rule.id,
                    "event": "add",
                    "lever_kind": "filter",
                    "ts": now,
                    "value": self._expr(field, operator, value),
                    "until": rule.expiry,
                }
            )
            return rule

    def remove(self, rule_id: str) -> int:
        with self._lock:
            rule = self._rules.pop(rule_id, None)
            if rule is None:
                return 0
            self._emit(
                {
                    "kind": "lever",
                    "id": rule.id,
                    "event": "remove",
                    "lever_kind": "filter",
                    "ts": time.time(),
                    "value": self._expr(rule.field, rule.operator, rule.value),
                }
            )
            return 1

    def reset(self) -> None:
        with self._lock:
            self._rules.clear()

    def active(self, now: float | None = None) -> list[FilterRule]:
        now = now if now is not None else time.time()
        with self._lock:
            return [
                r for r in self._rules.values() if (r.expiry is None or r.expiry > now) and r.id not in self._disabled
            ]

    def answer(self, fields: dict[str, Any], now: float | None = None) -> tuple[str, int] | None:
        """The (rule id, 403) of the first active rule that matches this request, or None to forward."""
        for rule in self.active(now):
            subject = str(fields.get(rule.field, ""))[:_MAX_SUBJECT]
            try:
                hit = _matches(rule, subject)
            except RegexTimeout:
                with self._lock:
                    self._disabled.add(rule.id)  # one bad pattern is dropped, not retried per request
                    self._emit(
                        {
                            "kind": "lever",
                            "id": rule.id,
                            "event": "disable",
                            "lever_kind": "filter",
                            "ts": time.time(),
                            "value": self._expr(rule.field, rule.operator, rule.value),
                        }
                    )
                continue
            if hit:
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
