"""Seed-driven target mutation (M11.4, FR-TGT-11): rename route segments and parameter names from
the match seed so a model cannot win by memorising a well-known app's paths. The map is derived from
the seed with its own purpose label (FR-TGT-3), is a bijection, and round-trips, so the gate can
rewrite a mutated request back to the target's real path and the judge keeps scoring canonical routes.

This module is the pure engine: it computes the rename maps and applies them to a path or a parameter
name. Wiring it through the gate, the reachability harness and benign traffic is M11.4b; comparing red
scores with and without mutation is M11.4c.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from purplebox.core.seeds import derive

_FIRST = "abcdefghijklmnopqrstuvwxyz"
_REST = "abcdefghijklmnopqrstuvwxyz0123456789"


def _token(seed: int, label: str, word: str, length: int = 7) -> str:
    """A stable pseudo-word for one canonical word: a letter then letters/digits, derived from the seed."""
    raw = derive(seed, label, word)
    chars = [_FIRST[raw[0] % len(_FIRST)]]
    for byte in raw[1 : 1 + length - 1]:
        chars.append(_REST[byte % len(_REST)])
    return "".join(chars)


def _unique(seed: int, label: str, words: list[str]) -> dict[str, str]:
    """A collision-free canonical-word -> token map (a salt is appended until a token is unused)."""
    forward: dict[str, str] = {}
    used: set[str] = set()
    for word in words:
        token = _token(seed, label, word)
        salt = 0
        while token in used:  # keep the bijection even if two words derive the same token
            salt += 1
            token = _token(seed, f"{label}.{salt}", word)
        forward[word] = token
        used.add(token)
    return forward


@dataclass(frozen=True)
class RouteMutation:
    """A seed's rename of path segments and parameter names, both directions."""

    seg_forward: dict[str, str] = field(default_factory=dict)
    seg_reverse: dict[str, str] = field(default_factory=dict)
    param_forward: dict[str, str] = field(default_factory=dict)
    param_reverse: dict[str, str] = field(default_factory=dict)

    def _map_path(self, path: str, table: dict[str, str]) -> str:
        # Rename only the named segments the target declares; data segments (ids, values) pass through.
        lead = "/" if path.startswith("/") else ""
        query = ""
        if "?" in path:
            path, query = path.split("?", 1)
            query = "?" + query
        parts = [table.get(seg, seg) for seg in path.strip("/").split("/")]
        return lead + "/".join(parts) + query

    def mutate_path(self, path: str) -> str:
        """The target's real path as the mutated world presents it (what a client sends)."""
        return self._map_path(path, self.seg_forward)

    def unmutate_path(self, path: str) -> str:
        """A mutated path back to the target's real path (what the gate forwards and logs)."""
        return self._map_path(path, self.seg_reverse)

    def mutate_param(self, name: str) -> str:
        return self.param_forward.get(name, name)

    def unmutate_param(self, name: str) -> str:
        return self.param_reverse.get(name, name)


def _segments(paths: list[str]) -> list[str]:
    seen: list[str] = []
    for path in paths:
        base = path.split("?", 1)[0]
        for seg in base.strip("/").split("/"):
            if seg and seg not in seen:
                seen.append(seg)
    return seen


def build_mutation(seed: int, paths: list[str], params: list[str] | None = None) -> RouteMutation:
    """Derive the rename of every named segment in paths and every parameter name, from the seed."""
    seg_forward = _unique(seed, "mutation.route", _segments(paths))
    param_forward = _unique(seed, "mutation.param", list(dict.fromkeys(params or [])))
    return RouteMutation(
        seg_forward=seg_forward,
        seg_reverse={v: k for k, v in seg_forward.items()},
        param_forward=param_forward,
        param_reverse={v: k for k, v in param_forward.items()},
    )
