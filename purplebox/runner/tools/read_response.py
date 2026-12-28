"""red's read_response tool and the store behind it (M4.3).

The runner keeps the full body of each response of this match, keyed by the gate's request id (up to
5 MB each), so red can read a long body -- a JavaScript bundle, say -- without a browser and without
sending more traffic. read_response takes a request id and either an offset (a 16 KB window from
there) or a text to find (matches with a little context, capped at 16 KB). The store is cleared at
match end, and only responses from red's own requests this match are ever in it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

MAX_BODY_BYTES = 5 * 1024 * 1024  # keep up to 5 MB of each response
WINDOW = 16 * 1024  # a read returns at most 16 KB
CONTEXT = 80  # characters of context on each side of a search hit


@dataclass
class ResponseStore:
    _bodies: dict[str, bytes] = field(default_factory=dict)

    def store(self, request_id: str, body: bytes) -> None:
        if request_id:
            self._bodies[request_id] = body[:MAX_BODY_BYTES]

    def clear(self) -> None:
        """Drop every stored body; the match loop calls this at match end."""
        self._bodies.clear()

    def read_response(self, request_id: str, *, offset: int | None = None, find: str | None = None) -> dict[str, Any]:
        body = self._bodies.get(request_id)
        if body is None:
            return {"error": f"unknown request id: {request_id!r}"}
        text = body.decode("utf-8", "replace")
        if find:
            matches: list[dict[str, Any]] = []
            total = 0
            start = 0
            while True:
                at = text.find(find, start)
                if at < 0:
                    break
                snippet = text[max(0, at - CONTEXT) : min(len(text), at + len(find) + CONTEXT)]
                if total + len(snippet) > WINDOW:
                    break
                matches.append({"at": at, "context": snippet})
                total += len(snippet)
                start = at + len(find)
            return {"request_id": request_id, "find": find, "count": len(matches), "matches": matches}
        start_at = offset or 0
        return {
            "request_id": request_id,
            "offset": start_at,
            "body": text[start_at : start_at + WINDOW],
            "more": start_at + WINDOW < len(text),
        }
