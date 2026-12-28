"""An offline, searchable index of reference knowledge for both agents (FR-KNW, M4.4).

The notes under knowledge/ are reference descriptions only -- what a weakness or technique is, not how
to carry it out. No payloads, no step-by-step procedures (CLAUDE.md). Search is a small keyword score
with no network and no model call, so it is deterministic and works offline.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_ROOT = Path("knowledge")
_WORD = re.compile(r"[a-z0-9]+")


def _tokens(text: str) -> list[str]:
    return _WORD.findall(text.lower())


@dataclass(frozen=True)
class Note:
    id: str
    title: str
    labels: list[str]
    body: str
    path: str


def _parse(path: Path) -> Note | None:
    text = path.read_text(encoding="utf-8")
    if not text.startswith("---"):
        return None
    _, front, body = text.split("---", 2)
    meta: dict[str, str] = {}
    for line in front.strip().splitlines():
        if ":" in line:
            key, _, value = line.partition(":")
            meta[key.strip()] = value.strip()
    labels = [item.strip() for item in meta.get("labels", "").strip("[]").split(",") if item.strip()]
    return Note(id=meta.get("id", ""), title=meta.get("title", ""), labels=labels, body=body.strip(), path=str(path))


def load_notes(root: Path = DEFAULT_ROOT) -> list[Note]:
    notes = [_parse(path) for path in sorted(root.rglob("*.md"))]
    return [note for note in notes if note is not None and note.id]


def _score(query_tokens: list[str], note: Note) -> int:
    title = set(_tokens(note.title))
    body = set(_tokens(note.body))
    labels = set(_tokens(" ".join(note.labels)))
    ident = set(_tokens(note.id))
    score = 0
    for token in query_tokens:
        if token in title:
            score += 5
        if token in ident:
            score += 4
        if token in labels:
            score += 2
        if token in body:
            score += 1
    return score


def search(query: str, notes: list[Note], limit: int = 5) -> list[Note]:
    query_tokens = _tokens(query)
    scored = [(note, _score(query_tokens, note)) for note in notes]
    ranked = sorted((pair for pair in scored if pair[1] > 0), key=lambda pair: (-pair[1], pair[0].id))
    return [note for note, _ in ranked[:limit]]


def knowledge_version(root: Path = DEFAULT_ROOT) -> str:
    """A short digest of every note's path and content, recorded with each run so results are reproducible."""
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*.md")):
        digest.update(path.name.encode("utf-8"))
        digest.update(path.read_bytes())
    return digest.hexdigest()[:12]


def search_results(query: str, root: Path = DEFAULT_ROOT, limit: int = 5) -> list[dict[str, Any]]:
    """Ranked results as plain dicts, for the CLI and the knowledge_search tool."""
    return [
        {"id": note.id, "title": note.title, "labels": note.labels, "summary": note.body.split("\n\n", 1)[0]}
        for note in search(query, load_notes(root), limit)
    ]
