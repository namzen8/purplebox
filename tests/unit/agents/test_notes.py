"""M3.5: the notes tool is empty at match start, then writes and reads back, per notebook."""

from __future__ import annotations

from purplebox.agents.notes import Notebook
from purplebox.agents.tools import ToolRegistry


def _registry(notebook: Notebook) -> ToolRegistry:
    registry = ToolRegistry()
    for tool in notebook.tools():
        registry.register(tool)
    return registry


def test_notes_start_empty_then_write_and_read_back() -> None:
    registry = _registry(Notebook())
    assert registry.invoke("note_read", "{}") == (True, {"notes": []})
    assert registry.invoke("note_write", '{"text": "red: tried IDOR on /api/orders"}') == (True, {"saved": 1})
    assert registry.invoke("note_write", '{"text": "got a 403"}') == (True, {"saved": 2})
    ok, result = registry.invoke("note_read", "{}")
    assert ok and result == {"notes": ["red: tried IDOR on /api/orders", "got a 403"]}


def test_two_notebooks_are_independent() -> None:
    first, second = Notebook(), Notebook()
    _registry(first).invoke("note_write", '{"text": "only in the first"}')
    assert second.entries == []


def test_note_write_requires_text() -> None:
    ok, result = _registry(Notebook()).invoke("note_write", "{}")
    assert ok is False and "invalid input" in result["error"]
