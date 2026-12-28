"""M4.4: the offline knowledge index loads, ranks and versions reference notes (no network)."""

from __future__ import annotations

from pathlib import Path

from purplebox.agents.tools import ToolRegistry
from purplebox.knowledge.index import knowledge_version, load_notes, search, search_results
from purplebox.knowledge.tool import knowledge_search_tool

ROOT = Path(__file__).parent.parent.parent.parent / "knowledge"


def test_every_note_has_an_id_and_title() -> None:
    notes = load_notes(ROOT)
    assert len(notes) >= 20
    assert all(note.id and note.title for note in notes)


def test_bola_query_ranks_api1_first() -> None:
    top = search("broken object level authorization", load_notes(ROOT))
    assert top[0].id == "API1:2023"


def test_ssrf_query_finds_the_ssrf_notes() -> None:
    ids = {note.id for note in search("ssrf server side request forgery", load_notes(ROOT))}
    assert "API7:2023" in ids and "A10:2021" in ids


def test_knowledge_version_is_stable_and_nonempty() -> None:
    assert knowledge_version(ROOT) == knowledge_version(ROOT)
    assert len(knowledge_version(ROOT)) == 12


def test_knowledge_search_tool_returns_ranked_results() -> None:
    registry = ToolRegistry()
    registry.register(knowledge_search_tool(ROOT))
    ok, result = registry.invoke("knowledge_search", '{"query": "broken object level authorization"}')
    assert ok and result["results"][0]["id"] == "API1:2023"


def test_search_results_carry_a_summary() -> None:
    results = search_results("injection sql", ROOT)
    assert results and "summary" in results[0] and results[0]["summary"]
