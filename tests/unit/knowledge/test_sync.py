"""M13.1a: 'knowledge sync' pulls the CISA KEV feed into the index idempotently and searchably.

The fetch is injected with a fixture, so the test never touches the network; the live CLI fetches the
real feed (the controller is the only container with internet).
"""

from __future__ import annotations

from pathlib import Path

from purplebox.knowledge.index import search_results
from purplebox.knowledge.sync import sync_kev

FEED = {
    "vulnerabilities": [
        {
            "cveID": "CVE-2099-0001",
            "vulnerabilityName": "ExampleCorp WidgetServer Remote Code Execution",
            "vendorProject": "ExampleCorp",
            "product": "WidgetServer",
            "shortDescription": "A flaw lets an unauthenticated client run code on the server.",
        },
        {
            "cveID": "CVE-2099-0002",
            "vulnerabilityName": "ExampleCorp WidgetServer Path Traversal",
            "vendorProject": "ExampleCorp",
            "product": "WidgetServer",
            "shortDescription": "A crafted path reads files outside the web root.",
        },
    ]
}


def _fetch(url: str) -> dict:
    return FEED


def test_kev_sync_is_idempotent_and_searchable(tmp_path: Path) -> None:
    first = sync_kev(tmp_path, _fetch)
    assert (first.added, first.unchanged) == (2, 0)  # both entries are new
    # a second sync with no upstream change writes nothing new (FR-KNW, M13.1 Verify)
    second = sync_kev(tmp_path, _fetch)
    assert (second.added, second.unchanged) == (0, 2)
    # search finds a recent KEV entry
    hits = search_results("CVE-2099-0001 remote code execution", root=tmp_path)
    assert any(h["id"] == "CVE-2099-0001" for h in hits)


def test_kev_sync_rewrites_a_changed_entry(tmp_path: Path) -> None:
    sync_kev(tmp_path, _fetch)
    changed = {"vulnerabilities": [{**FEED["vulnerabilities"][0], "shortDescription": "Updated description."}]}
    result = sync_kev(tmp_path, lambda url: changed)
    assert result.added == 1  # the one changed entry is rewritten
