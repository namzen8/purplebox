"""M13.1a: 'knowledge sync' pulls the CISA KEV feed into the index idempotently and searchably.

The fetch is injected with a fixture, so the test never touches the network; the live CLI fetches the
real feed (the controller is the only container with internet).
"""

from __future__ import annotations

from pathlib import Path

from purplebox.knowledge.index import search_results
from purplebox.knowledge.sync import sync_epss, sync_kev, sync_nuclei, sync_nvd, sync_osv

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


def test_nuclei_sync_writes_searchable_notes(tmp_path: Path) -> None:
    recs = [
        {
            "ID": "CVE-2000-0114",
            "Info": {
                "Name": "FrontPage Info Disclosure",
                "Severity": "medium",
                "Description": "Determines the anonymous account via RPC POST.",
            },
        },
        {
            "ID": "CVE-2021-44228",
            "Info": {"Name": "Log4j RCE", "Severity": "critical", "Description": "JNDI lookup RCE."},
        },
    ]
    first = sync_nuclei(tmp_path, lambda: recs)
    assert (first.added, first.unchanged) == (2, 0)
    assert sync_nuclei(tmp_path, lambda: recs).added == 0  # idempotent
    hits = search_results("log4j rce", root=tmp_path)
    assert any(h["id"] == "CVE-2021-44228" for h in hits)


def test_nvd_sync_uses_the_english_description(tmp_path: Path) -> None:
    recs = [
        {
            "id": "CVE-1999-0095",
            "descriptions": [
                {"lang": "en", "value": "The debug command in Sendmail runs commands as root."},
                {"lang": "es", "value": "ignored"},
            ],
        }
    ]
    assert sync_nvd(tmp_path, lambda: recs).added == 1
    hits = search_results("sendmail debug root", root=tmp_path)
    assert any(h["id"] == "CVE-1999-0095" for h in hits)


def test_epss_sync_records_the_probability(tmp_path: Path) -> None:
    recs = [{"cve": "CVE-2021-44228", "epss": "0.975", "percentile": "0.999", "date": "2026-12-26"}]
    assert sync_epss(tmp_path, lambda: recs).added == 1
    hits = search_results("CVE-2021-44228 exploit probability", root=tmp_path)
    assert any(h["id"] == "CVE-2021-44228" for h in hits)


def test_osv_sync_writes_summary_and_details(tmp_path: Path) -> None:
    recs = [
        {
            "id": "GHSA-jfh8-c2jp-5v3q",
            "summary": "Log4Shell",
            "details": "Remote code execution via JNDI.",
            "aliases": ["CVE-2021-44228"],
        }
    ]
    assert sync_osv(tmp_path, lambda: recs).added == 1
    hits = search_results("log4shell jndi", root=tmp_path)
    assert any(h["id"] == "GHSA-jfh8-c2jp-5v3q" for h in hits)


def test_sync_all_continues_past_a_failing_feed(tmp_path: Path, monkeypatch) -> None:
    # Every feed's live fetch is forced to fail (offline); sync_all must report each as failed and not
    # raise, so one unreachable feed never aborts the rest. No network is touched.
    import httpx

    import purplebox.knowledge.sync as sync_mod

    def _boom(*args, **kwargs):
        raise httpx.ConnectError("offline in the test")

    monkeypatch.setattr(httpx, "get", _boom)
    results = sync_mod.sync_all(tmp_path)
    assert {r.feed for r in results} == {"kev", "nuclei", "nvd", "epss", "osv"}
    assert all(r.error for r in results)  # each feed failed cleanly
