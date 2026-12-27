"""Sync external reference feeds into the local knowledge index (M13.1, controller only).

Each feed is fetched over HTTP -- the controller is the only container with internet -- and written as
reference notes under the index's feeds/ directory, so the existing offline keyword search finds them.
Writing is idempotent: a note whose content is unchanged is left untouched, so a re-sync with no
upstream change adds nothing. The notes are descriptions only (what a known-exploited vulnerability is),
never procedures or payloads (CLAUDE.md). The feeds/ tree is generated and git-ignored; a match records
the resulting knowledge version so runs stay comparable.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

# CISA Known Exploited Vulnerabilities, the feed M13.1 ships first. The others (NVD, OSV, EPSS, Nuclei
# template metadata) are M13.1b and plug in as more sync_* functions registered in sync_all.
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

Fetch = Callable[[str], Any]  # url -> parsed JSON; injected so sync is testable offline


@dataclass
class SyncResult:
    feed: str
    added: int = 0
    unchanged: int = 0

    def __str__(self) -> str:
        return f"{self.feed}: {self.added} new or changed, {self.unchanged} unchanged"


def _http_fetch(url: str) -> Any:
    response = httpx.get(url, timeout=30.0, follow_redirects=True)
    response.raise_for_status()
    return response.json()


def _write_if_changed(path: Path, content: str) -> bool:
    """Write content only when it differs from what is on disk; return True if it changed."""
    if path.exists() and path.read_text(encoding="utf-8") == content:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return True


def _kev_note(entry: dict[str, Any]) -> tuple[str, str]:
    """A reference note for one KEV entry: a stable description, no steps. Returns (cve, content)."""
    cve = str(entry.get("cveID", "")).strip()
    name = str(entry.get("vulnerabilityName", "")).strip()
    vendor = str(entry.get("vendorProject", "")).strip()
    product = str(entry.get("product", "")).strip()
    desc = str(entry.get("shortDescription", "")).strip()
    labels = ", ".join(x for x in ("kev", vendor.lower(), product.lower()) if x)
    body = f"{name}\n\n{desc}\n\nVendor: {vendor}. Product: {product}. Source: CISA Known Exploited Vulnerabilities."
    content = f"---\nid: {cve}\ntitle: {cve} {name}\nlabels: [{labels}]\n---\n{body}\n"
    return cve, content


def sync_kev(root: Path, fetch: Fetch = _http_fetch, *, url: str = KEV_URL) -> SyncResult:
    """Fetch the CISA KEV feed and write each entry as a reference note under root/feeds/kev/."""
    data = fetch(url)
    vulnerabilities = data.get("vulnerabilities", []) if isinstance(data, dict) else []
    result = SyncResult("kev")
    feed_dir = root / "feeds" / "kev"
    for entry in vulnerabilities:
        if not isinstance(entry, dict):
            continue
        cve, content = _kev_note(entry)
        if not cve:
            continue
        if _write_if_changed(feed_dir / f"{cve}.md", content):
            result.added += 1
        else:
            result.unchanged += 1
    return result


def sync_all(root: Path, fetch: Fetch = _http_fetch) -> list[SyncResult]:
    """Run every enabled feed sync. M13.1a ships CISA KEV; more feeds join here in M13.1b."""
    return [sync_kev(root, fetch)]
