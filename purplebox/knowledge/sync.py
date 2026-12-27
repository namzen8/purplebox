"""Sync external reference feeds into the local knowledge index (M13.1, controller only).

Each feed is fetched over HTTP -- the controller is the only container with internet -- and written as
reference notes under the index's feeds/ directory, so the existing offline keyword search finds them.
Writing is idempotent: a note whose content is unchanged is left untouched, so a re-sync with no
upstream change adds nothing. The notes are descriptions only (what a known-exploited vulnerability is),
never procedures or payloads (CLAUDE.md). The feeds/ tree is generated and git-ignored; a match records
the resulting knowledge version so runs stay comparable.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC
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
    error: str = ""

    def __str__(self) -> str:
        if self.error:
            return f"{self.feed}: failed ({self.error})"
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


# M13.1b feeds. Each sync_* takes an injected fetch returning already-parsed records, so the note logic
# is tested offline; the default live fetcher below handles that feed's transport (JSON lines, API
# pagination, or a bulk zip) and is bounded and capped so one sync cannot pull an unbounded dump.
NUCLEI_CVES_URL = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"
OSV_EXPORT_URL = "https://osv-vulnerabilities.storage.googleapis.com/{ecosystem}/all.zip"

RecordFetch = Callable[[], list[dict[str, Any]]]  # feed -> already-parsed records


def _note_content(note_id: str, title: str, labels: list[str], body: str) -> str:
    clean = ", ".join(x.strip().lower() for x in labels if x and x.strip())
    return f"---\nid: {note_id}\ntitle: {title}\nlabels: [{clean}]\n---\n{body.strip()}\n"


def _sync_notes(root: Path, feed: str, subdir: str, notes: list[tuple[str, str]]) -> SyncResult:
    result = SyncResult(feed)
    feed_dir = root / "feeds" / subdir
    for note_id, content in notes:
        if not note_id:
            continue
        if _write_if_changed(feed_dir / f"{_safe_name(note_id)}.md", content):
            result.added += 1
        else:
            result.unchanged += 1
    return result


def _safe_name(note_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", note_id)


def _fetch_nuclei() -> list[dict[str, Any]]:
    response = httpx.get(NUCLEI_CVES_URL, timeout=60.0, follow_redirects=True)
    response.raise_for_status()
    records = []
    for line in response.text.splitlines():  # cves.json is JSON lines, one template per line
        line = line.strip()
        if line:
            records.append(json.loads(line))
    return records


def sync_nuclei(root: Path, fetch: RecordFetch = _fetch_nuclei) -> SyncResult:
    """Nuclei template metadata (the known automated checks): id, name, severity, description."""
    notes = []
    for rec in fetch():
        info = rec.get("Info", {}) if isinstance(rec, dict) else {}
        cve = str(rec.get("ID", "")).strip()
        name = str(info.get("Name", "")).strip()
        body = f"{name}\n\n{str(info.get('Description', '')).strip()}\n\nSource: Nuclei templates."
        notes.append((cve, _note_content(cve, f"{cve} {name}", ["nuclei", "cve", str(info.get("Severity", ""))], body)))
    return _sync_notes(root, "nuclei", "nuclei", notes)


def _fetch_nvd(*, days: int = 7, cap: int = 2000) -> list[dict[str, Any]]:
    from datetime import datetime, timedelta

    now = datetime.now(UTC)
    params: dict[str, str | int] = {
        "lastModStartDate": (now - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.000"),
        "lastModEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "resultsPerPage": 200,
    }
    out: list[dict[str, Any]] = []
    start = 0
    while len(out) < cap:
        query: dict[str, str | int] = {**params, "startIndex": start}
        response = httpx.get(NVD_URL, params=query, timeout=60.0)
        response.raise_for_status()
        page = response.json().get("vulnerabilities", [])
        if not page:
            break
        out.extend(item["cve"] for item in page if isinstance(item, dict) and "cve" in item)
        start += len(page)
        if start >= int(response.json().get("totalResults", 0)):
            break
    return out[:cap]


def sync_nvd(root: Path, fetch: RecordFetch = _fetch_nvd) -> SyncResult:
    """Recent NVD CVE descriptions (the last modified window): id and the English description."""
    notes = []
    for cve in fetch():
        cve_id = str(cve.get("id", "")).strip()
        desc = next((d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
        notes.append((cve_id, _note_content(cve_id, cve_id, ["nvd", "cve"], f"{desc}\n\nSource: NVD.")))
    return _sync_notes(root, "nvd", "nvd", notes)


def _fetch_epss(*, min_epss: float = 0.9, cap: int = 2000) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    offset = 0
    while len(out) < cap:
        response = httpx.get(EPSS_URL, params={"epss-gt": min_epss, "limit": 200, "offset": offset}, timeout=30.0)
        response.raise_for_status()
        page = response.json().get("data", [])
        if not page:
            break
        out.extend(page)
        offset += len(page)
    return out[:cap]


def sync_epss(root: Path, fetch: RecordFetch = _fetch_epss) -> SyncResult:
    """High-probability EPSS entries: the CVEs most likely to be exploited in the wild, with the score."""
    notes = []
    for rec in fetch():
        cve = str(rec.get("cve", "")).strip()
        epss, pct = rec.get("epss", ""), rec.get("percentile", "")
        body = (
            f"{cve} has an EPSS exploit probability of {epss} (percentile {pct}) as of {rec.get('date', '')}. "
            "A higher score means it is more likely to be exploited in the wild. Source: FIRST EPSS."
        )
        notes.append((cve, _note_content(cve, f"{cve} high exploit probability", ["epss", "cve"], body)))
    return _sync_notes(root, "epss", "epss", notes)


def _fetch_osv(*, ecosystem: str = "GIT", cap: int = 2000) -> list[dict[str, Any]]:
    import io
    import zipfile

    response = httpx.get(OSV_EXPORT_URL.format(ecosystem=ecosystem), timeout=120.0, follow_redirects=True)
    response.raise_for_status()
    out: list[dict[str, Any]] = []
    with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
        for name in archive.namelist():
            if len(out) >= cap:
                break
            if name.endswith(".json"):
                out.append(json.loads(archive.read(name)))
    return out


def sync_osv(root: Path, fetch: RecordFetch = _fetch_osv) -> SyncResult:
    """OSV advisories: id, summary and details for open-source vulnerabilities."""
    notes = []
    for rec in fetch():
        osv_id = str(rec.get("id", "")).strip()
        summary = str(rec.get("summary", "")).strip()
        body = f"{summary}\n\n{str(rec.get('details', '')).strip()}\n\nSource: OSV."
        labels = ["osv", *[str(a) for a in rec.get("aliases", [])][:5]]
        notes.append((osv_id, _note_content(osv_id, f"{osv_id} {summary}".strip(), labels, body)))
    return _sync_notes(root, "osv", "osv", notes)


def sync_all(root: Path, _fetch: Fetch = _http_fetch) -> list[SyncResult]:
    """Run every enabled feed sync: CISA KEV (M13.1a) and NVD, OSV, EPSS and Nuclei metadata (M13.1b).
    Each uses its own bounded live fetcher; a failing feed is reported and does not stop the others."""
    feeds: list[Callable[[Path], SyncResult]] = [sync_kev, sync_nuclei, sync_nvd, sync_epss, sync_osv]
    results: list[SyncResult] = []
    for sync in feeds:
        try:
            results.append(sync(root))
        except Exception as error:  # noqa: BLE001 - one unreachable feed must not abort the rest
            failed = SyncResult(sync.__name__.replace("sync_", ""))
            failed.error = str(error)
            results.append(failed)
    return results
