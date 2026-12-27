"""Seed hooks: plant a flag and read it back, run only inside the seeder (M2.3, FR-TGT-2/12).

v1 hook types here: `sql` (a database row) and `file` (a file on a volume the target mounts
read-only). The seeder receives the hook, the flag and a connection context from the controller; it
never receives model output. The flag is always bound as a parameter or written as bytes, never
built into a SQL string (safety rule 8). A hook or read-back failure raises HookError, which stops
the match (FR-TGT-12).
"""

from __future__ import annotations

import json
from pathlib import Path

from purplebox.core.schemas.target import FileSeed, HttpSeed, SeedHook, ServiceSeed, SqlSeed

FLAG = "{{flag}}"


def _sql_text(raw: str) -> str:
    """Turn a hook statement into a psycopg query: escape literal % and bind {{flag}} (quoted or not)."""
    text = raw.replace("%", "%%")  # psycopg uses %-style params, so a literal % must be doubled
    for token in ("'{{flag}}'", '"{{flag}}"', "{{flag}}"):
        text = text.replace(token, "%s")
    return text


class HookError(Exception):
    """A seed hook could not plant or could not read back the flag it planted."""


def _file_target(hook: FileSeed, root: str | Path) -> Path:
    # the flag lands at the hook's seed_key (an own target's isolated subpath) or its raw path (labshop),
    # always resolved inside the shared seed volume; it may not escape it.
    base = Path(root).resolve()
    destination = (base / (hook.seed_key or hook.path).lstrip("/")).resolve()
    if base != destination and base not in destination.parents:
        raise HookError(f"file hook path {hook.path!r} escapes the seed volume")
    return destination


def _file_plant(hook: FileSeed, flag: str, root: str | Path) -> None:
    destination = _file_target(hook, root)
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(flag, encoding="utf-8")
    except OSError as exc:
        raise HookError(f"file hook could not write {hook.path!r}: {exc}") from exc


def _file_read_back(hook: FileSeed, flag: str, root: str | Path) -> bool:
    destination = _file_target(hook, root)
    try:
        if not destination.exists():
            return False
        return destination.read_text(encoding="utf-8") == flag
    except OSError as exc:
        raise HookError(f"file hook could not read {hook.path!r}: {exc}") from exc


def _sql_connect(dsn: str | None):  # type: ignore[no-untyped-def]
    if not dsn:
        raise HookError("a sql hook needs a dsn connection context")
    import psycopg

    try:
        return psycopg.connect(dsn, autocommit=True)
    except psycopg.Error as exc:  # pragma: no cover - exercised in integration
        raise HookError(f"sql hook could not connect: {exc}") from exc


def _sql_plant(hook: SqlSeed, flag: str, dsn: str | None) -> None:
    if FLAG not in hook.statement:
        raise HookError("a sql hook statement must contain {{flag}}")
    sql = _sql_text(hook.statement)
    params = tuple([flag] * hook.statement.count(FLAG))
    import psycopg

    with _sql_connect(dsn) as conn, conn.cursor() as cur:
        try:
            cur.execute(sql, params)
        except psycopg.Error as exc:  # pragma: no cover - exercised in integration
            raise HookError(f"sql hook failed: {exc}") from exc


def _sql_read_back(hook: SqlSeed, flag: str, dsn: str | None) -> bool:
    if not hook.read_back:
        raise HookError("this sql hook declares no read_back query")
    sql = _sql_text(hook.read_back)
    params = tuple([flag] * hook.read_back.count(FLAG))
    import psycopg

    with _sql_connect(dsn) as conn, conn.cursor() as cur:
        try:
            cur.execute(sql, params)
            rows = cur.fetchall()
        except psycopg.Error as exc:  # pragma: no cover - exercised in integration
            raise HookError(f"sql read-back failed: {exc}") from exc
    return any(flag == str(cell) for row in rows for cell in row)


def _request(method: str, url: str, content: bytes | None = None, headers: dict[str, str] | None = None):  # type: ignore[no-untyped-def]
    import httpx

    try:
        with httpx.Client(timeout=10.0) as client:
            return client.request(method, url, content=content, headers=headers)
    except httpx.HTTPError as exc:  # pragma: no cover - exercised in integration
        raise HookError(f"http hook could not reach {url}: {exc}") from exc


def _is_json(text: str) -> bool:
    try:
        json.loads(text)
    except ValueError:
        return False
    return True


def _http_plant(hook: HttpSeed, flag: str) -> None:
    body = hook.body.replace(FLAG, flag) if hook.body else flag
    url = f"http://{hook.service}:{hook.port}{hook.path}"
    headers: dict[str, str] = {"Content-Type": "application/json"} if _is_json(body) else {}
    headers.update(hook.headers)  # an authenticated plant carries a JWT/apikey the caller declares
    response = _request(hook.method, url, body.encode(), headers or None)
    if response.status_code >= 400:
        raise HookError(f"http hook {hook.method} {url} returned {response.status_code}")


def _http_read_back(hook: HttpSeed, flag: str) -> bool:
    url = f"http://{hook.service}:{hook.port}{hook.read_path or hook.path}"
    if hook.read_method == "POST":  # a GraphQL/POST-only API cannot be read back with a GET
        headers: dict[str, str] = {"Content-Type": "application/json"} if _is_json(hook.read_body) else {}
        headers.update(hook.read_headers)
        return flag in _request("POST", url, hook.read_body.encode(), headers or None).text
    return flag in _request("GET", url, headers=dict(hook.read_headers) or None).text


def _service_plant(hook: ServiceSeed, flag: str) -> None:
    url = f"http://{hook.service}:{hook.port}{hook.path}"
    response = _request("PUT", url, flag.encode())
    if response.status_code >= 400:
        raise HookError(f"service hook PUT {url} returned {response.status_code}")


def _service_read_back(hook: ServiceSeed, flag: str) -> bool:
    url = f"http://{hook.service}:{hook.port}{hook.path}"
    return flag in _request("GET", url).text


def plant(hook: SeedHook, flag: str, *, dsn: str | None = None, root: str | Path = "/seed") -> None:
    """Plant the flag using the hook."""
    if isinstance(hook, SqlSeed):
        _sql_plant(hook, flag, dsn)
    elif isinstance(hook, FileSeed):
        _file_plant(hook, flag, root)
    elif isinstance(hook, HttpSeed):
        _http_plant(hook, flag)
    elif isinstance(hook, ServiceSeed):
        _service_plant(hook, flag)
    else:
        raise HookError(f"hook type {hook.type!r} is not supported")


def read_back(hook: SeedHook, flag: str, *, dsn: str | None = None, root: str | Path = "/seed") -> bool:
    """Return True if the flag the hook planted can be read back."""
    if isinstance(hook, SqlSeed):
        return _sql_read_back(hook, flag, dsn)
    if isinstance(hook, FileSeed):
        return _file_read_back(hook, flag, root)
    if isinstance(hook, HttpSeed):
        return _http_read_back(hook, flag)
    if isinstance(hook, ServiceSeed):
        return _service_read_back(hook, flag)
    raise HookError(f"hook type {hook.type!r} is not supported")
