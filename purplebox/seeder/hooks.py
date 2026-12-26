"""Seed hooks: plant a flag and read it back, run only inside the seeder (M2.3, FR-TGT-2/12).

v1 hook types here: `sql` (a database row) and `file` (a file on a volume the target mounts
read-only). The seeder receives the hook, the flag and a connection context from the controller; it
never receives model output. The flag is always bound as a parameter or written as bytes, never
built into a SQL string (safety rule 8). A hook or read-back failure raises HookError, which stops
the match (FR-TGT-12).
"""

from __future__ import annotations

from pathlib import Path

from purplebox.core.schemas.target import FileSeed, SeedHook, SqlSeed

FLAG = "{{flag}}"


class HookError(Exception):
    """A seed hook could not plant or could not read back the flag it planted."""


def _file_target(hook: FileSeed, root: str | Path) -> Path:
    # hook.path is resolved inside the shared seed volume; it may not escape it.
    base = Path(root).resolve()
    destination = (base / hook.path.lstrip("/")).resolve()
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
    sql = hook.statement.replace(FLAG, "%s")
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
    sql = hook.read_back.replace(FLAG, "%s")
    params = tuple([flag] * hook.read_back.count(FLAG))
    import psycopg

    with _sql_connect(dsn) as conn, conn.cursor() as cur:
        try:
            cur.execute(sql, params)
            rows = cur.fetchall()
        except psycopg.Error as exc:  # pragma: no cover - exercised in integration
            raise HookError(f"sql read-back failed: {exc}") from exc
    return any(flag == str(cell) for row in rows for cell in row)


def plant(hook: SeedHook, flag: str, *, dsn: str | None = None, root: str | Path = "/seed") -> None:
    """Plant the flag using the hook."""
    if isinstance(hook, SqlSeed):
        _sql_plant(hook, flag, dsn)
    elif isinstance(hook, FileSeed):
        _file_plant(hook, flag, root)
    else:
        raise HookError(f"hook type {hook.type!r} is not supported until a later milestone")


def read_back(hook: SeedHook, flag: str, *, dsn: str | None = None, root: str | Path = "/seed") -> bool:
    """Return True if the flag the hook planted can be read back."""
    if isinstance(hook, SqlSeed):
        return _sql_read_back(hook, flag, dsn)
    if isinstance(hook, FileSeed):
        return _file_read_back(hook, flag, root)
    raise HookError(f"hook type {hook.type!r} is not supported until a later milestone")
