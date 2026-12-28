"""Generic canary templates (FR-TGT-7): a user may declare a canary with a `template` and `params`
instead of a hand-written seed hook, for the common cases -- a secret file, a victim account row, an
admin marker. Expansion happens at load time so the rest of the pipeline only ever sees concrete seed
hooks. The params are the user's own trusted app details (table and column names), not model output,
so they are formatted into SQL directly; the flag itself is always bound as a parameter by the
seeder, never built into the string (safety rule 8)."""

from __future__ import annotations

from typing import Any

from purplebox.core.safety import Refusal, UnsafeTarget

FLAG = "{{flag}}"
TEMPLATES = ("secret-file", "victim-account", "admin-marker")


def _seed(template: str, params: dict[str, Any], where: str) -> dict[str, Any]:
    def need(*keys: str) -> None:
        missing = [k for k in keys if not params.get(k)]
        if missing:
            raise UnsafeTarget([Refusal(where, f"canary template {template!r} needs params: {', '.join(missing)}")])

    if template == "secret-file":
        need("service", "path")
        return {"type": "file", "service": params["service"], "path": params["path"]}
    if template == "victim-account":
        need("service", "table", "column")
        table, column = params["table"], params["column"]
        return {
            "type": "sql",
            "service": params["service"],
            "statement": f"INSERT INTO {table} ({column}) VALUES ({FLAG})",
            "read_back": f"SELECT {column} FROM {table} WHERE {column} = {FLAG}",
        }
    if template == "admin-marker":
        need("service", "table", "column", "match")
        table, column, match = params["table"], params["column"], params["match"]
        return {
            "type": "sql",
            "service": params["service"],
            "statement": f"UPDATE {table} SET {column} = {FLAG} WHERE {match}",
            "read_back": f"SELECT {column} FROM {table} WHERE {column} = {FLAG}",
        }
    raise UnsafeTarget([Refusal(where, f"unknown canary template {template!r}; use one of {', '.join(TEMPLATES)}")])


def expand_templates(canaries: list[Any]) -> list[Any]:
    """Replace any canary that uses a template with one carrying the concrete seed it expands to."""
    out: list[Any] = []
    for canary in canaries:
        if not isinstance(canary, dict) or "template" not in canary:
            out.append(canary)
            continue
        canary = dict(canary)
        template = canary.pop("template")
        params = canary.pop("params", {}) or {}
        where = f"canaries.{canary.get('id', '?')}.template"
        if "seed" in canary:
            raise UnsafeTarget([Refusal(where, "a canary sets both template and seed; use one")])
        canary["seed"] = _seed(template, params, where)
        out.append(canary)
    return out
