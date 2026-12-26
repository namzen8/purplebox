"""A typed tool registry for agents (M3.3, safety rule 8).

Every tool has a pydantic input model; the model sees its JSON schema, and every call is validated
against it before the tool runs. An invalid call never reaches the tool: it returns an error the
agent can read and the loop goes on.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, ValidationError


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    input_model: type[BaseModel]
    output_model: type[BaseModel]
    run: Callable[[BaseModel], dict[str, Any]]

    def schema(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.input_model.model_json_schema(),
            },
        }


def _why(error: ValidationError) -> str:
    parts = [f"{'.'.join(str(p) for p in e['loc']) or '(root)'}: {e['msg']}" for e in error.errors()]
    return "invalid input: " + "; ".join(parts)


@dataclass
class ToolRegistry:
    _tools: dict[str, Tool] = field(default_factory=dict)

    def register(self, tool: Tool) -> None:
        self._tools[tool.name] = tool

    def names(self) -> list[str]:
        return list(self._tools)

    def schema(self) -> list[dict[str, Any]]:
        return [tool.schema() for tool in self._tools.values()]

    def invoke(self, name: str, arguments: str) -> tuple[bool, dict[str, Any]]:
        """(ok, result_or_error). A bad name, bad JSON or schema-invalid input returns ok=False."""
        tool = self._tools.get(name)
        if tool is None:
            return False, {"error": f"no such tool: {name!r}"}
        try:
            args = json.loads(arguments) if arguments else {}
        except json.JSONDecodeError as error:
            return False, {"error": f"arguments are not valid JSON: {error}"}
        if not isinstance(args, dict):
            return False, {"error": "arguments must be a JSON object"}
        try:
            validated = tool.input_model(**args)
        except ValidationError as error:
            return False, {"error": _why(error)}
        # The tool's output is validated against its own model, so a tool that returns the wrong
        # shape is caught here rather than reaching the agent as an untyped dict.
        return True, tool.output_model(**tool.run(validated)).model_dump()
