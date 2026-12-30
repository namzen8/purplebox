"""Collect every record model and export its JSON Schema (FR for M0.4 / `schema export`)."""

from __future__ import annotations

import json
from pathlib import Path
from types import ModuleType

from pydantic import BaseModel

from purplebox.core.schemas import config, match, red_plan, target, traffic

_MODULES: tuple[ModuleType, ...] = (config, target, match, traffic, red_plan)


def model_registry() -> dict[str, type[BaseModel]]:
    """Every pydantic model defined in the schema modules, by name (imports are skipped)."""
    registry: dict[str, type[BaseModel]] = {}
    for module in _MODULES:
        for name, obj in vars(module).items():
            if (
                isinstance(obj, type)
                and issubclass(obj, BaseModel)
                and obj is not BaseModel
                and obj.__module__ == module.__name__
            ):
                registry[name] = obj
    return registry


def export_schemas(out_dir: str | Path) -> list[str]:
    """Write one <ModelName>.json per model and return the file names."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    for name, model in sorted(model_registry().items()):
        path = out / f"{name}.json"
        path.write_text(json.dumps(model.model_json_schema(), indent=2) + "\n")
        written.append(path.name)
    return written
