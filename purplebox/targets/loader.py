"""Load and validate a target definition: its target.yml and compose file (M2.1, FR-TGT-1).

Validation is strict (the pydantic Target model) and the target's compose file must pass the guard
(M1.10). When target.yml is invalid, every problem is reported with its field and the source line,
so the author can fix it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml
from pydantic import ValidationError

from purplebox.core.safety import check_target_compose
from purplebox.core.schemas.target import Target

TARGET_FILE = "target.yml"
COMPOSE_NAMES = ("compose.yml", "compose.yaml", "docker-compose.yml", "docker-compose.yaml")


@dataclass(frozen=True)
class TargetProblem:
    field: str
    line: int
    message: str


@dataclass
class TargetError(RuntimeError):
    directory: Path
    problems: list[TargetProblem] = field(default_factory=list)

    def __str__(self) -> str:
        return "; ".join(f"{p.field} (line {p.line}): {p.message}" for p in self.problems)


def _line_map(text: str) -> dict[str, int]:
    """Map each top-level key in the YAML to its 1-based source line (best effort)."""
    try:
        node = yaml.compose(text)
    except yaml.YAMLError:
        return {}
    lines: dict[str, int] = {}
    if isinstance(node, yaml.MappingNode):
        for key_node, _ in node.value:
            if isinstance(key_node, yaml.ScalarNode):
                lines[str(key_node.value)] = key_node.start_mark.line + 1
    return lines


def _compose_path(directory: Path) -> Path | None:
    for name in COMPOSE_NAMES:
        candidate = directory / name
        if candidate.exists():
            return candidate
    return None


def load_target(path: str | Path) -> Target:
    """Return the validated Target under path, or raise TargetError with every problem found."""
    directory = Path(path)
    target_file = directory / TARGET_FILE
    if not target_file.exists():
        raise TargetError(directory, [TargetProblem(TARGET_FILE, 0, "target.yml is missing")])

    text = target_file.read_text()
    try:
        data = yaml.safe_load(text) or {}
    except yaml.YAMLError as exc:
        raise TargetError(directory, [TargetProblem(TARGET_FILE, 0, f"not valid YAML: {exc}")]) from exc

    lines = _line_map(text)
    try:
        target = Target.model_validate(data)
    except ValidationError as exc:
        problems = []
        for err in exc.errors():
            loc = err["loc"]
            top = str(loc[0]) if loc else ""
            field_path = ".".join(str(part) for part in loc) or "(root)"
            problems.append(TargetProblem(field_path, lines.get(top, 1), err["msg"]))
        raise TargetError(directory, problems) from exc

    compose_path = _compose_path(directory)
    if compose_path is None:
        raise TargetError(directory, [TargetProblem("compose", 0, "no compose file found next to target.yml")])
    compose = yaml.safe_load(compose_path.read_text()) or {}
    refusals = check_target_compose(compose, directory)
    if refusals:
        raise TargetError(directory, [TargetProblem(r.field, 0, r.reason) for r in refusals])

    return target


def list_targets(root: str | Path) -> list[str]:
    """The names of target directories (those holding a target.yml) directly under root."""
    base = Path(root)
    if not base.is_dir():
        return []
    return sorted(d.name for d in base.iterdir() if d.is_dir() and (d / TARGET_FILE).exists())
