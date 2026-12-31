"""Lab token file (.env) management for `purplebox up`.

Writes a git-ignored .env with a random value for each lab token that is missing, keeping any
already there, so tokens added by later milestones reach an existing file. Values are never
printed. docker compose reads this .env automatically.
"""

from __future__ import annotations

import secrets
from pathlib import Path

# Every secret the lab needs. Each service is given only the ones it holds (see compose.yml).
LAB_TOKENS = [
    "GATE_CONTROL_TOKEN",
    "RUNNER_CONTROL_TOKEN",
    "SEEDER_CONTROL_TOKEN",
    "GATE_SESSION_KEY",
    "PURPLEBOX_TOKEN",
]

# The value .env.example ships. It is public, so it never counts as a token.
PLACEHOLDER = "replace-me"


def _parse(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, _, value = line.partition("=")
            values[key.strip()] = value
    return values


def read_token(name: str, path: str | Path = ".env") -> str | None:
    """Read one token's value from the .env (for printing the dashboard token at `purplebox up`)."""
    env_path = Path(path)
    return _parse(env_path.read_text()).get(name) if env_path.exists() else None


def ensure_env(path: str | Path = ".env") -> list[str]:
    """Add a random value for each missing or placeholder lab token; keep real ones. Returns names added."""
    env_path = Path(path)
    existing = _parse(env_path.read_text()) if env_path.exists() else {}
    added = [name for name in LAB_TOKENS if existing.get(name, PLACEHOLDER) == PLACEHOLDER]
    for name in added:
        existing[name] = secrets.token_hex(24)
    lines = [f"{name}={existing[name]}" for name in LAB_TOKENS]
    lines += [f"{name}={value}" for name, value in existing.items() if name not in LAB_TOKENS]
    env_path.write_text("\n".join(lines) + "\n")
    env_path.chmod(0o600)
    return added
