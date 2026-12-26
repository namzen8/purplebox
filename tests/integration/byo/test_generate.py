"""Loader and generator checks for an own target that need the Docker CLI (not the daemon) (M8.1).

These exercise docker compose config: the lab-token leak guard (hard rule 9), that literal-dollar
escaping survives a round trip, and that a generated compose is valid.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import yaml

from purplebox.core.byo import generate, load_user_compose

ROOT = Path(__file__).resolve().parents[3]
FIXTURES = ROOT / "tests" / "fixtures"


def test_generate_express_is_valid_and_sealed(tmp_path: Path) -> None:
    res = generate(FIXTURES / "byo-express" / "purplebox.yml", ROOT / "compose.yml")
    assert "target" not in res.compose["services"] and "web" in res.compose["services"]
    web = res.compose["services"]["web"]
    assert web["networks"] == ["backend"] and "ports" not in web
    assert {"type": "tmpfs", "target": "/data"} in web["volumes"]
    out = tmp_path / "gen.yml"
    out.write_text(yaml.safe_dump(res.compose))
    done = subprocess.run(
        ["docker", "compose", "--project-directory", str(ROOT), "-f", str(out), "config", "-q"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr


def test_lab_token_does_not_leak_into_a_user_value(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  web:\n    image: node:20-alpine\n    environment:\n"
        "      UPSTREAM: pre-${GATE_CONTROL_TOKEN}-post\n"
    )
    monkeypatch.setenv("GATE_CONTROL_TOKEN", "REALLABTOKEN")
    resolved = load_user_compose("docker-compose.yml", tmp_path)
    value = resolved["services"]["web"]["environment"]["UPSTREAM"]
    assert "REALLABTOKEN" not in value and value == "pre--post"  # minimal env resolves it to nothing


def test_literal_dollars_survive_one_round_trip(tmp_path: Path) -> None:
    # docker compose config keeps $$ as $$, so no extra escaping is needed before up re-interpolates.
    (tmp_path / "docker-compose.yml").write_text(
        'services:\n  web:\n    image: node:20-alpine\n    environment:\n      PW: "pa$$$$word"\n'
    )
    resolved = load_user_compose("docker-compose.yml", tmp_path)
    assert resolved["services"]["web"]["environment"]["PW"] == "pa$$$$word"
