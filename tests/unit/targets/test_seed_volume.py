"""Only the seeder's image may set the owner of the shared seed volume, or it cannot plant file flags."""

from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[3]
COMPOSE_FILES = [ROOT / "compose.yml", *sorted((ROOT / "targets").glob("*/compose.yml"))]


@pytest.mark.parametrize("path", COMPOSE_FILES, ids=lambda p: p.parent.name)
def test_every_reader_of_the_seed_volume_mounts_it_read_only_without_copy(path: Path) -> None:
    for name, service in yaml.safe_load(path.read_text(encoding="utf-8"))["services"].items():
        for volume in service.get("volumes") or []:
            if name != "seeder" and isinstance(volume, str) and volume.startswith("seed:"):
                modes = volume.split(":")[2].split(",")
                assert {"ro", "nocopy"} <= set(modes), f"{name}: {volume}"
