"""M2.3: the file seed hook plants and reads back a flag; paths cannot escape the seed volume."""

import pytest

from purplebox.core.schemas.target import FileSeed
from purplebox.seeder.hooks import HookError, plant, read_back


def test_file_hook_plants_and_reads_back(tmp_path):
    hook = FileSeed(service="web", path="/secret.txt")
    plant(hook, "PB{flag-one}", root=tmp_path)
    assert (tmp_path / "secret.txt").read_text() == "PB{flag-one}"
    assert read_back(hook, "PB{flag-one}", root=tmp_path) is True


def test_file_read_back_fails_for_a_different_flag(tmp_path):
    hook = FileSeed(service="web", path="nested/dir/secret.txt")
    plant(hook, "PB{seed-1}", root=tmp_path)
    assert read_back(hook, "PB{seed-1}", root=tmp_path) is True
    assert read_back(hook, "PB{seed-2}", root=tmp_path) is False


def test_file_hook_path_cannot_escape_the_seed_volume(tmp_path):
    hook = FileSeed(service="web", path="../../etc/passwd")
    with pytest.raises(HookError):
        plant(hook, "PB{x}", root=tmp_path / "seed")
