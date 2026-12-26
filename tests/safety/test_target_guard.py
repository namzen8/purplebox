"""M1.10: the target guard refuses unsafe target compose files, one rule per test (FR-TGT-9/6)."""

from pathlib import Path

import pytest
import yaml

from purplebox.core.safety import check_target_compose, require_safe_target

ROOT = Path(__file__).parent.parent.parent
BAD = ROOT / "tests" / "fixtures" / "bad-targets"
GOOD = ROOT / "tests" / "fixtures" / "good-targets"


def guard(directory: Path) -> list[str]:
    compose = yaml.safe_load((directory / "compose.yml").read_text())
    return [r.field for r in check_target_compose(compose, directory)]


# name of the bad fixture -> the field its refusal must name
CASES = {
    "network-mode-host": "services.target.network_mode",
    "privileged": "services.target.privileged",
    "host-pid": "services.target.pid",
    "host-ipc": "services.target.ipc",
    "extra-hosts": "services.target.extra_hosts",
    "custom-dns": "services.target.dns",
    "extra-networks": "services.target.networks",
    "published-ports": "services.target.ports",
    "docker-socket": "services.target.volumes[0]",
    "writable-bind": "services.target.volumes[0]",
    "bind-outside": "services.target.volumes[0]",
}


@pytest.mark.parametrize("fixture,field", list(CASES.items()), ids=list(CASES))
def test_each_unsafe_setting_is_refused(fixture, field):
    assert field in guard(BAD / fixture)


def test_a_public_ip_anywhere_is_refused():
    fields = guard(BAD / "public-ip")
    assert any(f.startswith("compose.services.target.environment") for f in fields)


def test_the_docker_socket_mount_names_the_socket_reason():
    compose = yaml.safe_load((BAD / "docker-socket" / "compose.yml").read_text())
    refusals = check_target_compose(compose, BAD / "docker-socket")
    assert any("Docker socket" in r.reason for r in refusals)


def test_a_bring_your_own_target_without_confirmation_is_refused():
    compose = yaml.safe_load((GOOD / "ro-bind-inside" / "compose.yml").read_text())
    refusals = check_target_compose(compose, GOOD / "ro-bind-inside", is_own_target=True, ownership_confirmed=False)
    assert any(r.field == "i_own_this_target" for r in refusals)
    # the same target, confirmed, is admitted
    assert check_target_compose(compose, GOOD / "ro-bind-inside", is_own_target=True, ownership_confirmed=True) == []


def test_a_read_only_bind_mount_inside_the_folder_is_allowed():
    assert guard(GOOD / "ro-bind-inside") == []


def test_the_shipped_labshop_target_passes_the_guard():
    labshop = ROOT / "targets" / "labshop"
    compose = yaml.safe_load((labshop / "compose.yml").read_text())
    assert check_target_compose(compose, labshop) == []


def test_require_safe_target_raises_on_an_unsafe_compose():
    from purplebox.core.safety import UnsafeTarget

    compose = yaml.safe_load((BAD / "privileged" / "compose.yml").read_text())
    with pytest.raises(UnsafeTarget):
        require_safe_target(compose, BAD / "privileged")
