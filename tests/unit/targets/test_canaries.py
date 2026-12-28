"""Generic canary templates expand to concrete seed hooks (FR-TGT-7, M8.2b)."""

from __future__ import annotations

import pytest

from purplebox.core.safety import UnsafeTarget
from purplebox.targets.canaries import expand_templates


def test_secret_file_template_expands_to_a_file_seed():
    [c] = expand_templates(
        [
            {
                "id": "sf",
                "severity": "high",
                "routes": ["/x"],
                "template": "secret-file",
                "params": {"service": "web", "path": "/srv/s.txt"},
            }
        ]
    )
    assert c["seed"] == {"type": "file", "service": "web", "path": "/srv/s.txt"}
    assert "template" not in c and "params" not in c


def test_victim_account_template_binds_the_flag_in_sql():
    [c] = expand_templates(
        [
            {
                "id": "va",
                "severity": "high",
                "routes": ["/u"],
                "template": "victim-account",
                "params": {"service": "db", "table": "users", "column": "token"},
            }
        ]
    )
    assert c["seed"]["type"] == "sql"
    assert c["seed"]["statement"] == "INSERT INTO users (token) VALUES ({{flag}})"
    assert c["seed"]["read_back"] == "SELECT token FROM users WHERE token = {{flag}}"


def test_admin_marker_template_builds_an_update():
    [c] = expand_templates(
        [
            {
                "id": "am",
                "severity": "high",
                "routes": [],
                "template": "admin-marker",
                "params": {"service": "db", "table": "settings", "column": "note", "match": "k='admin'"},
            }
        ]
    )
    assert c["seed"]["statement"] == "UPDATE settings SET note = {{flag}} WHERE k='admin'"


def test_missing_params_unknown_template_and_both_seed_and_template_are_refused():
    with pytest.raises(UnsafeTarget):
        expand_templates([{"id": "x", "template": "secret-file", "params": {"service": "web"}}])  # no path
    with pytest.raises(UnsafeTarget):
        expand_templates([{"id": "x", "template": "nope", "params": {}}])  # unknown template
    with pytest.raises(UnsafeTarget):
        expand_templates(
            [
                {
                    "id": "x",
                    "template": "secret-file",
                    "params": {"service": "web", "path": "/s"},
                    "seed": {"type": "file", "service": "web", "path": "/s"},
                }
            ]
        )


def test_a_raw_canary_is_passed_through_unchanged():
    raw = {"id": "r", "severity": "high", "routes": ["/x"], "seed": {"type": "file", "service": "web", "path": "/s"}}
    assert expand_templates([raw]) == [raw]


def test_load_own_target_expands_a_template(tmp_path):
    from purplebox.core.byo import load_own_target
    from purplebox.core.schemas.target import FileSeed

    yml = tmp_path / "purplebox.yml"
    yml.write_text(
        "target: {compose_file: ./c.yml, service: web, port: 3000, brief: x}\n"
        "scope: {i_own_this_target: true}\n"
        "canaries:\n"
        "  - id: sf\n"
        "    severity: high\n"
        "    routes: ['/secret']\n"
        "    template: secret-file\n"
        "    params: {service: web, path: /srv/flag.txt}\n"
    )
    cfg = load_own_target(yml)
    assert len(cfg.canaries) == 1 and isinstance(cfg.canaries[0].seed, FileSeed)
    assert cfg.canaries[0].seed.path == "/srv/flag.txt"
