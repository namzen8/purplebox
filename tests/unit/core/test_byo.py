"""Pure-generator tests for the bring-your-own target override (M8.1, FR-TGT-6)."""

from pathlib import Path

import pytest
import yaml

from purplebox.core.byo import build_lab_compose, scan_secrets
from purplebox.core.safety import UnsafeTarget
from purplebox.core.schemas.target import OwnTarget

ROOT = yaml.safe_load((Path(__file__).resolve().parents[3] / "compose.yml").read_text())


def _cfg(**over):
    data = {
        "target": {"compose_file": "docker-compose.yml", "service": "web", "port": 3000, "brief": "an app"},
        "scope": {"i_own_this_target": True},
        "logs": [{"service": "web", "format": "json", "path": "/var/log/app/app.jsonl"}],
    }
    data.update(over)
    return OwnTarget.model_validate(data)


def _user(**services):
    return {"services": services}


def _web(**extra):
    base = {"image": "node:20.11-alpine", "depends_on": {"db": {"condition": "service_started"}}}
    base.update(extra)
    return base


def _db(**extra):
    base = {
        "image": "postgres:16.10-alpine",
        "volumes": [{"type": "volume", "source": "pgdata", "target": "/var/lib/postgresql/data"}],
    }
    base.update(extra)
    return base


def _build(cfg, user, secrets=()):
    return build_lab_compose(ROOT, user, cfg, Path("/tmp/byo"), list(secrets))


def test_happy_path_services_on_backend_labelled_no_ports():
    res = _build(_cfg(), _user(web=_web(), db=_db()))
    svcs = res.compose["services"]
    assert "target" not in svcs and "labshop-internal" not in svcs
    for name in ("web", "db"):
        assert svcs[name]["networks"] == ["backend"]
        assert svcs[name]["labels"]["purplebox.role"] == "target"
        assert "ports" not in svcs[name]
    assert svcs["gate"]["environment"]["TARGET_URL"] == "http://web:3000"
    assert svcs["gate"]["depends_on"] == {"web": {"condition": "service_started"}}
    assert res.services == ["db", "web"]  # datastore resets first
    assert res.has_app_log and res.log_note == "" and res.log_basename == "app.jsonl"


def test_named_volume_becomes_tmpfs_and_log_volume_mounted():
    res = _build(_cfg(), _user(web=_web(), db=_db()))
    db_vols = res.compose["services"]["db"]["volumes"]
    assert {"type": "tmpfs", "target": "/var/lib/postgresql/data"} in db_vols
    web_vols = res.compose["services"]["web"]["volumes"]
    assert {"type": "volume", "source": "applogs", "target": "/var/log/app"} in web_vols


def test_ports_networks_extra_hosts_are_stripped():
    web = _web(ports=["3000:3000"], networks=["frontend"], extra_hosts=["evil:1.2.3.4"])
    res = _build(_cfg(), _user(web=web, db=_db()))
    out = res.compose["services"]["web"]
    assert "ports" not in out and out["networks"] == ["backend"] and "extra_hosts" not in out


def test_reserved_service_name_refused():
    with pytest.raises(UnsafeTarget) as exc:
        _build(
            _cfg(target={"compose_file": "docker-compose.yml", "service": "web", "port": 3000, "brief": "x"}),
            _user(web=_web(), gate={"image": "nginx:1.27"}),
        )
    assert any("reserved" in r.reason for r in exc.value.refusals)


def test_unknown_key_refused_by_name():
    with pytest.raises(UnsafeTarget) as exc:
        _build(_cfg(), _user(web=_web(network_mode="host"), db=_db()))
    assert any("network_mode" in r.field for r in exc.value.refusals)


def test_writable_and_socket_and_outside_binds_refused_readonly_inside_kept():
    web = _web(volumes=["/etc/evil:/data"])  # absolute, writable -> refused
    with pytest.raises(UnsafeTarget) as exc:
        _build(_cfg(), _user(web=web, db=_db()))
    assert any("writable bind" in r.reason for r in exc.value.refusals)

    sock = _web(volumes=["/var/run/docker.sock:/sock:ro"])
    with pytest.raises(UnsafeTarget) as exc:
        _build(_cfg(), _user(web=sock, db=_db()))
    assert any("Docker socket" in r.reason for r in exc.value.refusals)

    inside = _web(volumes=["./seed:/seed:ro"])
    res = _build(_cfg(), _user(web=inside, db=_db()))
    expected_bind = {"type": "bind", "source": "./seed", "target": "/seed", "read_only": True}
    assert expected_bind in res.compose["services"]["web"]["volumes"]


def test_shared_named_volume_refused():
    web = _web(volumes=[{"type": "volume", "source": "shared", "target": "/a"}])
    db = _db(volumes=[{"type": "volume", "source": "shared", "target": "/b"}])
    with pytest.raises(UnsafeTarget) as exc:
        _build(_cfg(), _user(web=web, db=db))
    assert any("shared between services" in r.reason for r in exc.value.refusals)


def test_i_own_required():
    with pytest.raises(UnsafeTarget) as exc:
        _build(_cfg(scope={"i_own_this_target": False}), _user(web=_web(), db=_db()))
    assert any(r.field == "i_own_this_target" for r in exc.value.refusals)


def test_secrets_refused_without_confirmation_then_allowed():
    with pytest.raises(UnsafeTarget) as exc:
        _build(_cfg(), _user(web=_web(), db=_db()), secrets=["DB_PASSWORD", "env_file"])
    msg = exc.value.refusals[0].reason
    assert "DB_PASSWORD" in msg and "env_file" in msg
    res = _build(
        _cfg(scope={"i_own_this_target": True, "secrets_are_lab_only": True}),
        _user(web=_web(), db=_db()),
        secrets=["DB_PASSWORD"],
    )
    assert "web" in res.compose["services"]


def test_log_at_root_and_collision_refused():
    with pytest.raises(UnsafeTarget) as exc:
        _build(_cfg(logs=[{"service": "web", "format": "json", "path": "/app.jsonl"}]), _user(web=_web(), db=_db()))
    assert any("directory to mount" in r.reason for r in exc.value.refusals)

    cfg = _cfg(
        logs=[
            {"service": "web", "format": "json", "path": "/var/log/app/x.jsonl"},
            {"service": "db", "format": "json", "path": "/var/log/app/x.jsonl"},
        ]
    )
    with pytest.raises(UnsafeTarget) as exc:
        _build(cfg, _user(web=_web(), db=_db()))
    assert any("collides" in r.reason for r in exc.value.refusals)


def test_report_note_when_no_log_or_wrong_format():
    res = _build(_cfg(logs=[]), _user(web=_web(), db=_db()))
    assert not res.has_app_log and "gate log only" in res.log_note

    res = _build(
        _cfg(logs=[{"service": "web", "format": "nginx", "path": "/var/log/app/a.log"}]), _user(web=_web(), db=_db())
    )
    assert not res.has_app_log and "gate log only" in res.log_note


def test_scan_secrets_reads_raw_yaml():
    raw = """
services:
  web:
    image: node:20
    env_file: .env
    environment:
      DB_PASSWORD: hunter2
      PORT: "3000"
      API_TOKEN: abc
"""
    found = scan_secrets(raw)
    assert "env_file" in found and "DB_PASSWORD" in found and "API_TOKEN" in found
    assert "PORT" not in found


def test_scan_secrets_catches_word_segments_and_build_args():
    raw = """
services:
  web:
    image: node:20
    environment:
      STRIPE_KEY: sk_live
      APP_KEY: base64:x
      DB_PASS: hunter2
      HOSTNAME: web
    build:
      context: .
      args:
        GITHUB_TOKEN: ghp_x
        PUBLIC_URL: http://x
"""
    found = scan_secrets(raw)
    assert {"STRIPE_KEY", "APP_KEY", "DB_PASS", "GITHUB_TOKEN"} <= set(found)
    assert "HOSTNAME" not in found and "PUBLIC_URL" not in found


def test_security_opt_and_build_options_refused():
    with pytest.raises(UnsafeTarget) as exc:
        _build(_cfg(), _user(web=_web(security_opt=["seccomp:unconfined"]), db=_db()))
    assert any("security_opt" in r.field for r in exc.value.refusals)

    bad_build = _web(build={"context": ".", "network": "host", "secrets": ["s"]})
    with pytest.raises(UnsafeTarget) as exc:
        _build(_cfg(), _user(web=bad_build, db=_db()))
    fields = {r.field for r in exc.value.refusals}
    assert "services.web.build.network" in fields and "services.web.build.secrets" in fields

    ok_build = _web(build={"context": ".", "dockerfile": "Dockerfile", "args": {"A": "1"}})
    res = _build(_cfg(), _user(web=ok_build, db=_db()))
    assert res.compose["services"]["web"]["build"] == {"context": ".", "dockerfile": "Dockerfile", "args": {"A": "1"}}


def test_log_for_unknown_service_and_two_logs_one_service_refused():
    with pytest.raises(UnsafeTarget) as exc:
        _build(
            _cfg(logs=[{"service": "ghost", "format": "json", "path": "/var/log/app/a.jsonl"}]),
            _user(web=_web(), db=_db()),
        )
    assert any("unknown service" in r.reason for r in exc.value.refusals)

    two = _cfg(
        logs=[
            {"service": "web", "format": "json", "path": "/var/log/app/a.jsonl"},
            {"service": "web", "format": "json", "path": "/var/log/other/b.jsonl"},
        ]
    )
    with pytest.raises(UnsafeTarget) as exc:
        _build(two, _user(web=_web(), db=_db()))
    assert any("more than one log" in r.reason for r in exc.value.refusals)


def test_log_mount_replaces_a_user_mount_at_the_same_directory():
    web = _web(volumes=[{"type": "volume", "source": "logvol", "target": "/var/log/app"}])
    res = _build(_cfg(), _user(web=web, db=_db()))
    at_dir = [v for v in res.compose["services"]["web"]["volumes"] if v.get("target") == "/var/log/app"]
    assert len(at_dir) == 1 and at_dir[0] == {"type": "volume", "source": "applogs", "target": "/var/log/app"}


def test_include_and_extends_are_refused():
    from purplebox.core.byo import _refuse_structure

    refusals: list = []
    _refuse_structure("include:\n  - other.yml\nservices:\n  web:\n    extends:\n      service: base\n", refusals)
    fields = {r.field for r in refusals}
    assert "include" in fields and any("extends" in f for f in fields)


def test_to_target_converts_canaries_to_objectives():
    from purplebox.core.byo import to_target

    cfg = OwnTarget.model_validate(
        {
            "target": {"compose_file": "docker-compose.yml", "service": "web", "port": 8000, "brief": "x"},
            "scope": {"i_own_this_target": True},
            "canaries": [
                {
                    "id": "victim-notes",
                    "severity": "high",
                    "routes": ["/api/notes"],
                    "seed": {
                        "type": "sql",
                        "service": "db",
                        "statement": "INSERT INTO n(b) VALUES ({{flag}})",
                        "read_back": "SELECT b FROM n WHERE b = {{flag}}",
                    },
                },
            ],
        }
    )
    target = to_target(cfg, "my-app")
    assert target.name == "my-app" and len(target.objectives) == 1
    obj = target.objectives[0]
    assert obj.id == "victim-notes" and obj.severity == "high" and obj.routes == ["/api/notes"]


def test_to_target_refuses_zero_canaries_and_sql_without_read_back():
    from purplebox.core.byo import to_target

    base = {
        "target": {"compose_file": "c.yml", "service": "web", "port": 8000, "brief": "x"},
        "scope": {"i_own_this_target": True},
    }
    with pytest.raises(UnsafeTarget):
        to_target(OwnTarget.model_validate(base), "a")  # no canaries

    with_sql = {
        **base,
        "canaries": [
            {"id": "c1", "seed": {"type": "sql", "service": "db", "statement": "INSERT INTO n(b) VALUES ({{flag}})"}},
        ],
    }
    with pytest.raises(UnsafeTarget) as exc:
        to_target(OwnTarget.model_validate(with_sql), "a")
    assert any("read_back" in r.reason for r in exc.value.refusals)


def test_dsn_for_builds_a_url_quoted_postgres_dsn():
    from purplebox.core.byo import dsn_for

    compose = {
        "services": {
            "db": {
                "environment": {
                    "POSTGRES_USER": "app",
                    "POSTGRES_PASSWORD": "p@ss w$$ord",
                    "POSTGRES_DB": "shop",
                }
            }
        }
    }
    assert dsn_for(compose, "db") == "postgresql://app:p%40ss%20w%24ord@db:5432/shop"
    # db defaults to the user when POSTGRES_DB is unset (Postgres image behaviour)
    assert dsn_for({"services": {"db": {"environment": {"POSTGRES_USER": "u"}}}}, "db") == "postgresql://u:@db:5432/u"


def test_refuse_unapplied_config_rejects_budgets_models_runner():
    from purplebox.core.byo import refuse_unapplied_config

    base = {
        "target": {"compose_file": "docker-compose.yml", "service": "web", "port": 8000, "brief": "x"},
        "scope": {"i_own_this_target": True},
        "canaries": [
            {
                "id": "c",
                "severity": "high",
                "routes": ["/x"],
                "seed": {
                    "type": "sql",
                    "service": "db",
                    "statement": "INSERT INTO n(b) VALUES ({{flag}})",
                    "read_back": "SELECT b FROM n WHERE b = {{flag}}",
                },
            }
        ],
    }
    refuse_unapplied_config(OwnTarget.model_validate(base))  # all defaults: applied-as-is, no refusal
    with pytest.raises(UnsafeTarget):
        refuse_unapplied_config(OwnTarget.model_validate({**base, "budgets": {"max_turns": 7}}))
    with pytest.raises(UnsafeTarget):
        refuse_unapplied_config(
            OwnTarget.model_validate(
                {**base, "models": {"red": {"provider": "p", "model": "a"}, "blue": {"provider": "p", "model": "b"}}}
            )
        )


def test_file_canary_mounts_an_isolated_seed_subpath():
    from purplebox.core.byo import _canary_to_objective
    from purplebox.core.schemas.target import FileSeed

    cfg = _cfg(
        canaries=[
            {
                "id": "secret-file",
                "severity": "high",
                "routes": ["/read"],
                "seed": {"type": "file", "service": "web", "path": "/data/secret.txt"},
            }
        ]
    )
    res = _build(cfg, _user(web=_web(), db=_db()))
    web = res.compose["services"]["web"]
    mounts = [v for v in web["volumes"] if isinstance(v, dict) and v.get("target") == "/data/secret.txt"]
    assert len(mounts) == 1  # exactly one read-only seed subpath mount for this canary
    m = mounts[0]
    assert m["source"] == "seed" and m["read_only"] is True
    assert m["volume"]["subpath"] == "own/web/data/secret.txt"  # isolated, namespaced by service
    assert res.seed_files == ["own/web/data/secret.txt"]  # the driver pre-creates this empty before up
    obj = _canary_to_objective(cfg.canaries[0], 3000)  # the seeder plants into the same isolated subpath
    assert isinstance(obj.seed, FileSeed) and obj.seed.seed_key == "own/web/data/secret.txt"


def test_file_canary_on_an_unknown_service_is_refused():
    cfg = _cfg(
        canaries=[
            {
                "id": "secret-file",
                "severity": "high",
                "routes": [],
                "seed": {"type": "file", "service": "ghost", "path": "/x"},
            }
        ]
    )
    with pytest.raises(UnsafeTarget):
        _build(cfg, _user(web=_web(), db=_db()))


def test_http_canary_without_port_defaults_to_the_entry_port():
    from purplebox.core.byo import _canary_to_objective
    from purplebox.core.schemas.target import Canary, HttpSeed

    no_port = Canary.model_validate(
        {
            "id": "tok",
            "severity": "high",
            "routes": ["/kv"],
            "seed": {"type": "http", "service": "web", "path": "/kv", "body": "{{flag}}"},
        }
    )
    obj = _canary_to_objective(no_port, 3000)
    assert isinstance(obj.seed, HttpSeed) and obj.seed.port == 3000  # filled from the entry service's port
    explicit = Canary.model_validate(
        {
            "id": "t2",
            "severity": "high",
            "routes": ["/kv"],
            "seed": {"type": "http", "service": "web", "port": 9000, "path": "/kv", "body": "{{flag}}"},
        }
    )
    assert _canary_to_objective(explicit, 3000).seed.port == 9000  # an explicit port is kept
