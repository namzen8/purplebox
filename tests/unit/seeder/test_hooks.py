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


def test_sql_text_binds_quoted_and_unquoted_flag_and_escapes_percent():
    from purplebox.seeder.hooks import _sql_text

    assert _sql_text("INSERT INTO t(f) VALUES ({{flag}})") == "INSERT INTO t(f) VALUES (%s)"
    assert _sql_text("INSERT INTO t(f) VALUES ('{{flag}}')") == "INSERT INTO t(f) VALUES (%s)"
    # a literal % (e.g. a LIKE pattern) is doubled so psycopg does not read it as a placeholder
    assert _sql_text("SELECT 1 WHERE f LIKE 'a%' AND f = {{flag}}") == "SELECT 1 WHERE f LIKE 'a%%' AND f = %s"


def test_http_plant_sets_json_content_type_only_for_a_json_body(monkeypatch):
    from purplebox.core.schemas.target import HttpSeed
    from purplebox.seeder import hooks

    captured = {}

    class _Resp:
        status_code = 200

    def fake(method, url, content=None, headers=None):
        captured["headers"] = headers
        captured["content"] = content
        return _Resp()

    monkeypatch.setattr(hooks, "_request", fake)
    hooks._http_plant(HttpSeed(service="web", path="/kv", body='{"k": "{{flag}}"}'), "FLAG1")
    assert captured["headers"] == {"Content-Type": "application/json"}
    assert b"FLAG1" in captured["content"]  # the flag was bound into the JSON body

    hooks._http_plant(HttpSeed(service="web", path="/kv", body=""), "notjsonflag")
    assert captured["headers"] is None  # a bare flag is not JSON, so no content type is forced
