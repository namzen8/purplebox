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


def test_http_read_back_posts_the_read_body_for_a_graphql_api(monkeypatch):
    from purplebox.core.schemas.target import HttpSeed
    from purplebox.seeder import hooks

    captured = {}

    class _Resp:
        text = '{"data":{"pastes":[{"content":"PB{xyz}"}]}}'

    def fake(method, url, content=None, headers=None):
        captured.update(method=method, url=url, content=content, headers=headers)
        return _Resp()

    monkeypatch.setattr(hooks, "_request", fake)
    hook = HttpSeed(
        service="dvga",
        port=5013,
        path="/graphql",
        read_path="/graphql",
        read_method="POST",
        read_body='{"query":"{ pastes(public:false) { content } }"}',
    )
    assert hooks._http_read_back(hook, "PB{xyz}") is True
    assert captured["method"] == "POST" and captured["url"].endswith("/graphql")
    assert captured["headers"] == {"Content-Type": "application/json"}  # the read body is JSON
    assert b"pastes(public:false)" in captured["content"]


def test_http_read_back_defaults_to_get(monkeypatch):
    from purplebox.core.schemas.target import HttpSeed
    from purplebox.seeder import hooks

    class _Resp:
        text = "flagABC is here"

    seen = {}

    def fake(method, url, content=None, headers=None):
        seen["method"] = method
        return _Resp()

    monkeypatch.setattr(hooks, "_request", fake)
    assert hooks._http_read_back(HttpSeed(service="web", port=8000, path="/kv"), "flagABC") is True
    assert seen["method"] == "GET"


def test_http_plant_merges_declared_headers(monkeypatch):
    from purplebox.core.schemas.target import HttpSeed
    from purplebox.seeder import hooks

    captured = {}

    class _Resp:
        status_code = 200

    def fake(method, url, content=None, headers=None):
        captured["headers"] = headers
        return _Resp()

    monkeypatch.setattr(hooks, "_request", fake)
    hook = HttpSeed(service="web", path="/kv", body='{"k": "{{flag}}"}', headers={"Authorization": "Bearer t"})
    hooks._http_plant(hook, "FLAG1")
    # the declared auth header is sent alongside the JSON content type
    assert captured["headers"] == {"Content-Type": "application/json", "Authorization": "Bearer t"}


def test_http_read_back_sends_read_headers_on_get_and_post(monkeypatch):
    from purplebox.core.schemas.target import HttpSeed
    from purplebox.seeder import hooks

    seen = {}

    class _Resp:
        text = "PB{v} here"

    def fake(method, url, content=None, headers=None):
        seen[method] = headers
        return _Resp()

    monkeypatch.setattr(hooks, "_request", fake)

    get_hook = HttpSeed(service="web", port=8000, path="/me", read_headers={"Authorization": "Bearer g"})
    assert hooks._http_read_back(get_hook, "PB{v}") is True
    assert seen["GET"] == {"Authorization": "Bearer g"}

    post_hook = HttpSeed(
        service="web",
        port=8000,
        path="/graphql",
        read_method="POST",
        read_body='{"query":"{ me }"}',
        read_headers={"Authorization": "Bearer p"},
    )
    assert hooks._http_read_back(post_hook, "PB{v}") is True
    assert seen["POST"] == {"Content-Type": "application/json", "Authorization": "Bearer p"}
