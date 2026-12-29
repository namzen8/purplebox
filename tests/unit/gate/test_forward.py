"""The gate forwards to the configured target regardless of the client's Host header."""

import httpx
from starlette.testclient import TestClient

from purplebox.gate.app import build, forwarded_headers


def _recording_client(seen: list[httpx.Request]) -> httpx.AsyncClient:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"ok": True})

    return httpx.AsyncClient(base_url="http://target:8000", transport=httpx.MockTransport(handler))


def test_a_request_with_a_foreign_host_still_goes_to_the_target():
    seen: list[httpx.Request] = []
    app = build("http://target:8000", client=_recording_client(seen))
    with TestClient(app) as test:
        response = test.get("/api/products?q=lamp", headers={"Host": "example.com"})
    assert response.status_code == 200
    assert len(seen) == 1
    assert seen[0].url.host == "target" and seen[0].url.port == 8000
    assert seen[0].url.path == "/api/products" and seen[0].url.query == b"q=lamp"


def test_health_is_served_locally():
    app = build("http://target:8000", client=_recording_client([]))
    with TestClient(app) as test:
        assert test.get("/health").json() == {"status": "ok"}


def test_forwarded_headers_drop_host_and_hop_by_hop():
    kept = forwarded_headers(
        {
            "Host": "x",
            "Connection": "keep-alive",
            "X-Pbx-Client": "runner",
            "Authorization": "Bearer t",
            "Accept": "*/*",
        }
    )
    assert kept == {"Authorization": "Bearer t", "Accept": "*/*"}  # the internal client header never reaches the target


def test_no_query_means_no_trailing_question_mark():
    seen: list[httpx.Request] = []
    app = build("http://target:8000", client=_recording_client(seen))
    with TestClient(app) as test:
        assert test.get("/ls").status_code == 200
    assert seen[0].url.query == b"" and str(seen[0].url).endswith("/ls")  # no bare "?" for an own app


def test_a_double_slash_path_gets_a_clean_400_not_a_crash():
    # A probing red can send a path starting with "//"; httpx reads that as a host and raises
    # InvalidURL when the gate builds the upstream URL. The gate must answer 400, never an unhandled
    # 500 that could crash or stall forwarding (robustness; a real DeepSeek red hit this live).
    seen: list[httpx.Request] = []
    app = build("http://target:8000", client=_recording_client(seen))
    with TestClient(app) as test:
        response = test.get("http://testserver//api/products")
    assert response.status_code == 400
    assert response.json() == {"error": "malformed path"}
    assert seen == []  # the malformed path never reached the target


def test_gate_strips_content_encoding_after_decompressing():
    # A compressing target (e.g. Juice Shop) returns a gzip body with Content-Encoding: gzip. httpx on
    # the gate's upstream client decompresses reply.content, so the gate must not forward the now-stale
    # Content-Encoding header, or the client's httpx fails to decompress plaintext ("incorrect header check").
    import gzip

    payload = b'{"flag":"PB{compressed}"}'

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Content-Encoding": "gzip"}, content=gzip.compress(payload))

    client = httpx.AsyncClient(base_url="http://target:8000", transport=httpx.MockTransport(handler))
    app = build("http://target:8000", client=client)
    with TestClient(app) as test:
        response = test.get("/rest/products/search?q=x")
    assert response.status_code == 200
    assert "content-encoding" not in {k.lower() for k in response.headers}
    assert response.content == payload  # readable plaintext, decompressed once by the gate
