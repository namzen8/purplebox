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
