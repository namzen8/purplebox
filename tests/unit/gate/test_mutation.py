"""M11.4b: the gate maps a mutated request back to the target's real path before forwarding."""

import httpx
from starlette.testclient import TestClient

from purplebox.gate import control
from purplebox.gate.app import build
from purplebox.targets.mutation import build_mutation


def _recording_client(seen: list[httpx.Request]) -> httpx.AsyncClient:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"ok": True})

    return httpx.AsyncClient(base_url="http://target:8000", transport=httpx.MockTransport(handler))


def test_gate_unmutates_the_path_before_forwarding() -> None:
    m = build_mutation(5, ["/rest/v1/notes"])
    mutated = m.mutate_path("/rest/v1/notes")
    assert mutated != "/rest/v1/notes"  # the client sends the mutated name in a mutated match
    seen: list[httpx.Request] = []
    app = build("http://target:8000", client=_recording_client(seen), mutation=m)
    with TestClient(app) as test:
        assert test.get(mutated + "?select=id").status_code == 200
    assert seen[0].url.path == "/rest/v1/notes"  # the target only ever sees its real path
    assert seen[0].url.query == b"select=id"


def test_gate_without_mutation_forwards_the_path_unchanged() -> None:
    seen: list[httpx.Request] = []
    app = build("http://target:8000", client=_recording_client(seen))
    with TestClient(app) as test:
        test.get("/rest/v1/notes")
    assert seen[0].url.path == "/rest/v1/notes"


def test_mutation_control_endpoint_sets_the_map() -> None:
    captured: dict[str, dict[str, str]] = {}
    capp = control.build(
        "tok",
        reset=lambda seed: None,
        set_mutation=lambda seg, param: captured.update(seg=seg, param=param),
    )
    with TestClient(capp) as test:
        unauthorized = test.post("/mutation", json={"seg_forward": {"notes": "x7"}})
        ok = test.post(
            "/mutation",
            json={"seg_forward": {"notes": "x7"}, "param_forward": {"owner": "p3"}},
            headers={"Authorization": "Bearer tok"},
        )
    assert unauthorized.status_code == 401  # every control call needs the token (safety rule 9)
    assert ok.status_code == 200 and ok.json() == {"segments": 1}
    assert captured == {"seg": {"notes": "x7"}, "param": {"owner": "p3"}}
