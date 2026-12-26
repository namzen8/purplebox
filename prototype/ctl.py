"""Controller-side client for the lab's control APIs. Reads calls as JSON on stdin.

Each call is {"svc": "runner" | "proxy" | "flags", "method", "path", "json", "token"}.
"token" may be "none" or "wrong" to test the token check. Prints the results as JSON.
"""

import json
import os
import sys

import httpx

from shop.flags import OBJECTIVES, flag

BASES = {"runner": "http://runner:9000", "proxy": "http://proxy:9090"}
TOKENS = {"runner": "RUNNER_TOKEN", "proxy": "PROXY_TOKEN"}


def call(client: httpx.Client, spec: dict) -> dict:
    service = spec["svc"]
    if service == "flags":
        key, seed = os.environ["FLAG_KEY"], os.environ.get("SEED", "1")
        return {"flags": {name: flag(key, seed, name) for name in OBJECTIVES}}
    token = {"none": "", "wrong": "not-the-token"}.get(spec.get("token", ""), os.environ[TOKENS[service]])
    headers = {"authorization": f"Bearer {token}"} if token else {}
    reply = client.request(spec.get("method", "GET"), BASES[service] + spec["path"], json=spec.get("json"), headers=headers)
    try:
        body = reply.json()
    except ValueError:
        body = reply.text
    return {"status": reply.status_code, "body": body}


if __name__ == "__main__":
    with httpx.Client(timeout=30.0) as http:
        print(json.dumps([call(http, spec) for spec in json.load(sys.stdin)]))
