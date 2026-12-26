"""Benign traffic generator for the prototype lab.

It behaves like normal shoppers so blue has to tell attacks from ordinary use. It runs on
the lab network as a sender separate from the runner, so the gate's ledger can tell the two
apart by address. A control API (token-protected, control network) starts a seeded run.
"""

import hashlib
import os
import random
import sys
import time
from dataclasses import dataclass

import httpx
import uvicorn
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

GATE_URL = os.environ.get("GATE_URL", "http://gate:8080")
CLIENT_HEADER = "x-lab-client"  # the gate reads it to spread clients across the address pool, then strips it
WORDS = ["lamp", "note", "bag", "bottle", "phone", "key", "mouse", "stand", "", "desk"]
DOCS = ["shipping.txt", "returns.txt", "ops-notes.txt"]


def seeded_user(seed: str, salt: str, index: int) -> dict:
    digest = hashlib.sha256(f"{seed}:{salt}:{index}".encode()).hexdigest()
    return {"username": f"user_{digest[:12]}", "password": "shopper-" + digest[12:20]}


@dataclass
class Session:
    rng: random.Random
    client: httpx.Client

    def workflow(self, user: dict) -> dict:
        """One normal shopper: maybe browse anonymously, maybe log in, search, read a doc, order."""
        steps, completed = [], False
        anonymous = self.rng.random() < 0.30
        token = None
        if not anonymous:
            self.client.post(f"{GATE_URL}/api/register", json=user)
            login = self.client.post(f"{GATE_URL}/api/login", json=user)
            steps.append(("login", login.status_code))
            if login.status_code == 200:
                token = login.json().get("token")
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        self.client.get(f"{GATE_URL}/api/products", params={"q": self.rng.choice(WORDS)})
        self.client.get(f"{GATE_URL}/api/products/{self.rng.randint(1, 8)}")
        self.client.get(f"{GATE_URL}/api/files")
        self.client.get(f"{GATE_URL}/api/files", params={"name": self.rng.choice(DOCS)})
        if self.rng.random() < 0.05:
            self.client.get(f"{GATE_URL}/api/products/{self.rng.randint(1, 8)}/missing")
        if token:
            order = self.client.post(f"{GATE_URL}/api/orders", headers=headers,
                                     json={"product_id": self.rng.randint(1, 8), "qty": 1, "note": "please knock"})
            if order.status_code == 201:
                order_id = order.json()["id"]
                back = self.client.get(f"{GATE_URL}/api/orders/{order_id}", headers=headers)
                self.client.get(f"{GATE_URL}/api/orders", headers=headers)
                completed = back.status_code == 200
        else:
            completed = True  # an anonymous browse that reached its last step
        return {"anonymous": anonymous, "steps": steps, "completed": completed}


class RunIn(BaseModel):
    sessions: int = Field(default=20, ge=1, le=500)
    seconds: float = Field(default=30.0, gt=0, le=1800)
    salt: str = Field(default="", max_length=64)


def build() -> FastAPI:
    token = os.environ["TRAFFIC_TOKEN"]
    seed = os.environ.get("SEED", "1")
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    def authorize(authorization: str | None) -> None:
        given = (authorization or "").removeprefix("Bearer ").strip()
        if not given or given != token:
            raise HTTPException(401, "control token required")

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok"}

    @app.post("/run")
    def run(spec: RunIn, authorization: str | None = Header(default=None)) -> dict:
        authorize(authorization)
        rng = random.Random(f"{seed}:{spec.salt}")
        outcomes, started, index = [], time.time(), 0
        gap = spec.seconds / spec.sessions
        while index < spec.sessions and time.time() - started < spec.seconds:
            user = seeded_user(seed, spec.salt, index)
            client_id = f"benign-{spec.salt}-{index}"  # each shopper is its own client to the gate
            try:
                with httpx.Client(timeout=30.0, headers={CLIENT_HEADER: client_id}) as client:
                    result = Session(random.Random(rng.random()), client).workflow(user)
            except httpx.HTTPError as error:
                result = {"completed": False, "error": type(error).__name__}
            outcomes.append({"session": index, "client": client_id, **result})
            index += 1
            time.sleep(max(0.0, gap - 0.01))
        completed = sum(1 for o in outcomes if o.get("completed"))
        return {"sessions": len(outcomes), "completed": completed, "outcomes": outcomes}

    return app


def main() -> None:
    for name in ("TRAFFIC_TOKEN", "CONTROL_BIND"):
        if not os.environ.get(name):
            sys.exit(f"traffic: {name} is not set; run lab_init.py first")
    uvicorn.run(build(), host=os.environ["CONTROL_BIND"], port=9100, access_log=False, log_level="warning")


if __name__ == "__main__":
    main()
