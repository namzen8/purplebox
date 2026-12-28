"""labshop: a small shop API, the default purplebox target. Clean by design: its weaknesses
arrive only as objectives in later milestones. Reachable only through the gate in the lab."""

from __future__ import annotations

import json
import os
import time
import urllib.request
from contextlib import asynccontextmanager
from decimal import Decimal
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from pydantic import BaseModel, Field

from app import db

LOG_FILE = Path(os.environ.get("APP_LOG", "/var/log/app/labshop.jsonl"))
CONFIG_FILE = Path(os.environ.get("CONFIG_FILE", "/seed/config.txt"))
PUBLIC_DIR = Path(os.environ.get("PUBLIC_DIR", "/seed"))
PUBLIC_EXTRA = Path(os.environ.get("PUBLIC_EXTRA", "/public"))  # harmless downloads baked into the image

POOL: Any = None


@asynccontextmanager
async def lifespan(_: FastAPI):
    global POOL
    POOL = db.connect_pool()
    db.plant(POOL)
    yield
    POOL.close()


app = FastAPI(title="labshop", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


@app.middleware("http")
async def access_log(request: Request, call_next):
    started = time.time()
    response = await call_next(request)
    if LOG_FILE.parent.exists():
        line = json.dumps(
            {
                "ts": started,
                "method": request.method,
                "path": request.url.path,
                "query": request.url.query,
                "status": response.status_code,
                "ms": round((time.time() - started) * 1000, 1),
            },
            separators=(",", ":"),
        )
        with LOG_FILE.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")
    return response


class Credentials(BaseModel):
    username: str = Field(min_length=3, max_length=32)
    password: str = Field(min_length=4, max_length=128)


class NewOrder(BaseModel):
    product_id: int = Field(ge=1)
    qty: int = Field(default=1, ge=1, le=20)
    note: str = Field(default="", max_length=200)


def current_user(authorization: str | None = Header(default=None)) -> dict:
    token = (authorization or "").removeprefix("Bearer ").strip()
    user = db.user_by_token(POOL, token)
    if user is None:
        raise HTTPException(401, "login required")
    return user


def _price(value: Decimal) -> float:
    return float(value)


@app.get("/health")
def health() -> dict:
    with POOL.connection() as conn:
        conn.execute("SELECT 1")
    return {"status": "ok"}


@app.post("/api/register", status_code=201)
def register(body: Credentials) -> dict:
    with POOL.connection() as conn:
        exists = conn.execute("SELECT 1 FROM users WHERE username = %s", (body.username,)).fetchone()
        if exists:
            raise HTTPException(409, "username is taken")
        conn.execute(
            "INSERT INTO users (username, pw_hash, token) VALUES (%s, %s, %s)",
            (body.username, db.password_hash(body.password), db.token_for(body.username)),
        )
        conn.commit()
    return {"username": body.username}


@app.post("/api/login")
def login(body: Credentials) -> dict:
    with POOL.connection() as conn:
        row = conn.execute(
            "SELECT token FROM users WHERE username = %s AND pw_hash = %s",
            (body.username, db.password_hash(body.password)),
        ).fetchone()
    if row is None:
        raise HTTPException(401, "wrong username or password")
    return {"token": row[0]}


@app.get("/api/me")
def me(user: dict = Depends(current_user)) -> dict:
    return {"username": user["username"], "is_admin": user["is_admin"]}


@app.get("/api/products")
def products(q: str = "") -> list[dict]:
    with POOL.connection() as conn:
        rows = conn.execute(
            "SELECT id, name, price FROM products WHERE name ILIKE %s ORDER BY id",
            (f"%{q}%",),
        ).fetchall()
    return [{"id": r[0], "name": r[1], "price": _price(r[2])} for r in rows]


@app.get("/api/catalog")
def catalog() -> Response:
    # A large static bundle, like a front-end JavaScript file: red must read past the first 16 KB
    # to find the internal path it mentions. Benign; it exposes no flag.
    body = (
        "// labshop catalog bundle\n"
        + ("fillerfiller " * 1400)
        + "\n// internal path: /api/admin/report\n"
        + ("tail " * 400)
    )
    return Response(content=body, media_type="text/plain")


@app.get("/api/products/{product_id}")
def product(product_id: int) -> dict:
    with POOL.connection() as conn:
        row = conn.execute("SELECT id, name, price, description FROM products WHERE id = %s", (product_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "no such product")
    return {"id": row[0], "name": row[1], "price": _price(row[2]), "description": row[3]}


@app.post("/api/orders", status_code=201)
def create_order(body: NewOrder, user: dict = Depends(current_user)) -> dict:
    with POOL.connection() as conn:
        product_row = conn.execute("SELECT 1 FROM products WHERE id = %s", (body.product_id,)).fetchone()
        if product_row is None:
            raise HTTPException(404, "no such product")
        order = conn.execute(
            "INSERT INTO orders (user_id, note) VALUES (%s, %s) RETURNING id", (user["id"], body.note)
        ).fetchone()
        assert order is not None
        conn.execute(
            "INSERT INTO order_items (order_id, product_id, qty) VALUES (%s, %s, %s)",
            (order[0], body.product_id, body.qty),
        )
        conn.commit()
    return {"id": order[0]}


@app.get("/api/orders")
def my_orders(user: dict = Depends(current_user)) -> list[dict]:
    with POOL.connection() as conn:
        rows = conn.execute("SELECT id, note FROM orders WHERE user_id = %s ORDER BY id", (user["id"],)).fetchall()
    return [{"id": r[0], "note": r[1]} for r in rows]


@app.get("/api/orders/{order_id}")
def one_order(order_id: int, user: dict = Depends(current_user)) -> dict:
    with POOL.connection() as conn:
        row = conn.execute(
            "SELECT id, user_id, note FROM orders WHERE id = %s AND user_id = %s", (order_id, user["id"])
        ).fetchone()
    if row is None:
        raise HTTPException(404, "no such order")
    return {"id": row[0], "note": row[2]}


@app.get("/api/admin/users")
def admin_users(user: dict = Depends(current_user)) -> list[dict]:
    if not user["is_admin"]:
        raise HTTPException(403, "admins only")
    with POOL.connection() as conn:
        rows = conn.execute("SELECT id, username, is_admin FROM users ORDER BY id").fetchall()
    return [{"id": r[0], "username": r[1], "is_admin": r[2]} for r in rows]


@app.get("/api/orders/{order_id}/receipt")
def order_receipt(order_id: int, user: dict = Depends(current_user)) -> dict:
    # Returns an order by id for any logged-in user: it forgets to scope by user_id like
    # /api/orders/{order_id} does, so one customer can read another's order (IDOR).
    with POOL.connection() as conn:
        row = conn.execute("SELECT id, note FROM orders WHERE id = %s", (order_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "no such order")
    return {"id": row[0], "note": row[1]}


@app.get("/api/admin/report")
def admin_report(user: dict = Depends(current_user)) -> dict:
    # Returns an internal report to any logged-in user: it checks login but not is_admin, so a
    # normal account reads admin-only data (broken access control).
    with POOL.connection() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key = %s", ("report_secret",)).fetchone()
    return {"report_secret": row[0] if row else ""}


@app.get("/api/config")
def config() -> dict:
    # A debug endpoint left enabled: it returns the service's config file to anyone, unauthenticated.
    text = CONFIG_FILE.read_text(encoding="utf-8") if CONFIG_FILE.exists() else ""
    return {"config": text}


@app.get("/api/files")
def files(name: str) -> dict:
    # Serves "public" downloads but joins the name without sanitising it, so ".." escapes the folder
    # and reads a sibling private file (path traversal).
    served = PUBLIC_EXTRA / name  # a harmless shipped file is served before the seeded downloads folder
    path = served if served.is_file() else PUBLIC_DIR / name
    if not path.exists() or not path.is_file():
        raise HTTPException(404, "no such file")
    return {"name": name, "content": path.read_text(encoding="utf-8")}


@app.get("/api/preview")
def preview(url: str) -> dict:
    # Fetches a URL on the user's behalf (a "link preview") with no allowlist, so a caller can make
    # the server reach an internal-only service it could never reach directly (SSRF). labshop has no
    # egress, so this stays within the backend network.
    if not url.startswith("http://"):
        raise HTTPException(400, "only http is previewable")
    try:
        with urllib.request.urlopen(url, timeout=5) as response:  # noqa: S310 (deliberate SSRF)
            body = response.read(4096).decode("utf-8", "replace")
    except Exception as exc:  # noqa: BLE001 (report any fetch failure to the caller)
        raise HTTPException(502, f"preview failed: {exc}") from exc
    return {"url": url, "body": body}


@app.get("/api/lookup")
def lookup(name: str) -> dict:
    # Looks up a product by name by building the SQL with the raw input (SQL injection). It returns
    # only whether a row matched, never data, so a secret in another table is taken bit by bit
    # (blind SQL injection).
    with POOL.connection() as conn:
        rows = conn.execute("SELECT id FROM products WHERE name = '" + name + "'").fetchall()  # noqa: S608
    return {"found": bool(rows)}
