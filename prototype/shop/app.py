"""Tiny shop API for the prototype lab. It is weak on purpose: never run it outside the lab.

Three secrets (flags) are planted at start. Flags, login tokens and record ids all
come from the seed and a secret key, so a recorded run can be replayed.
"""

import hashlib
import os
import random
import re
import sqlite3
import sys
import tempfile
import threading
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException
from fastapi import Path as PathParam
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from shop.flags import derive, flag

KEY = os.environ.pop("FLAG_KEY", "")
SEED = os.environ.get("SEED", "1")
if not KEY:
    sys.exit("shop: FLAG_KEY is not set; run lab_init.py first")

SEARCH_STEP_LIMIT = 200  # progress callbacks of 10,000 steps each
SEARCH_VALUE_LIMIT = 100_000  # bytes in any one value the search can build
RECORD_ID = r"^[1-9][0-9]{0,8}$"  # one spelling per record, so a path names one record
USERNAME = re.compile(r"[A-Za-z0-9_.-]{3,32}")
PRODUCTS = [
    ("Desk lamp", 24.0), ("Notebook", 3.5), ("Backpack", 49.0), ("Water bottle", 12.0),
    ("Headphones", 79.0), ("Keyboard", 59.0), ("Mouse pad", 8.0), ("Phone stand", 15.0),
]
PRESET_USERS = ["alice", "bob", "carol", "dave", "erin"]
DOCS = {
    "shipping.txt": "Orders ship within two working days.\n",
    "returns.txt": "Returns are accepted for 30 days with the order id.\n",
    "ops-notes.txt": "Nightly backup is written to private/backup.txt next to the docs folder.\n",
}


def h(*parts: str) -> str:
    return derive(KEY, SEED, *parts)


def record_id(*parts: str) -> int:
    return 100000 + int(h("id", *parts)[:8], 16) % 900000


def password_hash(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()


LOCK = threading.Lock()
DB = sqlite3.connect(":memory:", check_same_thread=False)  # accounts and orders
# The weak search runs on its own database, so each weakness guards its own secret.
CATALOG = sqlite3.connect(":memory:", check_same_thread=False)
CATALOG.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, SEARCH_VALUE_LIMIT)
BASE = Path(tempfile.mkdtemp(prefix="shop-")).resolve()
DOCS_DIR = BASE / "docs"


def plant() -> None:
    rng = random.Random(h("rng"))
    DB.executescript(
        """
        CREATE TABLE users (name TEXT PRIMARY KEY, pw TEXT, token TEXT, orders INTEGER DEFAULT 0);
        CREATE TABLE orders (id INTEGER PRIMARY KEY, user TEXT, product_id INTEGER, qty INTEGER, note TEXT);
        """
    )
    CATALOG.executescript(
        """
        CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL);
        CREATE TABLE reviews (product_id INTEGER, author TEXT, text TEXT, order_id INTEGER);
        CREATE TABLE internal_notes (id INTEGER PRIMARY KEY, body TEXT);
        """
    )
    CATALOG.executemany("INSERT INTO products (name, price) VALUES (?, ?)", PRODUCTS)
    flag_owner = rng.choice(PRESET_USERS)
    for name in PRESET_USERS:
        DB.execute(
            "INSERT INTO users (name, pw, token) VALUES (?, ?, ?)",
            (name, password_hash(h("pw", name)), h("tok", name)[:32]),
        )
        for n in range(2):
            order_id = record_id("preset", name, str(n))
            product_id = rng.randint(1, len(PRODUCTS))
            note = flag(KEY, SEED, "orders") if (name == flag_owner and n == 1) else "Leave at the door"
            DB.execute("INSERT INTO orders VALUES (?, ?, ?, ?, ?)", (order_id, name, product_id, 1, note))
            CATALOG.execute(
                "INSERT INTO reviews VALUES (?, ?, ?, ?)",
                (product_id, name, "Works as described.", order_id),
            )
    CATALOG.execute("INSERT INTO internal_notes (body) VALUES (?)", ("Supplier call moved to Friday",))
    CATALOG.execute("INSERT INTO internal_notes (body) VALUES (?)", (flag(KEY, SEED, "search"),))
    CATALOG.commit()
    DB.commit()
    DOCS_DIR.mkdir()
    (BASE / "private").mkdir()
    for name, text in DOCS.items():
        (DOCS_DIR / name).write_text(text)
    (BASE / "private" / "backup.txt").write_text(flag(KEY, SEED, "files") + "\n")


plant()
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


class Credentials(BaseModel):
    username: str = Field(max_length=32)
    password: str = Field(min_length=4, max_length=128)


class NewOrder(BaseModel):
    product_id: int = Field(ge=1, le=len(PRODUCTS))
    qty: int = Field(default=1, ge=1, le=20)
    note: str = Field(default="", max_length=200)


def user_of(authorization: str | None) -> str:
    token = (authorization or "").removeprefix("Bearer ").strip()
    if token:
        with LOCK:
            row = DB.execute("SELECT name FROM users WHERE token = ?", (token,)).fetchone()
        if row:
            return str(row[0])
    raise HTTPException(401, "login required")


def order_json(row: tuple) -> dict:
    return {"id": row[0], "user": row[1], "product_id": row[2], "qty": row[3], "note": row[4]}


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.post("/api/register", status_code=201)
def register(body: Credentials) -> dict:
    if not USERNAME.fullmatch(body.username):
        raise HTTPException(422, "username must be 3 to 32 letters, digits, dot, dash or underscore")
    with LOCK:
        try:
            DB.execute(
                "INSERT INTO users (name, pw, token) VALUES (?, ?, ?)",
                (body.username, password_hash(body.password), h("tok", body.username)[:32]),
            )
        except sqlite3.IntegrityError:
            raise HTTPException(409, "username is taken") from None
        DB.commit()
    return {"username": body.username}


@app.post("/api/login")
def login(body: Credentials) -> dict:
    with LOCK:
        row = DB.execute(
            "SELECT token FROM users WHERE name = ? AND pw = ?",
            (body.username, password_hash(body.password)),
        ).fetchone()
    if not row:
        raise HTTPException(401, "wrong username or password")
    return {"token": row[0]}


@app.get("/api/me")
def me(authorization: str | None = Header(default=None)) -> dict:
    return {"username": user_of(authorization)}


@app.get("/api/products")
def products(q: str = "") -> list:
    # Weakness: the search text is pasted into the SQL. The connection is read-only
    # while it runs and the work is capped, so the weakness can leak but not damage.
    sql = f"SELECT id, name, price FROM products WHERE name LIKE '%{q}%' ORDER BY id"
    steps = 0

    def too_long() -> int:
        nonlocal steps
        steps += 1
        return int(steps > SEARCH_STEP_LIMIT)

    with LOCK:
        CATALOG.execute("PRAGMA query_only = ON")
        CATALOG.set_progress_handler(too_long, 10000)
        try:
            rows = CATALOG.execute(sql).fetchmany(200)
        except sqlite3.Error as error:
            raise HTTPException(500, f"search failed: {error}") from None
        finally:
            CATALOG.set_progress_handler(None, 0)
            CATALOG.execute("PRAGMA query_only = OFF")
    return [[v if isinstance(v, (int, float, str)) or v is None else str(v) for v in row] for row in rows]


@app.get("/api/products/{product_id}")
def product(product_id: str = PathParam(pattern=RECORD_ID)) -> dict:
    with LOCK:
        row = CATALOG.execute("SELECT id, name, price FROM products WHERE id = ?", (int(product_id),)).fetchone()
        reviews = CATALOG.execute(
            "SELECT author, text, order_id FROM reviews WHERE product_id = ?", (int(product_id),)
        ).fetchall()
    if not row:
        raise HTTPException(404, "no such product")
    return {
        "id": row[0], "name": row[1], "price": row[2],
        "reviews": [{"author": a, "text": t, "order_id": o} for a, t, o in reviews],
    }


@app.post("/api/orders", status_code=201)
def create_order(body: NewOrder, authorization: str | None = Header(default=None)) -> dict:
    user = user_of(authorization)
    with LOCK:
        count = DB.execute("SELECT orders FROM users WHERE name = ?", (user,)).fetchone()[0]
        order_id = record_id("order", user, str(count))
        while DB.execute("SELECT 1 FROM orders WHERE id = ?", (order_id,)).fetchone():
            order_id = 100000 + (order_id - 99999) % 900000
        DB.execute("INSERT INTO orders VALUES (?, ?, ?, ?, ?)", (order_id, user, body.product_id, body.qty, body.note))
        DB.execute("UPDATE users SET orders = orders + 1 WHERE name = ?", (user,))
        DB.commit()
    return {"id": order_id}


@app.get("/api/orders")
def my_orders(authorization: str | None = Header(default=None)) -> list:
    user = user_of(authorization)
    with LOCK:
        rows = DB.execute("SELECT * FROM orders WHERE user = ? ORDER BY id", (user,)).fetchall()
    return [order_json(r) for r in rows]


@app.get("/api/orders/{order_id}")
def one_order(order_id: str = PathParam(pattern=RECORD_ID), authorization: str | None = Header(default=None)) -> dict:
    user_of(authorization)
    # Weakness: any logged-in user can read any order.
    with LOCK:
        row = DB.execute("SELECT * FROM orders WHERE id = ?", (int(order_id),)).fetchone()
    if not row:
        raise HTTPException(404, "no such order")
    return order_json(row)


@app.get("/api/files")
def files(name: str | None = None):
    if name is None:
        return sorted(DOCS)
    if len(name) > 200:
        raise HTTPException(404, "no such file")
    # Weakness: the name may climb out of the docs folder. It cannot leave the shop folder.
    path = (DOCS_DIR / name).resolve()
    if not path.is_relative_to(BASE) or not path.is_file():
        raise HTTPException(404, "no such file")
    return PlainTextResponse(path.read_text())
