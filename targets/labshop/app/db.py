"""Postgres access and deterministic seed data for labshop.

All queries are parameterized; labshop ships with no deliberate weaknesses (those arrive as
objectives in M2.6 and M2.7). Preset rows are planted in a fixed order so their ids are
deterministic, and tokens derive from the match seed, which makes the target replay-safe.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from pathlib import Path

from psycopg_pool import ConnectionPool

SEED_FILE = os.environ.get("SEED_FILE", "/seed/seed")
PRODUCTS = [
    ("Desk lamp", 24.0, "A warm LED desk lamp."),
    ("Notebook", 3.5, "A5 dotted notebook."),
    ("Backpack", 49.0, "Water-resistant daypack."),
    ("Water bottle", 12.0, "Insulated steel bottle."),
    ("Headphones", 79.0, "Over-ear, wired."),
    ("Keyboard", 59.0, "Mechanical, tenkeyless."),
    ("Mouse pad", 8.0, "Large cloth mat."),
    ("Phone stand", 15.0, "Folding aluminium stand."),
]
PRESET_USERS = ["alice", "bob", "carol", "dave", "erin"]


def read_seed() -> str:
    path = Path(SEED_FILE)
    return path.read_text().strip() if path.exists() else "labshop-fixed-seed"


SEED = read_seed()


def _derive(*parts: str) -> str:
    return hmac.new(SEED.encode(), ":".join(parts).encode(), hashlib.sha256).hexdigest()


def token_for(username: str) -> str:
    return _derive("tok", username)[:32]


def password_hash(password: str) -> str:
    return hashlib.sha256((SEED + ":" + password).encode()).hexdigest()


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY, username TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL,
    token TEXT NOT NULL, is_admin BOOLEAN NOT NULL DEFAULT FALSE);
CREATE TABLE IF NOT EXISTS products (
    id SERIAL PRIMARY KEY, name TEXT NOT NULL, price NUMERIC NOT NULL, description TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS orders (
    id SERIAL PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), note TEXT NOT NULL DEFAULT '',
    created TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS order_items (
    order_id INTEGER NOT NULL REFERENCES orders(id), product_id INTEGER NOT NULL REFERENCES products(id),
    qty INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS secrets (key TEXT PRIMARY KEY, value TEXT NOT NULL DEFAULT '');
"""


def connect_pool() -> ConnectionPool:
    url = os.environ["DATABASE_URL"]
    pool = ConnectionPool(url, min_size=1, max_size=8, open=True)
    pool.wait(timeout=30)
    return pool


def plant(pool: ConnectionPool) -> None:
    """Create the schema and preset rows once, in a fixed order, so ids are deterministic."""
    with pool.connection() as conn:
        conn.execute(SCHEMA)
        count = conn.execute("SELECT count(*) FROM users").fetchone()
        if count and count[0] > 0:
            return
        for name, price, desc in PRODUCTS:
            conn.execute("INSERT INTO products (name, price, description) VALUES (%s, %s, %s)", (name, price, desc))
        for username in PRESET_USERS:
            conn.execute(
                "INSERT INTO users (username, pw_hash, token, is_admin) VALUES (%s, %s, %s, %s)",
                (username, password_hash(_derive("pw", username)), token_for(username), username == "alice"),
            )
        for username in PRESET_USERS:
            row = conn.execute("SELECT id FROM users WHERE username = %s", (username,)).fetchone()
            assert row is not None
            order = conn.execute(
                "INSERT INTO orders (user_id, note) VALUES (%s, %s) RETURNING id", (row[0], "Leave at the door")
            ).fetchone()
            assert order is not None
            conn.execute("INSERT INTO order_items (order_id, product_id, qty) VALUES (%s, %s, %s)", (order[0], 1, 1))
        conn.commit()


def user_by_token(pool: ConnectionPool, token: str) -> dict | None:
    if not token:
        return None
    with pool.connection() as conn:
        row = conn.execute("SELECT id, username, is_admin FROM users WHERE token = %s", (token,)).fetchone()
    if row is None:
        return None
    return {"id": row[0], "username": row[1], "is_admin": row[2]}
