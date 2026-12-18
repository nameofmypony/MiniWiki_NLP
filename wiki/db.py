import os
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path

from argon2 import PasswordHasher

passwords = PasswordHasher()

SCHEMA = """
CREATE TABLE IF NOT EXISTS pages (
    path TEXT PRIMARY KEY NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    tags TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'editor', 'reader'))
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY NOT NULL,
    username TEXT NOT NULL REFERENCES users(username),
    expires INTEGER NOT NULL
);
"""


@contextmanager
def database(path: Path):
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.row_factory = sqlite3.Row
        connection.create_function("casefold", 1, str.casefold, deterministic=True)
        connection.execute("PRAGMA foreign_keys = ON")
        yield connection


def initialize(path: Path, username: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    with database(path) as connection:
        connection.executescript(SCHEMA)
        if connection.execute(
            "SELECT 1 FROM users WHERE role = ?", ("admin",)
        ).fetchone():
            return
        password = os.getenv("MINIWIKI_ADMIN_PASSWORD", "")
        if not 8 <= len(password) <= 128:
            raise RuntimeError("MINIWIKI_ADMIN_PASSWORD must contain 8–128 characters")
        password_hash = passwords.hash(password)
        connection.execute(
            """
            INSERT OR IGNORE INTO users (username, password_hash, role)
            SELECT ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM users WHERE role = ?)
            """,
            (username, password_hash, "admin", "admin"),
        )
