"""SQLite access shared by the standalone homed test drivers."""

import sqlite3
from pathlib import Path


def open_readonly(path, *, timeout=10.0):
    # Another SQLite version may own the live WAL. Never checkpoint it from
    # Python, or use immutable=1 (which would hide committed WAL updates).
    uri = Path(path).absolute().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=timeout)
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn
