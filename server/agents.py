import hashlib
import secrets
from datetime import UTC, datetime

from server.db import to_utc_iso

AGENTS_SCHEMA = """
CREATE TABLE IF NOT EXISTS agents (
    name TEXT PRIMARY KEY,
    key_hash TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);
"""

def hash_key(key):
    return hashlib.sha256(key.encode()).hexdigest()


class AgentStore:
    def __init__(self, db):
        self.db = db

    def init(self):
        with self.db.connect() as conn:
            conn.executescript(AGENTS_SCHEMA)

    def add(self, name):
        key = secrets.token_urlsafe(32)
        now = to_utc_iso(datetime.now(UTC))

        with self.db.connect() as conn:
            conn.execute("INSERT INTO agents VALUES (?, ?, ?)", (name, hash_key(key), now))
        return key

    def revoke(self, name):
        with self.db.connect() as conn:
            cur = conn.execute("DELETE FROM agents WHERE name = ?", (name,))
            return cur.rowcount > 0

    def name_for_key(self, key):
        sql = "SELECT name FROM agents WHERE key_hash = ?"
        with self.db.connect() as conn:
            row = conn.execute(sql, (hash_key(key),)).fetchone()
        if row:
            return row["name"]
        return None