import os
import sqlite3
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

DEFAULT_DB_PATH = Path(os.getenv("HOMESOC_DB", "data/homesoc.db"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    uid TEXT NOT NULL,
    ts TEXT NOT NULL,
    received_at TEXT NOT NULL,
    agent TEXT NOT NULL,
    host TEXT NOT NULL,
    username TEXT,
    src_ip TEXT,
    event_type TEXT NOT NULL,
    raw TEXT NOT NULL,
    UNIQUE (agent, uid)
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events(src_ip);
"""

INSERT_EVENT = """
INSERT OR IGNORE INTO events (uid, ts, received_at, agent, host, username, src_ip, event_type, raw)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
"""


def to_utc_iso(dt):
    return dt.astimezone(UTC).isoformat(timespec="microseconds")


class Database:
    def __init__(self, path):
        self.path = Path(path)

    @contextmanager
    def connect(self):
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def init(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(SCHEMA)

    def insert_events(self, agent, events):
        received = to_utc_iso(datetime.now(UTC))
        rows = []
        for e in events:
            ip = str(e.src_ip) if e.src_ip else None
            ts = to_utc_iso(e.ts)
            rows.append((e.uid, ts, received, agent, e.host, e.username, ip, e.event_type, e.raw))

        with self.connect() as conn:
            cur = conn.executemany(INSERT_EVENT, rows)
            return cur.rowcount

    def recent_events(self, limit=100):
        sql = "SELECT * FROM events ORDER BY ts DESC, id DESC LIMIT ?"
        with self.connect() as conn:
            rows = conn.execute(sql, (limit,)).fetchall()
        return [dict(r) for r in rows]

    def search_events(self, search):
        where = []
        params = []

        if search.since:
            where.append("ts >= ?")
            params.append(to_utc_iso(search.since))
        if search.until:
            where.append("ts < ?")
            params.append(to_utc_iso(search.until))
        if search.host:
            where.append("host = ? COLLATE NOCASE")
            params.append(search.host)
        if search.user:
            where.append("username = ? COLLATE NOCASE")
            params.append(search.user)
        if search.ip:
            where.append("src_ip = ?")
            params.append(str(search.ip))
        if search.event_type:
            where.append("event_type = ?")
            params.append(search.event_type)

        sql = "FROM events"
        if where:
            sql += " WHERE " + " AND ".join(where)
        page = " ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?"

        with self.connect() as conn:
            total = conn.execute("SELECT COUNT(*) " + sql, params).fetchone()[0]
            rows = conn.execute("SELECT * " + sql + page, [*params, search.limit, search.offset])
            return total, [dict(r) for r in rows]