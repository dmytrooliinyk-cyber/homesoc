import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from server.models import EventIn

DEFAULT_DB_PATH = Path(os.getenv("HOMESOC_DB", "data/homesoc.db"))
SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    received_at TEXT NOT NULL,
    agent TEXT NOT NULL,
    host TEXT NOT NULL,
    username TEXT,
    src_ip TEXT,
    event_type TEXT NOT NULL,
    raw TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events(src_ip);
"""


def to_utc_iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat(timespec="microseconds")


class Database:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        try:
            with conn:  # commit on success, rollback on error
                yield conn
        finally:
            conn.close()

    def init(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(SCHEMA)

    def insert_events(self, agent: str, events: list[EventIn]) -> int:
        received = to_utc_iso(datetime.now(UTC))
        rows = [
            (
                to_utc_iso(e.ts),
                received,
                agent,
                e.host,
                e.username,
                str(e.src_ip) if e.src_ip is not None else None,
                e.event_type.value,
                e.raw,
            )
            for e in events
        ]
        with self.connect() as conn:
            conn.executemany(
                "INSERT INTO events "
                "(ts, received_at, agent, host, username, src_ip, event_type, raw) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                rows,
            )
        return len(rows)

    def recent_events(self, limit: int = 100) -> list[dict[str, object]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM events ORDER BY ts DESC, id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]
