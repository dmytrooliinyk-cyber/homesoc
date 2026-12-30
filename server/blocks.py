from datetime import UTC, datetime
from ipaddress import ip_address, ip_network
from pathlib import Path

from server.db import to_utc_iso

WHITELIST = Path(__file__).parent.parent / "whitelist.txt"

BLOCKS_SCHEMA = """
CREATE TABLE IF NOT EXISTS blocks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    agent TEXT NOT NULL,
    ip TEXT NOT NULL,
    wanted INTEGER NOT NULL DEFAULT 1,
    applied INTEGER NOT NULL DEFAULT 0,
    UNIQUE (agent, ip)
);
"""


def is_whitelisted(ip, path=WHITELIST):
    for line in path.read_text().splitlines():
        line = line.split("#")[0].strip()
        if line and ip_address(ip) in ip_network(line):
            return True
    return False


class BlockStore:
    def __init__(self, db):
        self.db = db

    def init(self):
        with self.db.connect() as conn:
            conn.executescript(BLOCKS_SCHEMA)

    def add(self, agent, ip):
        ip = ip.split("%")[0]
        if is_whitelisted(ip):
            return False
        now = to_utc_iso(datetime.now(UTC))
        with self.db.connect() as conn:
            conn.execute(
                "INSERT INTO blocks (created_at, agent, ip) VALUES (?, ?, ?) "
                "ON CONFLICT (agent, ip) DO UPDATE SET wanted = 1",
                (now, agent, ip),
            )
        return True

    def remove(self, block_id):
        with self.db.connect() as conn:
            conn.execute("UPDATE blocks SET wanted = 0 WHERE id = ?", (block_id,))
            conn.execute("DELETE FROM blocks WHERE wanted = 0 AND applied = 0")

    def wanted(self, agent):
        sql = "SELECT ip FROM blocks WHERE agent = ? AND wanted = 1 ORDER BY ip"
        with self.db.connect() as conn:
            return [r["ip"] for r in conn.execute(sql, (agent,))]

    def set_applied(self, agent, ips):
        with self.db.connect() as conn:
            conn.execute("UPDATE blocks SET applied = 0 WHERE agent = ?", (agent,))
            conn.executemany(
                "UPDATE blocks SET applied = 1 WHERE agent = ? AND ip = ?",
                [(agent, ip) for ip in ips],
            )
            conn.execute("DELETE FROM blocks WHERE wanted = 0 AND applied = 0")

    def all(self):
        with self.db.connect() as conn:
            return [dict(r) for r in conn.execute("SELECT * FROM blocks ORDER BY id DESC")]