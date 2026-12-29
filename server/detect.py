from datetime import UTC, datetime
from pathlib import Path

from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection

from server.db import to_utc_iso

RULES_DIR = Path(__file__).parent.parent / "rules"

ALERTS_SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    level TEXT NOT NULL,
    event_id INTEGER NOT NULL REFERENCES events(id),
    UNIQUE (rule_id, event_id)
);
"""

RECENT_ALERTS = """
SELECT alerts.*, ts, agent, host, username, src_ip, event_type, raw
FROM alerts JOIN events ON events.id = alerts.event_id
ORDER BY alerts.id DESC LIMIT ?
"""


def load_rules(rules_dir):
    backend = sqliteBackend(table="events")
    rules = []
    for path in sorted(Path(rules_dir).glob("*.yml")):
        collection = SigmaCollection.from_yaml(path.read_text(encoding="utf-8"))
        for rule in collection.rules:
            if rule.id is None or rule.level is None:
                raise ValueError(f"{path.name}: rule needs id and level")
            query = backend.convert_rule(rule)[0]
            rules.append((str(rule.id), rule.title, str(rule.level), query))
    return rules


class Detector:
    def __init__(self, db, rules_dir=RULES_DIR):
        self.db = db
        self.rules = load_rules(rules_dir)
        self.last_id = 0

    def init(self):
        with self.db.connect() as conn:
            conn.executescript(ALERTS_SCHEMA)
            for *_, query in self.rules:
                conn.execute("EXPLAIN " + query)

    def run(self):
        now = to_utc_iso(datetime.now(UTC))
        found = 0

        with self.db.connect() as conn:
            newest = conn.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0]
            for rule_id, title, level, query in self.rules:
                sql = (
                    "INSERT OR IGNORE INTO alerts (created_at, rule_id, title, level, event_id) "
                    f"SELECT ?, ?, ?, ?, id FROM ({query}) WHERE id > ? AND id <= ?"
                )
                cur = conn.execute(sql, (now, rule_id, title, level, self.last_id, newest))
                found += cur.rowcount

        self.last_id = newest
        return found

    def recent_alerts(self, limit=100):
        with self.db.connect() as conn:
            rows = conn.execute(RECENT_ALERTS, (limit,)).fetchall()
        return [dict(r) for r in rows]