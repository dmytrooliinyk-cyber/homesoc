from datetime import UTC, datetime
from pathlib import Path
from threading import Lock

from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection

from server.attacks import find_attacks
from server.db import to_utc_iso

RULES_DIR = Path(__file__).parent.parent / "rules"

ALERTS_SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    level TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'new',
    comment TEXT NOT NULL DEFAULT '',
    event_id INTEGER NOT NULL REFERENCES events(id),
    UNIQUE (rule_id, event_id)
);
CREATE TABLE IF NOT EXISTS alert_events (
    event_id INTEGER PRIMARY KEY REFERENCES events(id),
    alert_id INTEGER NOT NULL REFERENCES alerts(id)
);
CREATE INDEX IF NOT EXISTS idx_alert_events ON alert_events(alert_id);
"""

ALERTS = """
SELECT alerts.*, ts, agent, host, username, src_ip, event_type, raw
FROM alerts JOIN events ON events.id = alerts.event_id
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
        self.lock = Lock()

    def init(self):
        with self.db.connect() as conn:
            conn.executescript(ALERTS_SCHEMA)
            for *_, query in self.rules:
                conn.execute("EXPLAIN " + query)

    def run(self):
        with self.lock:
            return self.check_new()

    def check_new(self):
        now = to_utc_iso(datetime.now(UTC))

        with self.db.connect() as conn:
            newest = conn.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0]
            found = find_attacks(conn, self.last_id, newest, now)

            for rule_id, title, level, query in self.rules:
                sql = (
                    "INSERT OR IGNORE INTO alerts (created_at, rule_id, title, level, event_id) "
                    f"SELECT ?, ?, ?, ?, id FROM ({query}) WHERE id > ? AND id <= ? "
                    "AND id NOT IN (SELECT event_id FROM alert_events)"
                )
                cur = conn.execute(sql, (now, rule_id, title, level, self.last_id, newest))
                found += cur.rowcount

        self.last_id = newest
        return found

    def recent_alerts(self, limit=100, only_open=False):
        sql = ALERTS
        if only_open:
            sql += "WHERE status IN ('new', 'investigating') "
        with self.db.connect() as conn:
            rows = conn.execute(sql + "ORDER BY alerts.id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def alerts_from(self, agent):
        sql = ALERTS + "WHERE agent = ? ORDER BY alerts.id DESC LIMIT 100"
        with self.db.connect() as conn:
            return [dict(r) for r in conn.execute(sql, (agent,))]

    def get_alert(self, alert_id):
        with self.db.connect() as conn:
            row = conn.execute(ALERTS + "WHERE alerts.id = ?", (alert_id,)).fetchone()
        return dict(row) if row else None

    def alert_events(self, alert, limit=100):
        sql = (
            "SELECT * FROM events WHERE id = ? "
            "OR id IN (SELECT event_id FROM alert_events WHERE alert_id = ?) "
            "ORDER BY ts DESC, id DESC LIMIT ?"
        )
        with self.db.connect() as conn:
            rows = conn.execute(sql, (alert["event_id"], alert["id"], limit)).fetchall()
        return [dict(r) for r in rows]

    def save_case(self, alert_id, status, comment):
        with self.db.connect() as conn:
            conn.execute(
                "UPDATE alerts SET status = ?, comment = ? WHERE id = ?",
                (status, comment, alert_id),
            )