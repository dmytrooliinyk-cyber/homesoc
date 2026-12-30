from datetime import datetime, timedelta

GAP = timedelta(minutes=10)
MIN_FAILURES = 10
MIN_USERS = 5

NEW_SOURCES = """
SELECT DISTINCT agent, src_ip FROM events
WHERE id > ? AND id <= ? AND src_ip IS NOT NULL
AND event_type IN ('auth_failure', 'auth_success')
"""

LOGINS = """
SELECT events.id, ts, event_type, username, alert_id
FROM events LEFT JOIN alert_events ON event_id = events.id
WHERE agent = ? AND src_ip = ? AND event_type IN ('auth_failure', 'auth_success')
ORDER BY ts, events.id
"""


def split_by_gap(rows):
    groups = []
    last = None
    for row in rows:
        ts = datetime.fromisoformat(row["ts"])
        if last is None or ts - last > GAP:
            groups.append([])
        groups[-1].append(row)
        last = ts
    return groups


def check_group(rows):
    failures = []
    logins = []
    users = set()
    for row in rows:
        if row["event_type"] == "auth_failure":
            failures.append(row)
            if row["username"]:
                users.add(row["username"].lower())
        elif len(failures) >= MIN_FAILURES or len(users) >= MIN_USERS:
            logins.append(row)

    if len(failures) < MIN_FAILURES and len(users) < MIN_USERS:
        return None

    title, level = "Brute force", "high"
    if len(users) >= MIN_USERS:
        title = "User enumeration"
    details = f"failed logins: {len(failures)}, usernames: {len(users)}"
    if logins:
        title, level = "Brute force with successful login", "critical"
        details += f", logged in as {logins[0]['username']}"
    return title, level, details, failures + logins


def save_attack(conn, attack, now):
    title, level, details, rows = attack
    alert_id = next((r["alert_id"] for r in rows if r["alert_id"]), None)
    is_new = alert_id is None

    if is_new:
        cur = conn.execute(
            "INSERT INTO alerts (created_at, rule_id, title, level, details, event_id) "
            "VALUES (?, 'attack', ?, ?, ?, ?)",
            (now, title, level, details, rows[0]["id"]),
        )
        alert_id = cur.lastrowid
    else:
        # closed alert opens again if the attack got worse
        conn.execute(
            "UPDATE alerts SET status = CASE WHEN title = ? THEN status ELSE 'new' END, "
            "title = ?, level = ?, details = ? WHERE id = ?",
            (title, title, level, details, alert_id),
        )

    conn.executemany(
        "INSERT OR IGNORE INTO alert_events (event_id, alert_id) VALUES (?, ?)",
        [(r["id"], alert_id) for r in rows],
    )
    return is_new


def find_attacks(conn, last_id, newest, now):
    found = 0
    for agent, ip in conn.execute(NEW_SOURCES, (last_id, newest)).fetchall():
        rows = conn.execute(LOGINS, (agent, ip)).fetchall()
        for group in split_by_gap(rows):
            attack = check_group(group)
            if attack and save_attack(conn, attack, now):
                found += 1
    return found