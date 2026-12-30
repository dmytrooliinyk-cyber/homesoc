from datetime import UTC, datetime, timedelta

import pytest

from server.models import EventIn

START = datetime(2026, 12, 21, 10, tzinfo=UTC)


@pytest.fixture
def add(app):
    count = 0

    def add(kind, minute=0, user="root", ip="192.168.1.50", agent="wsl", times=1):
        nonlocal count
        rows = []
        for _ in range(times):
            count += 1
            ts = START + timedelta(minutes=minute, seconds=count / 10)
            row = {"uid": str(count), "ts": ts, "host": "pc", "username": user, "src_ip": ip}
            rows.append(EventIn(**row, event_type="auth_" + kind, raw="x"))
        app.state.db.insert_events(agent, rows)

    return add


def run(app):
    app.state.detector.run()
    return [a["title"] for a in app.state.detector.recent_alerts()]


def test_brute_force_is_one_alert(app, add):
    add("failure", times=40)
    assert run(app) == ["Brute force"]
    add("failure", minute=5, times=20)
    assert run(app) == ["Brute force"]

    alert = app.state.detector.recent_alerts()[0]
    assert alert["details"] == "failed logins: 60, usernames: 1"
    assert len(app.state.detector.alert_events(alert)) == 60


def test_few_mistakes_are_not_an_attack(app, add):
    add("failure", user="dmytro", times=9)
    add("success", minute=1, user="dmytro")
    assert run(app) == []


def test_slow_failures_are_not_an_attack(app, add):
    for i in range(12):
        add("failure", minute=i * 11)
    assert run(app) == []


def test_login_after_brute_force(app, add):
    add("failure", times=10)
    add("success", minute=2, ip="192.168.1.50")
    # root login has its own Sigma rule, but here it's a part of the attack
    assert run(app) == ["Brute force with successful login"]
    assert app.state.detector.recent_alerts()[0]["level"] == "critical"


def test_user_enumeration(app, add):
    for user in ["admin", "test", "oracle", "git", "backup"]:
        add("failure", user=user)
    assert run(app) == ["User enumeration"]


def test_two_sources_are_two_attacks(app, add):
    add("failure", times=10)
    add("failure", times=10, ip="192.168.1.51")
    add("failure", times=10, agent="windows")
    assert len(run(app)) == 3


def test_attack_next_day_is_new_alert(app, add):
    add("failure", times=10)
    run(app)
    add("failure", minute=24 * 60, times=10)
    assert len(run(app)) == 2

def test_closed_alert_opens_again_after_login(app, add):
    add("failure", times=10)
    run(app)
    alert = app.state.detector.recent_alerts()[0]
    app.state.detector.save_case(alert["id"], "closed", "just a bot")

    add("failure", minute=1)
    run(app)
    assert app.state.detector.get_alert(alert["id"])["status"] == "closed"

    add("success", minute=2)
    run(app)
    alert = app.state.detector.get_alert(alert["id"])
    assert alert["status"] == "new"
    assert alert["comment"] == "just a bot"