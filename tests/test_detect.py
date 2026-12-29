import time

import pytest
from fastapi.testclient import TestClient

from server.detect import Detector
from server.models import EventIn

ADMINS = "<Data Name='TargetSid'>S-1-5-32-544</Data>"
USERS = "<Data Name='TargetSid'>S-1-5-32-545</Data>"
SHADOW = "dmytro : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow"

BAD_FIELD = """
title: Typo in field name
id: 0b0f1d52-1a55-4c0f-9d53-0f6f5b1c7a10
logsource:
    product: homesoc
detection:
    selection:
        usrname: root
    condition: selection
level: low
"""


def add(app, uid="1", event_type="other", username="dmytro", src_ip=None, raw="x"):
    event = EventIn(
        uid=uid,
        ts="2026-12-21T10:00:00Z",
        host="test",
        username=username,
        src_ip=src_ip,
        event_type=event_type,
        raw=raw,
    )
    app.state.db.insert_events("test-agent", [event])


def titles(app):
    app.state.detector.run()
    return [a["title"] for a in app.state.detector.recent_alerts()]


@pytest.mark.parametrize(
    "event, title",
    [
        ({"event_type": "user_created"}, "New local user"),
        ({"event_type": "group_member_added", "raw": ADMINS}, "User added to Administrators"),
        (
            {"event_type": "auth_success", "username": "root", "src_ip": "192.168.1.5"},
            "Root login over SSH",
        ),
        ({"event_type": "auth_success", "src_ip": "203.0.113.7"}, "Login from a public IP"),
        ({"event_type": "auth_success", "src_ip": "2001:db8::1"}, "Login from a public IP"),
        ({"event_type": "sudo", "raw": SHADOW}, "Password hashes opened with sudo"),
    ],
)
def test_rule_finds_attack(app, event, title):
    add(app, **event)
    assert titles(app) == [title]


@pytest.mark.parametrize(
    "event",
    [
        {"event_type": "group_member_added", "raw": USERS},
        {"event_type": "auth_failure", "username": "root", "src_ip": "203.0.113.7"},
        {"event_type": "auth_success"},
        {"event_type": "auth_success", "src_ip": "192.168.1.5"},
        {"event_type": "auth_success", "src_ip": "172.29.32.1"},
        {"event_type": "auth_success", "src_ip": "::1"},
        {"event_type": "auth_success", "src_ip": "fe80::1"},
        {"event_type": "sudo", "raw": "COMMAND=/usr/bin/ls"},
    ],
)
def test_normal_event_gives_no_alert(app, event):
    add(app, **event)
    assert titles(app) == []


def test_same_event_gives_one_alert(app):
    add(app, event_type="user_created")
    assert app.state.detector.run() == 1
    assert app.state.detector.run() == 0

    after_restart = Detector(app.state.db)
    assert after_restart.run() == 0


def test_only_new_events_are_checked(app):
    add(app, uid="1", event_type="user_created")
    app.state.detector.run()
    add(app, uid="2", event_type="user_created")
    assert app.state.detector.run() == 1


def test_typo_in_rule_stops_the_server(app, tmp_path):
    (tmp_path / "bad.yml").write_text(BAD_FIELD)
    with pytest.raises(Exception, match="usrname"):
        Detector(app.state.db, tmp_path).init()



def test_server_checks_events_in_background(app):
    add(app, event_type="user_created")
    with TestClient(app):
        for _ in range(50):
            if app.state.detector.recent_alerts():
                break
            time.sleep(0.1)
    assert len(app.state.detector.recent_alerts()) == 1


def test_alerts_api(client, app, monkeypatch):
    monkeypatch.setenv("HOMESOC_PASSWORD", "test-password")
    add(app, event_type="user_created")
    app.state.detector.run()

    assert client.get("/api/alerts").status_code == 401
    alert = client.get("/api/alerts", auth=("admin", "test-password")).json()["alerts"][0]
    assert alert["title"] == "New local user"
    assert alert["level"] == "medium"
    assert alert["username"] == "dmytro"