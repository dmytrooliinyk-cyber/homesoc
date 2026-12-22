import pytest
from pydantic import ValidationError

from server.db import Database
from server.models import EventIn

RAW = "Dec 21 10:15:02 wsl sshd[1234]: Failed password for root from 203.0.113.7 port 51122 ssh2"


def make_event(**overrides: object) -> EventIn:
    data = {
        "uid": "1",
        "ts": "2026-12-21T10:15:02+01:00",
        "host": "wsl-ubuntu",
        "username": "root",
        "src_ip": "203.0.113.7",
        "event_type": "auth_failure",
        "raw": RAW,
    }
    data.update(overrides)
    return EventIn.model_validate(data)


@pytest.fixture
def db(tmp_path):
    database = Database(tmp_path / "test.db")
    database.init()
    return database


def test_insert_and_read_back(db):
    assert db.insert_events("agent1", [make_event()]) == 1

    event = db.recent_events()[0]
    assert event["agent"] == "agent1"
    assert event["src_ip"] == "203.0.113.7"
    assert event["event_type"] == "auth_failure"
    assert event["raw"] == RAW


def test_timestamp_stored_in_utc(db):
    db.insert_events("agent1", [make_event()])
    assert db.recent_events()[0]["ts"] == "2026-12-21T09:15:02.000000+00:00"

def test_same_event_is_saved_once(db):
    db.insert_events("agent1", [make_event()])
    assert db.insert_events("agent1", [make_event(), make_event(uid="2")]) == 1
    assert len(db.recent_events()) == 2

def test_ipv4_inside_ipv6(db):
    db.insert_events("agent1", [make_event(src_ip="::ffff:203.0.113.7")])
    assert db.recent_events()[0]["src_ip"] == "203.0.113.7"


def test_init_twice_is_safe(db):
    db.init()


@pytest.mark.parametrize(
    "field, value",
    [
        ("ts", "2026-12-21T10:15:02"),  # no timezone
        ("ts", "0001-01-01T00:00:00+05:00"),
        ("src_ip", "999.1.1.1"),
        ("event_type", "hacking"),
        ("host", ""),
        ("raw", ""),
    ],
)
def test_bad_event_rejected(field, value):
    with pytest.raises(ValidationError):
        make_event(**{field: value})


def test_unknown_field_rejected():
    with pytest.raises(ValidationError):
        make_event(is_admin=True)
