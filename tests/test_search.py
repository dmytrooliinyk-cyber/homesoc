import pytest

from server.models import EventIn

LOGIN = ("admin", "test-password")

EVENTS = [
    ("1", "2026-12-21T10:00:00Z", "wsl-ubuntu", "root", "203.0.113.7", "auth_failure"),
    ("2", "2026-12-21T11:00:00Z", "wsl-ubuntu", "dmytro", "203.0.113.7", "auth_success"),
    ("3", "2026-12-21T12:00:00Z", "DESKTOP", "Dmytro", "198.51.100.4", "auth_success"),
    ("4", "2026-12-21T13:00:00Z", "DESKTOP", None, None, "other"),
]


@pytest.fixture(autouse=True)
def events(app, monkeypatch):
    monkeypatch.setenv("HOMESOC_PASSWORD", "test-password")
    rows = []
    for uid, ts, host, user, ip, kind in EVENTS:
        rows.append(
            EventIn(uid=uid, ts=ts, host=host, username=user, src_ip=ip, event_type=kind, raw="x")
        )
    app.state.db.insert_events("test-agent", rows)


def search(client, **params):
    response = client.get("/api/events", params=params, auth=LOGIN)
    assert response.status_code == 200
    return [e["uid"] for e in response.json()["events"]]


@pytest.mark.parametrize(
    "params, expected",
    [
        ({}, ["4", "3", "2", "1"]),
        ({"host": "desktop"}, ["4", "3"]),
        ({"user": "dmytro"}, ["3", "2"]),
        ({"ip": "203.0.113.7"}, ["2", "1"]),
        ({"ip": "::ffff:203.0.113.7"}, ["2", "1"]),
        ({"event_type": "auth_failure"}, ["1"]),
        ({"since": "2026-12-21T12:00:00Z"}, ["4", "3"]),
        ({"until": "2026-12-21T12:00:00Z"}, ["2", "1"]),
        ({"since": "2026-12-21T12:00:00+01:00", "until": "2026-12-21T13:00:00+01:00"}, ["2"]),
        ({"ip": "203.0.113.7", "user": "root"}, ["1"]),
        ({"user": "nobody"}, []),
    ],
)
def test_filters(client, params, expected):
    assert search(client, **params) == expected


def test_pages(client):
    assert search(client, limit=2) == ["4", "3"]
    assert search(client, limit=2, offset=2) == ["2", "1"]

    response = client.get("/api/events", params={"limit": 1}, auth=LOGIN)
    assert response.json()["total"] == 4


def test_sql_injection_finds_nothing(client):
    assert search(client, user="' OR 1=1 --") == []


@pytest.mark.parametrize(
    "params",
    [
        {"usr": "root"},
        {"ip": "999.1.1.1"},
        {"since": "2026-12-21T10:00:00"},
        {"since": "0001-01-01T00:00:00+05:00"},
        {"event_type": "hacking"},
        {"limit": 501},
        {"offset": -1},
    ],
)
def test_bad_filter_is_422(client, params):
    assert client.get("/api/events", params=params, auth=LOGIN).status_code == 422



@pytest.mark.parametrize("login", [None, ("admin", "wrong"), ("root", "test-password")])
def test_wrong_login_is_401(client, login):
    assert client.get("/api/events", auth=login).status_code == 401


def test_agent_key_cannot_read_events(client, agent_key):
    response = client.get("/api/events", headers={"X-API-Key": agent_key})
    assert response.status_code == 401


def test_search_is_closed_without_password(client, monkeypatch):
    monkeypatch.delenv("HOMESOC_PASSWORD")
    assert client.get("/api/events", auth=LOGIN).status_code == 503