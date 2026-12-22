import json

import pytest

GOOD_EVENT = {
    "uid": "1",
    "ts": "2026-12-21T10:15:02+01:00",
    "host": "wsl-ubuntu",
    "username": "root",
    "src_ip": "203.0.113.7",
    "event_type": "auth_failure",
    "raw": "Failed password for root from 203.0.113.7 port 51122 ssh2",
}


def post(client, key, events):
    headers = {"X-API-Key": key} if key else {}
    return client.post("/api/ingest", json={"events": events}, headers=headers)


def test_events_are_stored_with_agent_name(client, app, agent_key):
    response = post(client, agent_key, [GOOD_EVENT, {**GOOD_EVENT, "uid": "2"}])

    assert response.status_code == 200
    assert response.json() == {"accepted": 2}
    stored = app.state.db.recent_events()
    assert [e["agent"] for e in stored] == ["test-agent", "test-agent"]


@pytest.mark.parametrize("key", [None, "wrong-key"])
def test_missing_or_wrong_key_is_401(client, agent_key, key):
    assert post(client, key, [GOOD_EVENT]).status_code == 401


def test_revoked_key_is_401(client, app, agent_key):
    app.state.agents.revoke("test-agent")
    assert post(client, agent_key, [GOOD_EVENT]).status_code == 401


def test_bad_body_without_key_is_401(client):
    assert post(client, None, [{"junk": 1}]).status_code == 401


@pytest.mark.parametrize("size", [0, 501])
def test_wrong_batch_size_is_422(client, agent_key, size):
    assert post(client, agent_key, [GOOD_EVENT] * size).status_code == 422


def test_agent_cannot_set_its_own_name(client, agent_key):
    event = {**GOOD_EVENT, "agent": "windows"}
    assert post(client, agent_key, [event]).status_code == 422


def test_one_bad_event_rejects_whole_batch(client, app, agent_key):
    bad = {**GOOD_EVENT, "src_ip": "999.1.1.1"}
    assert post(client, agent_key, [GOOD_EVENT, bad]).status_code == 422
    assert app.state.db.recent_events() == []


def test_plain_key_is_not_in_database(app, agent_key):
    with app.state.db.connect() as conn:
        row = conn.execute("SELECT * FROM agents").fetchone()
    assert agent_key not in tuple(row)




def test_broken_unicode_is_422(client, agent_key):
    body = json.dumps({"events": [{**GOOD_EVENT, "raw": "\ud800"}]})
    response = client.post("/api/ingest", content=body, headers={"X-API-Key": agent_key})
    assert response.status_code == 422
