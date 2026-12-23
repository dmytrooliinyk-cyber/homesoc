import urllib.error

import pytest

from agent import common

GOOD = {
    "uid": "1",
    "ts": "2026-12-21T10:15:02+01:00",
    "host": "ubuntu",
    "src_ip": "127.0.0.66",
    "event_type": "auth_failure",
    "raw": "some line",
}


@pytest.fixture
def fake_post(client, monkeypatch):
    def post(url, key, events):
        resp = client.post("/api/ingest", json={"events": events}, headers={"X-API-Key": key})
        if resp.status_code != 200:
            raise urllib.error.HTTPError(url, resp.status_code, "", {}, None)
        return resp.json()["accepted"]

    monkeypatch.setattr(common, "post", post)


def test_state_file(tmp_path):
    path = tmp_path / "dir" / "state.json"
    assert common.load_state(path, {"record": 0}) == {"record": 0}
    common.save_state(path, {"record": 15})
    assert common.load_state(path, {"record": 0}) == {"record": 15}

def test_bad_event_does_not_block_others(fake_post, app, agent_key):
    bad = {**GOOD, "uid": "2", "src_ip": "UNKNOWN"}
    assert common.send("", agent_key, [bad, GOOD]) == 1
    assert len(app.state.db.recent_events()) == 1


def test_position_is_not_saved_if_server_is_down(tmp_path, monkeypatch):
    def post(url, key, events):
        raise urllib.error.URLError("server is down")

    def stop(seconds):
        raise KeyboardInterrupt

    monkeypatch.setenv("HOMESOC_KEY", "key")
    monkeypatch.setattr(common, "post", post)
    monkeypatch.setattr(common.time, "sleep", stop)
    path = tmp_path / "state.json"

    with pytest.raises(KeyboardInterrupt):
        common.run("", path, {"record": 0}, lambda state: ([GOOD], {"record": 1}))
    assert not path.exists()