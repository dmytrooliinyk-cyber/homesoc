import pytest

from agent import linux

START = {"inode": None, "offset": 0}


def line(n):
    time = f"2026-12-21T11:59:{n:02}.000000+01:00"
    return f"{time} ubuntu sshd[1]: Failed password for root from 127.0.0.66 port {n} ssh2\n"


@pytest.fixture
def log(tmp_path):
    path = tmp_path / "auth.log"
    path.write_bytes((line(1) + line(2)).encode())
    return path


def test_reads_only_new_lines(log):
    events, state = linux.read_new(log, START)
    assert len(events) == 2

    with open(log, "ab") as f:
        f.write(line(3).encode())
    events, state = linux.read_new(log, state)
    assert len(events) == 1
    assert linux.read_new(log, state) == ([], state)

def test_waits_for_full_line(log):
    _, state = linux.read_new(log, START)
    with open(log, "ab") as f:
        f.write(line(3).encode()[:40])
    assert linux.read_new(log, state) == ([], state)

    with open(log, "ab") as f:
        f.write(line(3).encode()[40:])
    assert len(linux.read_new(log, state)[0]) == 1


def test_log_rotation(log):
    _, state = linux.read_new(log, START)
    with open(log, "ab") as f:
        f.write(line(3).encode())
    log.rename(log.with_name("auth.log.1"))
    log.write_bytes(line(4).encode())

    events, state = linux.read_new(log, state)
    assert "port 3 " in events[0]["raw"]
    events, state = linux.read_new(log, state)
    assert "port 4 " in events[0]["raw"]


def test_broken_bytes(log):
    log.write_bytes(line(1).encode().replace(b"root", b"ro\xffot"))
    events, _ = linux.read_new(log, START)
    assert events[0]["username"] == "ro\ufffdot"


def test_state_file(tmp_path):
    path = tmp_path / "dir" / "state.json"
    assert linux.load_state(path) == START
    linux.save_state(path, {"inode": 5, "offset": 10})
    assert linux.load_state(path) == {"inode": 5, "offset": 10}


def test_bad_event_does_not_block_others(client, agent_key, app, monkeypatch, log):
    def post(url, key, events):
        resp = client.post("/api/ingest", json={"events": events}, headers={"X-API-Key": key})
        if resp.status_code != 200:
            raise linux.urllib.error.HTTPError(url, resp.status_code, "", {}, None)
        return resp.json()["accepted"]

    monkeypatch.setattr(linux, "post", post)
    events, _ = linux.read_new(log, START)
    events[0]["src_ip"] = "UNKNOWN"

    assert linux.send("", agent_key, events) == 1
    assert len(app.state.db.recent_events()) == 1