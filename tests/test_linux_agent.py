import pytest

from agent import linux
from agent.linux import START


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