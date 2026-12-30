import pytest

from agent.parsers import parse_line

SSH = "2026-12-21T11:59:33.031035+01:00 ubuntu sshd[2831]: "
SUDO = "2026-12-21T12:03:10.118204+01:00 ubuntu sudo:  labuser : "


@pytest.mark.parametrize(
    "msg, event_type, user, ip",
    [
        ("Failed password for labuser from 127.0.0.66 port 58491 ssh2",
         "auth_failure", "labuser", "127.0.0.66"),
        ("Failed password for invalid user ubuntu from 127.0.0.66 port 42521 ssh2",
         "auth_failure", "ubuntu", "127.0.0.66"),
        ("Accepted password for labuser from 127.0.0.66 port 46563 ssh2",
         "auth_success", "labuser", "127.0.0.66"),
        ("Accepted publickey for labuser from 10.0.0.5 port 50000 ssh2: ED25519 SHA256:abc",
         "auth_success", "labuser", "10.0.0.5"),
    ],
)
def test_sshd(msg, event_type, user, ip):
    [event] = parse_line(SSH + msg)
    assert event["event_type"] == event_type
    assert event["username"] == user
    assert event["src_ip"] == ip
    assert event["host"] == "ubuntu"
    assert event["raw"] == SSH + msg

def test_fake_ip_in_username():
    msg = "Failed password for invalid user root from 8.8.8.8 from 127.0.0.66 port 42521 ssh2"
    [event] = parse_line(SSH + msg)
    assert event["src_ip"] == "127.0.0.66"


def test_repeated_message():
    msg = "message repeated 3 times: [ Failed password for root from 127.0.0.66 port 4000 ssh2]"
    events = parse_line(SSH + msg)
    assert len(events) == 3
    assert len({e["uid"] for e in events}) == 3


@pytest.mark.parametrize(
    "msg, event_type",
    [
        ("TTY=pts/0 ; PWD=/home/labuser ; USER=root ; COMMAND=/usr/bin/apt update", "sudo"),
        ("3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id",
         "auth_failure"),
        ("user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id",
         "auth_failure"),
    ],
)
def test_sudo(msg, event_type):
    [event] = parse_line(SUDO + msg)
    assert event["event_type"] == event_type
    assert event["username"] == "labuser"


@pytest.mark.parametrize(
    "line",
    [
        "",
        "random text",
        SSH + "Invalid user ubuntu from 127.0.0.66 port 51581",
        SSH + "Server listening on 0.0.0.0 port 22.",
        SUDO + "a password is required ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/true",
        "2026-12-22T17:41:14.961412+01:00 ubuntu polkitd[233]: Acquired the name",
    ],
)
def test_other_lines_are_skipped(line):
    assert parse_line(line) == []




def test_new_openssh_name():
    line = "2026-12-30T15:00:00+01:00 web01 sshd-session[812]: "
    line += "Failed password for anna from 203.0.113.7 port 5000 ssh2"
    events = parse_line(line)
    assert len(events) == 1
    assert events[0]["src_ip"] == "203.0.113.7"