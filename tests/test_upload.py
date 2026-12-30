from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from server import pages
from server.upload import add_year, read_file

SAMPLE = Path(__file__).parent.parent / "samples" / "auth.log"

ADMIN_XML = """<?xml version="1.0" encoding="utf-8"?>
<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4732</EventID>
    <TimeCreated SystemTime="2026-12-23T16:38:53.1069362Z"/>
    <Computer>PC</Computer>
  </System>
  <EventData>
    <Data Name="MemberSid">S-1-5-21-1-2-3-1014</Data>
    <Data Name="TargetSid">S-1-5-32-544</Data>
  </EventData>
</Event></Events>"""


@pytest.fixture
def web(app, monkeypatch):
    monkeypatch.setenv("HOMESOC_PASSWORD", "test-password")
    client = TestClient(app, headers={"HX-Request": "true"})
    client.auth = ("admin", "test-password")
    return client


def upload(web, data, name="auth.log"):
    response = web.post("/upload", files={"file": (name, data)})
    assert response.status_code == 200
    return response.text


def test_sample_log(web, app):
    page = upload(web, SAMPLE.read_bytes())
    assert "16 events, 16 new" in page
    assert "Brute force with successful login" in page
    assert "Password hashes opened with sudo" in page
    assert len(app.state.detector.recent_alerts()) == 2

    assert "16 events, 0 new" in upload(web, SAMPLE.read_bytes())
    assert len(app.state.detector.recent_alerts()) == 2


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16"])
def test_windows_xml(web, encoding):
    page = upload(web, ADMIN_XML.encode(encoding), "security.xml")
    assert "User added to Administrators" in page


@pytest.mark.parametrize(
    "data, message",
    [
        (b"", "No logins"),
        (b"just some text\n", "No logins"),
        (b"\x89PNG\x00\xff\xfe", "No logins"),
        (b"<Event ><System></System></Event>", "No logins"),
        (b"ElfFile\x00broken", "this .evtx file is broken"),
    ],
)
def test_wrong_file(web, data, message):
    assert message in upload(web, data)


def test_big_file(web, monkeypatch):
    monkeypatch.setattr(pages, "MAX_FILE", 10)
    assert "bigger than" in upload(web, b"x" * 11)


def test_upload_needs_login_and_htmx(client, web):
    files = {"file": ("auth.log", b"x")}
    assert client.post("/upload", files=files).status_code == 401
    assert web.post("/upload", files=files, headers={"HX-Request": "no"}).status_code == 403


def test_ip_from_file_cannot_be_blocked(web, app):
    upload(web, SAMPLE.read_bytes())
    assert "/block" not in web.get("/alerts/1").text.replace('"/blocks"', "")
    assert web.post("/alerts/1/block").status_code == 400
    assert app.state.blocks.all() == []


def test_old_log_time():
    now = datetime(2027, 1, 5, tzinfo=UTC)
    assert add_year("Dec 21 10:15:02 host x", now) == "2026-12-21T10:15:02+00:00 host x"
    assert add_year("Jan  3 10:15:02 host x", now) == "2027-01-03T10:15:02+00:00 host x"
    assert add_year("2026-12-21T10:15:02+01:00 host", now) == "2026-12-21T10:15:02+01:00 host"


def test_bad_ip_is_skipped():
    line = b"Dec 21 10:15:02 host sshd[1]: Failed password for root from UNKNOWN port 22 ssh2\n"
    assert read_file(line) == []